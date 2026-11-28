import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './config.js';
import { BreakGuardDB } from './db.js';
import { ScanEngine } from './engine.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const MANIFEST_FILENAMES = new Set([
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'requirements.txt',
  'pyproject.toml'
]);

export function createBreakGuardApp({ configOverrides = {}, fetchImpl = globalThis.fetch } = {}) {
  const config = loadConfig(configOverrides);
  const db = new BreakGuardDB(config.dbPath);
  db.ensureWatchedRoots(config.watchPaths);

  const engine = new ScanEngine({ db, config, fetchImpl });
  const watchers = new Map();
  let debounceTimer = null;
  let intervalTimer = null;

  function refreshWatchers() {
    for (const watcher of watchers.values()) {
      try {
        watcher.close();
      } catch {
        // ignore
      }
    }
    watchers.clear();

    const roots = db.listWatchedRoots().filter((r) => Boolean(r.enabled));
    for (const root of roots) {
      if (!fs.existsSync(root.path)) continue;
      try {
        const watcher = fs.watch(root.path, { recursive: true }, (_eventType, filename) => {
          if (!filename) return;
          const normalized = String(filename).replace(/\\/g, '/');
          if (normalized.includes('node_modules/') || normalized.includes('.git/')) return;
          const base = path.basename(normalized);
          if (!MANIFEST_FILENAMES.has(base)) return;

          if (debounceTimer) clearTimeout(debounceTimer);
          debounceTimer = setTimeout(() => {
            engine.runScan('fs_watch').catch((err) => {
              console.error(`[fs_watch] Background scan failed: ${err.message}`);
            });
          }, 2500);
        });
        watchers.set(root.id, watcher);
      } catch {
        // 部分檔案系統不支援遞迴監聽時自動退化為排程輪詢
      }
    }
  }

  async function handleRequest(req, res) {
    try {
      const reqUrl = new URL(req.url || '/', `http://${req.headers?.host || '127.0.0.1'}`);
      const pathname = reqUrl.pathname;

      if (pathname.startsWith('/api/')) {
        await handleApiRequest(req, res, reqUrl, pathname, { db, engine, config, refreshWatchers });
        return;
      }

      serveStaticFile(pathname, res);
    } catch (err) {
      sendJson(res, 500, { error: err.message || 'Internal Server Error' });
    }
  }

  const server = http.createServer(handleRequest);

  function startBackgroundServices({ runInitialScan = true } = {}) {
    refreshWatchers();

    if (config.scanIntervalMinutes > 0) {
      const ms = config.scanIntervalMinutes * 60 * 1000;
      intervalTimer = setInterval(() => {
        engine.runScan('schedule').catch((err) => {
          console.error(`[schedule] Scan error: ${err.message}`);
        });
      }, ms);
      intervalTimer.unref();
    }

    if (runInitialScan) {
      engine.runScan('startup').catch((err) => {
        console.error(`[startup] Initial scan warning: ${err.message}`);
      });
    }
  }

  function shutdown() {
    if (debounceTimer) clearTimeout(debounceTimer);
    if (intervalTimer) clearInterval(intervalTimer);
    for (const watcher of watchers.values()) {
      try {
        watcher.close();
      } catch {
        // ignore
      }
    }
    watchers.clear();
    server.close();
    db.close();
  }

  return {
    server,
    handleRequest,
    db,
    engine,
    config,
    startBackgroundServices,
    shutdown,
    refreshWatchers
  };
}

async function handleApiRequest(req, res, reqUrl, pathname, ctx) {
  const { db, engine, config, refreshWatchers } = ctx;

  if (req.method === 'GET' && pathname === '/api/state') {
    const statusFilter = reqUrl.searchParams.get('status') || 'open';
    const severityFilter = reqUrl.searchParams.get('severity') || '';
    const categoryFilter = reqUrl.searchParams.get('category') || '';
    const projectIdFilter = reqUrl.searchParams.get('projectId') || '';

    sendJson(res, 200, {
      scanning: engine.isScanning(),
      runtime: {
        nodeVersion: config.localNodeVersion,
        scanIntervalMinutes: config.scanIntervalMinutes,
        cacheTtlMinutes: config.cacheTtlMinutes,
        webhookConfigured: Boolean(config.webhookUrl)
      },
      summary: db.getDashboardSummary(),
      roots: db.listWatchedRoots(),
      projects: db.listProjects(),
      signals: db.listSignals({
        status: statusFilter,
        severity: severityFilter,
        category: categoryFilter,
        projectId: projectIdFilter || null
      }),
      recentRuns: db.listRecentScanRuns(12)
    });
    return;
  }

  if (req.method === 'GET' && pathname.startsWith('/api/signals/')) {
    const fp = decodeURIComponent(pathname.slice('/api/signals/'.length));
    const signal = db.getSignalByFingerprint(fp);
    if (!signal) {
      sendJson(res, 404, { error: 'Signal not found' });
      return;
    }
    sendJson(res, 200, signal);
    return;
  }

  if (req.method === 'PATCH' && pathname.startsWith('/api/signals/')) {
    const fp = decodeURIComponent(pathname.slice('/api/signals/'.length));
    const body = await readJsonBody(req);
    if (!body?.status) {
      sendJson(res, 400, { error: 'Missing status field' });
      return;
    }
    db.updateSignalStatus(fp, body.status);
    sendJson(res, 200, { ok: true, fingerprint: fp, status: body.status });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/scan') {
    const stats = await engine.runScan('manual');
    sendJson(res, 200, { ok: true, stats });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/roots') {
    const body = await readJsonBody(req);
    const rawPath = String(body?.path || '').trim();
    if (!rawPath) {
      sendJson(res, 400, { error: '請提供有效的本機目錄路徑' });
      return;
    }
    const resolved = path.resolve(rawPath);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
      sendJson(res, 400, { error: `找不到指定的本機目錄：${resolved}` });
      return;
    }
    const added = db.addWatchedRoot(resolved, body?.label || '');
    refreshWatchers();
    const stats = await engine.runScan('manual');
    sendJson(res, 201, { ok: true, root: added, stats });
    return;
  }

  if (req.method === 'PATCH' && pathname.startsWith('/api/roots/')) {
    const id = Number.parseInt(pathname.slice('/api/roots/'.length), 10);
    const body = await readJsonBody(req);
    db.toggleWatchedRoot(id, Boolean(body?.enabled));
    refreshWatchers();
    sendJson(res, 200, { ok: true });
    return;
  }

  if (req.method === 'DELETE' && pathname.startsWith('/api/roots/')) {
    const id = Number.parseInt(pathname.slice('/api/roots/'.length), 10);
    db.removeWatchedRoot(id);
    refreshWatchers();
    sendJson(res, 200, { ok: true });
    return;
  }

  if (req.method === 'GET' && pathname === '/api/snapshot') {
    const snapshot = engine.generatePortableSnapshot();
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': 'attachment; filename="breakguard-snapshot.json"'
    });
    res.end(JSON.stringify(snapshot, null, 2));
    return;
  }

  sendJson(res, 404, { error: 'API endpoint not found' });
}

function serveStaticFile(pathname, res) {
  const safeRel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, safeRel);

  if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not Found');
    return;
  }

  const ext = path.extname(resolved).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': 'no-cache'
  });
  fs.createReadStream(resolved).pipe(res);
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(payload));
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  const text = Buffer.concat(chunks).toString('utf8');
  return JSON.parse(text);
}

// 當直接以 `node src/server.js` 啟動時運行伺服器
const isMainModule =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const app = createBreakGuardApp();
  app.server.listen(app.config.port, app.config.host, () => {
    console.log(
      `BreakGuard listening at http://${app.config.host}:${app.config.port} (Node v${app.config.localNodeVersion})`
    );
    app.startBackgroundServices({ runInitialScan: true });
  });

  process.on('SIGINT', () => {
    app.shutdown();
    process.exit(0);
  });
  process.on('SIGTERM', () => {
    app.shutdown();
    process.exit(0);
  });
}
