import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, '..');

function parseDotEnv(filePath) {
  if (!fs.existsSync(filePath)) {
    return {};
  }
  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex === -1) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    let val = trimmed.slice(eqIndex + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    parsed[key] = val;
  }
  return parsed;
}

export function loadConfig(overrides = {}) {
  const fileEnv = parseDotEnv(path.join(PROJECT_ROOT, '.env'));
  const get = (key, fallback) => {
    if (overrides[key] !== undefined) return overrides[key];
    if (process.env[key] !== undefined && process.env[key] !== '') return process.env[key];
    if (fileEnv[key] !== undefined && fileEnv[key] !== '') return fileEnv[key];
    return fallback;
  };

  const rawWatchPaths = get('WATCH_PATHS', './examples/sample-workspace');
  const watchPaths = String(rawWatchPaths)
    .split(/[;,]/)
    .map((segment) => segment.trim())
    .filter(Boolean)
    .map((segment) => path.resolve(PROJECT_ROOT, segment));

  const dbPath = path.resolve(PROJECT_ROOT, get('DB_PATH', './data/breakguard.sqlite'));

  return {
    host: get('HOST', '127.0.0.1'),
    port: Number.parseInt(get('PORT', '4310'), 10) || 4310,
    dbPath,
    watchPaths,
    scanIntervalMinutes: Math.max(0, Number.parseInt(get('SCAN_INTERVAL_MINUTES', '360'), 10) || 0),
    cacheTtlMinutes: Math.max(1, Number.parseInt(get('CACHE_TTL_MINUTES', '360'), 10) || 360),
    webhookUrl: get('WEBHOOK_URL', '').trim(),
    webhookMinSeverity: get('WEBHOOK_MIN_SEVERITY', 'high').toLowerCase(),
    githubToken: get('GITHUB_TOKEN', '').trim(),
    localNodeVersion: process.versions.node
  };
}
