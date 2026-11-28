import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export class BreakGuardDB {
  constructor(dbPath) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.dbPath = dbPath;
    this.db = new DatabaseSync(dbPath);
    this.initSchema();
  }

  initSchema() {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      PRAGMA synchronous = NORMAL;

      CREATE TABLE IF NOT EXISTS watched_roots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        path TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        last_scanned_at TEXT
      );

      CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        root_id INTEGER NOT NULL REFERENCES watched_roots(id) ON DELETE CASCADE,
        manifest_path TEXT NOT NULL UNIQUE,
        ecosystem TEXT NOT NULL,
        name TEXT NOT NULL,
        dep_count INTEGER NOT NULL DEFAULT 0,
        manifest_hash TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS dependencies (
        project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        ecosystem TEXT NOT NULL,
        name TEXT NOT NULL,
        raw_spec TEXT NOT NULL,
        resolved_version TEXT NOT NULL,
        dep_group TEXT NOT NULL DEFAULT 'runtime',
        PRIMARY KEY (project_id, ecosystem, name)
      );

      CREATE TABLE IF NOT EXISTS signals (
        fingerprint TEXT PRIMARY KEY,
        project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        ecosystem TEXT NOT NULL,
        package_name TEXT NOT NULL,
        current_version TEXT NOT NULL,
        target_version TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        evidence_json TEXT NOT NULL DEFAULT '[]',
        action_advice TEXT NOT NULL,
        source_url TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'open',
        active INTEGER NOT NULL DEFAULT 1,
        notified_at TEXT,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_signals_active_status ON signals(active, status, severity);
      CREATE INDEX IF NOT EXISTS idx_signals_project ON signals(project_id);

      CREATE TABLE IF NOT EXISTS scan_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        trigger_source TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        projects_scanned INTEGER NOT NULL DEFAULT 0,
        deps_checked INTEGER NOT NULL DEFAULT 0,
        raw_updates_seen INTEGER NOT NULL DEFAULT 0,
        noise_suppressed INTEGER NOT NULL DEFAULT 0,
        actionable_signals INTEGER NOT NULL DEFAULT 0,
        new_notifications INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'running',
        error_message TEXT
      );

      CREATE TABLE IF NOT EXISTS http_cache (
        cache_key TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        fetched_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
    `);
  }

  ensureWatchedRoots(paths) {
    const now = new Date().toISOString();
    const stmt = this.db.prepare(`
      INSERT INTO watched_roots (path, label, enabled, created_at)
      VALUES (?, ?, 1, ?)
      ON CONFLICT(path) DO NOTHING
    `);
    for (const rootPath of paths) {
      const normalized = path.resolve(rootPath);
      const label = path.basename(normalized) || normalized;
      stmt.run(normalized, label, now);
    }
  }

  listWatchedRoots() {
    return this.db.prepare(`
      SELECT
        r.id,
        r.path,
        r.label,
        r.enabled,
        r.created_at,
        r.last_scanned_at,
        COUNT(p.id) AS project_count,
        COALESCE(SUM(p.dep_count), 0) AS total_deps
      FROM watched_roots r
      LEFT JOIN projects p ON p.root_id = r.id
      GROUP BY r.id
      ORDER BY r.id ASC
    `).all();
  }

  addWatchedRoot(rootPath, label = '') {
    const normalized = path.resolve(rootPath);
    const resolvedLabel = (label && label.trim()) || path.basename(normalized) || normalized;
    const now = new Date().toISOString();
    this.db.prepare(`
      INSERT INTO watched_roots (path, label, enabled, created_at)
      VALUES (?, ?, 1, ?)
      ON CONFLICT(path) DO UPDATE SET enabled = 1, label = excluded.label
    `).run(normalized, resolvedLabel, now);
    return this.db.prepare('SELECT * FROM watched_roots WHERE path = ?').get(normalized);
  }

  removeWatchedRoot(id) {
    return this.db.prepare('DELETE FROM watched_roots WHERE id = ?').run(id);
  }

  toggleWatchedRoot(id, enabled) {
    return this.db
      .prepare('UPDATE watched_roots SET enabled = ? WHERE id = ?')
      .run(enabled ? 1 : 0, id);
  }

  markRootScanned(id, isoTime) {
    this.db.prepare('UPDATE watched_roots SET last_scanned_at = ? WHERE id = ?').run(isoTime, id);
  }

  upsertProject({ rootId, manifestPath, ecosystem, name, depCount, manifestHash }) {
    const now = new Date().toISOString();
    this.db.prepare(`
      INSERT INTO projects (root_id, manifest_path, ecosystem, name, dep_count, manifest_hash, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(manifest_path) DO UPDATE SET
        root_id = excluded.root_id,
        ecosystem = excluded.ecosystem,
        name = excluded.name,
        dep_count = excluded.dep_count,
        manifest_hash = excluded.manifest_hash,
        updated_at = excluded.updated_at
    `).run(rootId, manifestPath, ecosystem, name, depCount, manifestHash, now);

    return this.db.prepare('SELECT * FROM projects WHERE manifest_path = ?').get(manifestPath);
  }

  pruneMissingProjects(rootId, activeManifestPaths) {
    const existing = this.db
      .prepare('SELECT id, manifest_path FROM projects WHERE root_id = ?')
      .all(rootId);
    const activeSet = new Set(activeManifestPaths);
    const delStmt = this.db.prepare('DELETE FROM projects WHERE id = ?');
    for (const row of existing) {
      if (!activeSet.has(row.manifest_path)) {
        delStmt.run(row.id);
      }
    }
  }

  replaceDependencies(projectId, deps) {
    this.db.exec('BEGIN');
    try {
      this.db.prepare('DELETE FROM dependencies WHERE project_id = ?').run(projectId);
      const insert = this.db.prepare(`
        INSERT INTO dependencies (project_id, ecosystem, name, raw_spec, resolved_version, dep_group)
        VALUES (?, ?, ?, ?, ?, ?)
      `);
      for (const dep of deps) {
        insert.run(
          projectId,
          dep.ecosystem,
          dep.name,
          dep.rawSpec,
          dep.resolvedVersion,
          dep.depGroup || 'runtime'
        );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  syncProjectSignals(projectId, detectedSignals) {
    const now = new Date().toISOString();
    const newlyAlertable = [];

    this.db.exec('BEGIN');
    try {
      // 先將此專案既有信號標記為非活躍，仍在本次偵測清單中的會重新標為 active = 1
      this.db.prepare('UPDATE signals SET active = 0 WHERE project_id = ?').run(projectId);

      const selectExisting = this.db.prepare(
        'SELECT fingerprint, status, severity, notified_at FROM signals WHERE fingerprint = ?'
      );
      const upsert = this.db.prepare(`
        INSERT INTO signals (
          fingerprint, project_id, ecosystem, package_name, current_version, target_version,
          category, severity, title, summary, evidence_json, action_advice, source_url,
          status, active, first_seen_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 1, ?, ?)
        ON CONFLICT(fingerprint) DO UPDATE SET
          project_id = excluded.project_id,
          current_version = excluded.current_version,
          target_version = excluded.target_version,
          severity = excluded.severity,
          title = excluded.title,
          summary = excluded.summary,
          evidence_json = excluded.evidence_json,
          action_advice = excluded.action_advice,
          source_url = excluded.source_url,
          active = 1,
          last_seen_at = excluded.last_seen_at
      `);

      for (const sig of detectedSignals) {
        const prev = selectExisting.get(sig.fingerprint);
        upsert.run(
          sig.fingerprint,
          projectId,
          sig.ecosystem,
          sig.packageName,
          sig.currentVersion,
          sig.targetVersion,
          sig.category,
          sig.severity,
          sig.title,
          sig.summary,
          JSON.stringify(sig.evidence || []),
          sig.actionAdvice,
          sig.sourceUrl || '',
          now,
          now
        );

        const isMuted = prev && (prev.status === 'muted' || prev.status === 'acknowledged');
        const alreadyNotified = prev && Boolean(prev.notified_at);
        if (!isMuted && !alreadyNotified) {
          newlyAlertable.push(sig);
        }
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return newlyAlertable;
  }

  markSignalsNotified(fingerprints) {
    if (!fingerprints.length) return;
    const now = new Date().toISOString();
    const stmt = this.db.prepare('UPDATE signals SET notified_at = ? WHERE fingerprint = ?');
    for (const fp of fingerprints) {
      stmt.run(now, fp);
    }
  }

  updateSignalStatus(fingerprint, status) {
    const allowed = new Set(['open', 'acknowledged', 'muted']);
    if (!allowed.has(status)) {
      throw new Error(`Invalid status: ${status}`);
    }
    return this.db
      .prepare('UPDATE signals SET status = ? WHERE fingerprint = ?')
      .run(status, fingerprint);
  }

  listSignals({ status = 'open', severity = '', category = '', projectId = null } = {}) {
    const clauses = ['s.active = 1'];
    const params = [];

    if (status && status !== 'all') {
      clauses.push('s.status = ?');
      params.push(status);
    }
    if (severity) {
      clauses.push('s.severity = ?');
      params.push(severity);
    }
    if (category) {
      clauses.push('s.category = ?');
      params.push(category);
    }
    if (projectId) {
      clauses.push('s.project_id = ?');
      params.push(Number(projectId));
    }

    const sql = `
      SELECT
        s.*,
        p.name AS project_name,
        p.manifest_path
      FROM signals s
      JOIN projects p ON p.id = s.project_id
      WHERE ${clauses.join(' AND ')}
      ORDER BY
        CASE s.severity
          WHEN 'critical' THEN 1
          WHEN 'high' THEN 2
          WHEN 'medium' THEN 3
          ELSE 4
        END ASC,
        s.last_seen_at DESC
    `;

    return this.db.prepare(sql).all(...params).map((row) => ({
      ...row,
      evidence: safeJsonParse(row.evidence_json, [])
    }));
  }

  getSignalByFingerprint(fingerprint) {
    const row = this.db.prepare(`
      SELECT s.*, p.name AS project_name, p.manifest_path
      FROM signals s
      JOIN projects p ON p.id = s.project_id
      WHERE s.fingerprint = ?
    `).get(fingerprint);
    if (!row) return null;
    return {
      ...row,
      evidence: safeJsonParse(row.evidence_json, [])
    };
  }

  listProjects() {
    return this.db.prepare(`
      SELECT
        p.*,
        r.label AS root_label,
        (SELECT COUNT(*) FROM signals s WHERE s.project_id = p.id AND s.active = 1 AND s.status = 'open') AS open_signals
      FROM projects p
      JOIN watched_roots r ON r.id = p.root_id
      ORDER BY open_signals DESC, p.name ASC
    `).all();
  }

  startScanRun(triggerSource) {
    const now = new Date().toISOString();
    const res = this.db.prepare(`
      INSERT INTO scan_runs (trigger_source, started_at, status)
      VALUES (?, ?, 'running')
    `).run(triggerSource, now);
    return Number(res.lastInsertRowid);
  }

  finishScanRun(runId, stats) {
    const now = new Date().toISOString();
    this.db.prepare(`
      UPDATE scan_runs SET
        finished_at = ?,
        projects_scanned = ?,
        deps_checked = ?,
        raw_updates_seen = ?,
        noise_suppressed = ?,
        actionable_signals = ?,
        new_notifications = ?,
        status = ?,
        error_message = ?
      WHERE id = ?
    `).run(
      now,
      stats.projectsScanned || 0,
      stats.depsChecked || 0,
      stats.rawUpdatesSeen || 0,
      stats.noiseSuppressed || 0,
      stats.actionableSignals || 0,
      stats.newNotifications || 0,
      stats.errorMessage ? 'failed' : 'completed',
      stats.errorMessage || null,
      runId
    );
  }

  listRecentScanRuns(limit = 15) {
    return this.db
      .prepare('SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?')
      .all(limit);
  }

  getDashboardSummary() {
    const counts = this.db.prepare(`
      SELECT
        COUNT(*) FILTER (WHERE active = 1 AND status = 'open') AS open_total,
        COUNT(*) FILTER (WHERE active = 1 AND status = 'open' AND severity = 'critical') AS critical_open,
        COUNT(*) FILTER (WHERE active = 1 AND status = 'open' AND severity = 'high') AS high_open,
        COUNT(*) FILTER (WHERE active = 1 AND status = 'open' AND severity = 'medium') AS medium_open,
        COUNT(*) FILTER (WHERE active = 1 AND status = 'acknowledged') AS acknowledged_total,
        COUNT(*) FILTER (WHERE active = 1 AND status = 'muted') AS muted_total
      FROM signals
    `).get();

    const projectStats = this.db.prepare(`
      SELECT
        COUNT(*) AS total_projects,
        COALESCE(SUM(dep_count), 0) AS total_dependencies
      FROM projects
    `).get();

    const latestRun = this.db.prepare(`
      SELECT * FROM scan_runs WHERE status = 'completed' ORDER BY id DESC LIMIT 1
    `).get() || null;

    return {
      ...counts,
      ...projectStats,
      latestRun
    };
  }

  getCache(cacheKey, allowExpired = false) {
    const row = this.db
      .prepare('SELECT payload_json, expires_at FROM http_cache WHERE cache_key = ?')
      .get(cacheKey);
    if (!row) return null;
    if (!allowExpired && Date.now() > row.expires_at) return null;
    return safeJsonParse(row.payload_json, null);
  }

  setCache(cacheKey, payload, ttlMs) {
    const now = Date.now();
    this.db.prepare(`
      INSERT INTO http_cache (cache_key, payload_json, fetched_at, expires_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(cache_key) DO UPDATE SET
        payload_json = excluded.payload_json,
        fetched_at = excluded.fetched_at,
        expires_at = excluded.expires_at
    `).run(cacheKey, JSON.stringify(payload), now, now + ttlMs);
  }

  close() {
    this.db.close();
  }
}

function safeJsonParse(str, fallback) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}
