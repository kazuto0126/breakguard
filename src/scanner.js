import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { normalizeVersion } from './version.js';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  '.venv',
  'venv',
  'env',
  '__pycache__',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  'coverage',
  'target',
  'vendor',
  'data'
]);

const MAX_SCAN_DEPTH = 5;

export function discoverProjectsInRoot(rootPath) {
  const resolvedRoot = path.resolve(rootPath);
  if (!fs.existsSync(resolvedRoot)) {
    return [];
  }

  const projects = [];
  walkDirectory(resolvedRoot, 0, projects);
  return projects;
}

function walkDirectory(currentDir, depth, results) {
  if (depth > MAX_SCAN_DEPTH) return;

  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  const fileNames = new Set(entries.filter((e) => e.isFile()).map((e) => e.name));

  if (fileNames.has('package.json')) {
    const pkgManifest = parseNodeProject(currentDir);
    if (pkgManifest && pkgManifest.dependencies.length > 0) {
      results.push(pkgManifest);
    }
  }

  if (fileNames.has('pyproject.toml')) {
    const pyProject = parsePyProjectToml(currentDir);
    if (pyProject && pyProject.dependencies.length > 0) {
      results.push(pyProject);
    }
  } else if (fileNames.has('requirements.txt')) {
    const reqProject = parseRequirementsTxt(currentDir);
    if (reqProject && reqProject.dependencies.length > 0) {
      results.push(reqProject);
    }
  }

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith('.') && entry.name !== '.github') continue;
    if (IGNORED_DIRS.has(entry.name)) continue;
    walkDirectory(path.join(currentDir, entry.name), depth + 1, results);
  }
}

export function parseNodeProject(projectDir) {
  const manifestPath = path.join(projectDir, 'package.json');
  let rawJson;
  let parsed;
  try {
    rawJson = fs.readFileSync(manifestPath, 'utf8');
    parsed = JSON.parse(rawJson);
  } catch {
    return null;
  }

  const lockVersions = readNodeLockVersions(projectDir);
  const deps = [];
  const seen = new Set();

  const sections = [
    ['dependencies', 'runtime'],
    ['devDependencies', 'dev']
  ];

  for (const [field, depGroup] of sections) {
    const groupObj = parsed[field];
    if (!groupObj || typeof groupObj !== 'object') continue;

    for (const [pkgName, rawSpec] of Object.entries(groupObj)) {
      if (typeof rawSpec !== 'string' || seen.has(pkgName)) continue;
      const locked = lockVersions.get(pkgName);
      const normalized = normalizeVersion(locked || rawSpec);
      if (!normalized) continue;

      seen.add(pkgName);
      deps.push({
        ecosystem: 'npm',
        name: pkgName,
        rawSpec,
        resolvedVersion: normalized.normalized,
        depGroup
      });
    }
  }

  const hashInput = JSON.stringify({
    rawJson,
    deps
  });
  const manifestHash = crypto.createHash('sha256').update(hashInput).digest('hex');

  return {
    manifestPath,
    ecosystem: 'npm',
    name: parsed.name || path.basename(projectDir),
    dependencies: deps,
    manifestHash
  };
}

function readNodeLockVersions(projectDir) {
  const map = new Map();
  const packageLockPath = path.join(projectDir, 'package-lock.json');
  if (fs.existsSync(packageLockPath)) {
    try {
      const lock = JSON.parse(fs.readFileSync(packageLockPath, 'utf8'));
      if (lock.packages && typeof lock.packages === 'object') {
        for (const [pkgPath, meta] of Object.entries(lock.packages)) {
          if (!pkgPath.startsWith('node_modules/') || !meta?.version) continue;
          const subPath = pkgPath.slice('node_modules/'.length);
          // 僅取最上層直接安裝之節點，避免巢狀子依賴覆蓋
          if (subPath.includes('node_modules/')) continue;
          map.set(subPath, String(meta.version));
        }
      } else if (lock.dependencies && typeof lock.dependencies === 'object') {
        for (const [pkgName, meta] of Object.entries(lock.dependencies)) {
          if (meta?.version) {
            map.set(pkgName, String(meta.version));
          }
        }
      }
    } catch {
      // 忽略損毀的 lockfile，回退至 package.json 宣告版本
    }
  }
  return map;
}

export function parseRequirementsTxt(projectDir) {
  const manifestPath = path.join(projectDir, 'requirements.txt');
  let rawText;
  try {
    rawText = fs.readFileSync(manifestPath, 'utf8');
  } catch {
    return null;
  }

  const deps = [];
  const seen = new Set();

  for (const rawLine of rawText.split(/\r?\n/)) {
    const noComment = rawLine.split('#')[0].trim();
    if (!noComment || noComment.startsWith('-')) continue;

    // 移除環境標記 (; python_version >= ...)
    const specPart = noComment.split(';')[0].trim();
    const match = specPart.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$/);
    if (!match) continue;

    const pkgName = match[1].toLowerCase();
    const versionConstraint = match[2].trim();
    if (!versionConstraint || seen.has(pkgName)) continue;

    const normalized = normalizeVersion(versionConstraint);
    if (!normalized) continue;

    seen.add(pkgName);
    deps.push({
      ecosystem: 'PyPI',
      name: pkgName,
      rawSpec: versionConstraint,
      resolvedVersion: normalized.normalized,
      depGroup: 'runtime'
    });
  }

  const manifestHash = crypto.createHash('sha256').update(rawText).digest('hex');

  return {
    manifestPath,
    ecosystem: 'PyPI',
    name: `${path.basename(projectDir)} (Python)`,
    dependencies: deps,
    manifestHash
  };
}

export function parsePyProjectToml(projectDir) {
  const manifestPath = path.join(projectDir, 'pyproject.toml');
  let rawText;
  try {
    rawText = fs.readFileSync(manifestPath, 'utf8');
  } catch {
    return null;
  }

  const nameMatch = rawText.match(/^\s*name\s*=\s*["']([^"']+)["']/m);
  const projectName = nameMatch ? nameMatch[1] : `${path.basename(projectDir)} (PyProject)`;

  const deps = [];
  const seen = new Set();

  // 解析 PEP 621 dependencies = [ "requests>=2.28.0", ... ]
  const arrayBlockMatch = rawText.match(/dependencies\s*=\s*\[([\s\S]*?)\]/m);
  if (arrayBlockMatch) {
    const entries = arrayBlockMatch[1].match(/["']([^"']+)["']/g) || [];
    for (const quoted of entries) {
      const item = quoted.slice(1, -1).split(';')[0].trim();
      const m = item.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$/);
      if (!m) continue;
      const pkg = m[1].toLowerCase();
      const spec = m[2].trim();
      const norm = normalizeVersion(spec);
      if (!norm || seen.has(pkg)) continue;
      seen.add(pkg);
      deps.push({
        ecosystem: 'PyPI',
        name: pkg,
        rawSpec: spec,
        resolvedVersion: norm.normalized,
        depGroup: 'runtime'
      });
    }
  }

  // 解析 Poetry 區塊 [tool.poetry.dependencies]
  const poetrySection = rawText.match(/\[tool\.poetry\.dependencies\]([\s\S]*?)(?:\n\[|$)/);
  if (poetrySection) {
    for (const line of poetrySection[1].split(/\r?\n/)) {
      const cleaned = line.split('#')[0].trim();
      if (!cleaned) continue;
      const kv = cleaned.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
      if (!kv) continue;
      const pkg = kv[1].toLowerCase();
      if (pkg === 'python' || seen.has(pkg)) continue;
      let spec = kv[2].trim();
      const inlineVer = spec.match(/version\s*=\s*["']([^"']+)["']/);
      if (inlineVer) {
        spec = inlineVer[1];
      } else {
        spec = spec.replace(/^["']|["']$/g, '');
      }
      const norm = normalizeVersion(spec);
      if (!norm) continue;
      seen.add(pkg);
      deps.push({
        ecosystem: 'PyPI',
        name: pkg,
        rawSpec: spec,
        resolvedVersion: norm.normalized,
        depGroup: 'runtime'
      });
    }
  }

  const manifestHash = crypto.createHash('sha256').update(rawText).digest('hex');

  return {
    manifestPath,
    ecosystem: 'PyPI',
    name: projectName,
    dependencies: deps,
    manifestHash
  };
}

/**
 * 匯出脫敏後的輕量依賴快照，供 GitHub Actions 離機排程使用（不含原始碼與絕對機敏路徑）
 */
export function buildPortableSnapshot(rootsProjects) {
  return {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    projects: rootsProjects.map((p) => ({
      name: p.name,
      ecosystem: p.ecosystem,
      relativeHint: path.basename(path.dirname(p.manifestPath)),
      dependencies: p.dependencies
    }))
  };
}
