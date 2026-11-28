/**
 * SemVer 與 PEP 440 基礎版本正規化、比較與環境約束檢查模組
 */

export function normalizeVersion(raw) {
  if (!raw || typeof raw !== 'string') return null;
  let cleaned = raw.trim();
  // 移除常見範圍前綴 (^, ~, >=, <=, ==, ~=, =, v)
  cleaned = cleaned.replace(/^(?:===|==|~=|>=|<=|>|<|\^|~|=|v)+/i, '').trim();
  // 若為複合條件 (例如 ">=1.2.0, <2.0.0" 或 "^1.0.0 || ^2.0.0")，取最後一個明確基準或第一個最低基準
  if (cleaned.includes('||')) {
    const branches = cleaned.split('||').map((s) => s.trim()).filter(Boolean);
    return normalizeVersion(branches[branches.length - 1]);
  }
  if (cleaned.includes(',')) {
    const firstPart = cleaned.split(',')[0].trim();
    return normalizeVersion(firstPart);
  }
  if (cleaned.includes(' - ')) {
    return normalizeVersion(cleaned.split(' - ')[0]);
  }
  // 忽略 workspace:*, file:, git+, *, latest
  if (
    !cleaned ||
    cleaned === '*' ||
    cleaned === 'latest' ||
    /^(?:workspace:|file:|link:|git\+|http:|https:|npm:)/i.test(raw.trim())
  ) {
    return null;
  }

  const match = cleaned.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?/);
  if (!match) return null;
  const major = Number.parseInt(match[1], 10);
  const minor = match[2] !== undefined ? Number.parseInt(match[2], 10) : 0;
  const patch = match[3] !== undefined ? Number.parseInt(match[3], 10) : 0;
  const prerelease = match[4] || null;
  return {
    major,
    minor,
    patch,
    prerelease,
    normalized: `${major}.${minor}.${patch}${prerelease ? `-${prerelease}` : ''}`
  };
}

export function compareVersions(aRaw, bRaw) {
  const a = typeof aRaw === 'object' && aRaw !== null ? aRaw : normalizeVersion(aRaw);
  const b = typeof bRaw === 'object' && bRaw !== null ? bRaw : normalizeVersion(bRaw);
  if (!a || !b) return 0;
  if (a.major !== b.major) return a.major > b.major ? 1 : -1;
  if (a.minor !== b.minor) return a.minor > b.minor ? 1 : -1;
  if (a.patch !== b.patch) return a.patch > b.patch ? 1 : -1;
  if (!a.prerelease && b.prerelease) return 1;
  if (a.prerelease && !b.prerelease) return -1;
  if (a.prerelease && b.prerelease) {
    return a.prerelease.localeCompare(b.prerelease);
  }
  return 0;
}

export function isStableVersion(raw) {
  const parsed = normalizeVersion(raw);
  if (!parsed) return false;
  if (parsed.prerelease) return false;
  // 排除 PEP 440 預發佈字尾 (例如 2.0a1, 2.0b2, 2.0rc1)
  if (/\d(?:a|b|rc|dev|alpha|beta)\d*$/i.test(String(raw).trim())) return false;
  return true;
}

export function classifyUpdateDelta(currentRaw, latestRaw) {
  const cur = normalizeVersion(currentRaw);
  const lat = normalizeVersion(latestRaw);
  if (!cur || !lat) return 'unknown';
  if (compareVersions(lat, cur) <= 0) return 'none';

  // 0.x 生態慣例：0.minor 躍升常伴隨破壞性變更
  if (cur.major === 0 && lat.major === 0) {
    if (lat.minor > cur.minor) return 'ZeroMajorMinorJump';
    return 'patch';
  }
  if (lat.major > cur.major) return 'major';
  if (lat.minor > cur.minor) return 'minor';
  return 'patch';
}

/**
 * 檢查目標套件的 engines.node 約束是否與本機 Node 版本不相容
 * 支援常見語法：">=20.0.0", "^18.18.0 || >=20.9.0", ">=22"
 */
export function isNodeEngineCompatible(engineRange, localNodeVersion) {
  if (!engineRange || typeof engineRange !== 'string') return true;
  const local = normalizeVersion(localNodeVersion);
  if (!local) return true;

  const orBranches = engineRange.split('||').map((s) => s.trim()).filter(Boolean);
  if (orBranches.length === 0) return true;

  return orBranches.some((branch) => satisfiesSimpleConjunction(branch, local));
}

function satisfiesSimpleConjunction(expr, versionObj) {
  const tokens = expr
    .replace(/,/g, ' ')
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean);

  for (const token of tokens) {
    if (token === '*' || token === 'x') continue;
    if (token.startsWith('>=')) {
      const target = normalizeVersion(token.slice(2));
      if (target && compareVersions(versionObj, target) < 0) return false;
    } else if (token.startsWith('<=')) {
      const target = normalizeVersion(token.slice(2));
      if (target && compareVersions(versionObj, target) > 0) return false;
    } else if (token.startsWith('>')) {
      const target = normalizeVersion(token.slice(1));
      if (target && compareVersions(versionObj, target) <= 0) return false;
    } else if (token.startsWith('<')) {
      const target = normalizeVersion(token.slice(1));
      if (target && compareVersions(versionObj, target) >= 0) return false;
    } else if (token.startsWith('^')) {
      const target = normalizeVersion(token.slice(1));
      if (!target) continue;
      if (compareVersions(versionObj, target) < 0) return false;
      if (versionObj.major !== target.major) return false;
    } else if (token.startsWith('~')) {
      const target = normalizeVersion(token.slice(1));
      if (!target) continue;
      if (compareVersions(versionObj, target) < 0) return false;
      if (versionObj.major !== target.major || versionObj.minor !== target.minor) return false;
    } else if (/^\d+(?:\.x|\.\*)?$/i.test(token)) {
      const major = Number.parseInt(token, 10);
      if (versionObj.major !== major) return false;
    }
  }
  return true;
}
