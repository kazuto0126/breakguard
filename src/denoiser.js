import crypto from 'node:crypto';
import {
  classifyUpdateDelta,
  compareVersions,
  isNodeEngineCompatible,
  isStableVersion,
  normalizeVersion
} from './version.js';

const BREAKING_PATTERNS = [
  /(?<![A-Za-z]-)\bBREAKING(?:\s+CHANGES?)?\b/i,
  /^[*-]?\s*(?:feat|fix|refactor|perf|chore)(?:\([^)]+\))?!:/i,
  /\b(?:removed|dropped)\s+support\s+for\b/i,
  /\bmigration\s+guide\b/i,
  /(?<![A-Za-z]-)\bincompatible\s+with\b/i,
  /\b(?:raise|bump|dropped?)\b.*\bminimum\s+(?:supported\s+)?(?:node|python)\s+version\b/i,
  /\bminimum\s+(?:supported\s+)?(?:node|python)\s+version\b/i
];

const STALE_THRESHOLD_DAYS = 730;

/**
 * 核心降噪引擎：過濾無痛的常規 Patch/Minor 更新，僅提煉需要人類決策的結構化風險信號
 */
export function evaluateDependencySignals({
  project,
  dependency,
  metadata,
  vulnerabilities = [],
  releases = [],
  localNodeVersion = process.versions.node,
  nowMs = Date.now()
}) {
  const signals = [];
  let rawUpdateDetected = false;
  let suppressedAsNoise = false;

  const pkgName = dependency.name;
  const ecosystem = dependency.ecosystem;
  const currentVer = dependency.resolvedVersion;
  const latestVer = metadata?.latestVersion || currentVer;

  const delta = classifyUpdateDelta(currentVer, latestVer);
  if (delta !== 'none' && delta !== 'unknown') {
    rawUpdateDetected = true;
  }

  // 1. 已知安全漏洞信號 (OSV / CVE) — 先依 CVE 別名去重（合併 GHSA / PYSEC 重複條目）
  const dedupedVulns = deduplicateVulnerabilities(vulnerabilities);
  if (dedupedVulns.length > 0) {
    const highestSeverity = dedupedVulns.some((v) => v.severity === 'critical')
      ? 'critical'
      : dedupedVulns.some((v) => v.severity === 'high')
        ? 'high'
        : 'medium';

    const fixedCandidates = dedupedVulns
      .map((v) => v.fixedVersion)
      .filter((ver) => ver && !/^[0-9a-f]{16,}$/i.test(ver) && normalizeVersion(ver))
      .sort((a, b) => compareVersions(a, b));
    const recommendedFix = fixedCandidates[fixedCandidates.length - 1] || latestVer;
    const fixDelta = classifyUpdateDelta(currentVer, recommendedFix);

    const vulnIds = dedupedVulns.map((v) => v.cve || v.id).join(', ');
    const evidence = dedupedVulns.map(
      (v) => `${v.cve || v.id} [${v.severity.toUpperCase()}]: ${v.summary}${v.fixedVersion ? ` (修復版本: >= ${v.fixedVersion})` : ''}`
    );

    const actionAdvice =
      fixDelta === 'patch' || fixDelta === 'minor'
        ? `立即可無痛修補：升級至 ${recommendedFix} 屬於同主版本更新，相容性風險低。`
        : fixDelta === 'major'
          ? `需規劃跨版本修補：最低修復版本 ${recommendedFix} 涉及主版本躍升，升級前請先核對破壞性變更。`
          : `請檢視安全公告：目前鎖定版本 ${currentVer} 受影響，建議升級至 ${recommendedFix} 或評估替代方案。`;

    signals.push({
      fingerprint: computeFingerprint(project.manifestPath, ecosystem, pkgName, 'vulnerability', vulnIds),
      ecosystem,
      packageName: pkgName,
      currentVersion: currentVer,
      targetVersion: recommendedFix,
      category: 'vulnerability',
      severity: highestSeverity,
      title: `${pkgName}@${currentVer} 命中 ${dedupedVulns.length} 項已知安全漏洞 (${vulnIds})`,
      summary: dedupedVulns[0].summary,
      evidence,
      actionAdvice,
      sourceUrl: dedupedVulns[0].url || metadata?.homepage || ''
    });
  }

  // 2. 套件棄用 / 撤回信號 (Deprecated / Yanked / Inactive)
  const deprecationNotice = metadata?.currentDeprecated || metadata?.latestDeprecated || '';
  if (deprecationNotice) {
    signals.push({
      fingerprint: computeFingerprint(project.manifestPath, ecosystem, pkgName, 'deprecated', currentVer),
      ecosystem,
      packageName: pkgName,
      currentVersion: currentVer,
      targetVersion: latestVer,
      category: 'deprecated',
      severity: 'high',
      title: `${pkgName} 已遭官方標記棄用或撤回`,
      summary: deprecationNotice,
      evidence: [`官方註冊表聲明：${deprecationNotice}`],
      actionAdvice: metadata?.currentDeprecated && !metadata?.latestDeprecated
        ? `僅目前鎖定版本 (${currentVer}) 遭標記棄用/撤回，建議升級至最新穩定版 ${latestVer}。`
        : `整個套件已進入棄用狀態，請依據官方聲明遷移至替代套件，避免後續無人修補安全問題。`,
      sourceUrl: metadata?.homepage || ''
    });
  }

  // 3. 執行環境不相容預警 (Engine Drift)
  if (
    ecosystem === 'npm' &&
    metadata?.latestNodeEngine &&
    delta !== 'none' &&
    !isNodeEngineCompatible(metadata.latestNodeEngine, localNodeVersion)
  ) {
    signals.push({
      fingerprint: computeFingerprint(
        project.manifestPath,
        ecosystem,
        pkgName,
        'engine_incompatible',
        latestVer
      ),
      ecosystem,
      packageName: pkgName,
      currentVersion: currentVer,
      targetVersion: latestVer,
      category: 'engine_incompatible',
      severity: 'high',
      title: `${pkgName} 最新版 (${latestVer}) 與本機 Node.js v${localNodeVersion} 不相容`,
      summary: `上游最新版本要求 engines.node 為 "${metadata.latestNodeEngine}"，直接升級將導致安裝或執行失敗。`,
      evidence: [
        `本機執行環境：Node.js v${localNodeVersion}`,
        `${pkgName}@${latestVer} 宣告約束：engines.node = "${metadata.latestNodeEngine}"`
      ],
      actionAdvice: `暫緩升級至 ${latestVer}，或先將本機與部署環境的 Node.js 升級至符合 "${metadata.latestNodeEngine}" 的版本。`,
      sourceUrl: metadata?.homepage || ''
    });
  }

  // 4. 破壞性更新提煉 (Major 版本躍升 / 0.x 次版本躍升 / Changelog 明示 BREAKING CHANGE)
  const breakingClauses = extractBreakingClausesSince(releases, currentVer);
  const isMajorOrZeroJump =
    (delta === 'major' || delta === 'ZeroMajorMinorJump') && isStableVersion(latestVer);

  if (isMajorOrZeroJump || (delta !== 'none' && breakingClauses.length > 0)) {
    const evidence =
      breakingClauses.length > 0
        ? breakingClauses.slice(0, 6)
        : [
            `版本由 ${currentVer} 跨越至 ${latestVer}（${
              delta === 'ZeroMajorMinorJump' ? '0.x 開發期次版本躍升' : '主版本號變更'
            }），依語意化版本規範預設包含不相容 API 異動。`
          ];

    if (metadata?.latestNodeEngine) {
      evidence.push(`最新版環境要求：Node ${metadata.latestNodeEngine}`);
    }
    if (metadata?.requiresPython) {
      evidence.push(`最新版環境要求：Python ${metadata.requiresPython}`);
    }

    const latestMatchingRelease = releases.find(
      (r) => r.version && compareVersions(r.version, currentVer) > 0
    );

    signals.push({
      fingerprint: computeFingerprint(project.manifestPath, ecosystem, pkgName, 'breaking_major', latestVer),
      ecosystem,
      packageName: pkgName,
      currentVersion: currentVer,
      targetVersion: latestVer,
      category: 'breaking_major',
      severity: breakingClauses.length > 0 ? 'high' : 'medium',
      title:
        breakingClauses.length > 0
          ? `${pkgName} 發佈含破壞性變更的新版本 (${currentVer} -> ${latestVer})`
          : `${pkgName} 出現跨主版本更新 (${currentVer} -> ${latestVer})`,
      summary:
        breakingClauses[0] ||
        `上游已釋出跨主版本 ${latestVer}，常規自動更新已被攔截，建議排程檢視遷移影響。`,
      evidence,
      actionAdvice: `請勿盲目執行強制升級；對照佐證清單檢查專案內呼叫點後，再於獨立分支測試升級至 ${latestVer}。`,
      sourceUrl: latestMatchingRelease?.url || metadata?.homepage || ''
    });
  }

  // 5. 長期停滯 / 維護異常預警 (超過 2 年未更新且仍處於 0.x 或無任何後續維護)
  if (!deprecationNotice && metadata?.latestPublishedAt) {
    const publishedMs = Date.parse(metadata.latestPublishedAt);
    if (!Number.isNaN(publishedMs)) {
      const ageDays = Math.floor((nowMs - publishedMs) / (1000 * 60 * 60 * 24));
      const curParsed = normalizeVersion(currentVer);
      if (ageDays > STALE_THRESHOLD_DAYS && curParsed && curParsed.major === 0) {
        signals.push({
          fingerprint: computeFingerprint(project.manifestPath, ecosystem, pkgName, 'unmaintained', latestVer),
          ecosystem,
          packageName: pkgName,
          currentVersion: currentVer,
          targetVersion: latestVer,
          category: 'unmaintained',
          severity: 'medium',
          title: `${pkgName} 已超過 ${Math.floor(ageDays / 365)} 年未發佈更新且停留在 0.x 階段`,
          summary: `最後一次公開發佈時間為 ${metadata.latestPublishedAt.slice(0, 10)}（距今 ${ageDays} 天）。`,
          evidence: [
            `最後發佈版本：${latestVer} (${metadata.latestPublishedAt.slice(0, 10)})`,
            `套件長期停留在 0.x 未進入穩定版，潛在相容性與棄用風險較高`
          ],
          actionAdvice: `若此套件位於核心資料路徑，建議盤點是否有活躍維護的替代方案。`,
          sourceUrl: metadata?.homepage || ''
        });
      }
    }
  }

  // 若上游確實有新版本，但未觸發任何高價值風險條件 -> 列為成功攔截的「無痛雜訊」
  if (rawUpdateDetected && signals.length === 0) {
    suppressedAsNoise = true;
  }

  return {
    rawUpdateDetected,
    suppressedAsNoise,
    signals
  };
}

export function extractBreakingClausesSince(releases, currentVersion) {
  if (!Array.isArray(releases) || !releases.length) return [];
  const clauses = [];
  const seenText = new Set();

  for (const rel of releases) {
    if (rel.version && compareVersions(rel.version, currentVersion) <= 0) {
      continue;
    }

    const lines = rel.textLines || [];
    let inBreakingSection = false;

    for (const line of lines) {
      // 偵測是否進入 Breaking Changes 段落標題
      if (/^(?:#+\s*)?(?:BREAKING\s+CHANGES?|Migration(?:\s+Guide)?|Incompatible\s+Changes?)\b[:\s]*$/i.test(line)) {
        inBreakingSection = true;
        continue;
      }
      // 遇到下一個無關段落標題則結束擷取
      if (inBreakingSection && /^(?:Bug\s*Fixes|Features|Documentation|Contributors|Chores|Full\s+Changelog)\b/i.test(line)) {
        inBreakingSection = false;
      }

      const matchesPattern = BREAKING_PATTERNS.some((re) => re.test(line));
      if ((inBreakingSection && line.startsWith('- ')) || matchesPattern) {
        const cleaned = line.replace(/^[-*]\s*/, '').trim();
        if (cleaned.length >= 10 && cleaned.length <= 240 && !seenText.has(cleaned)) {
          seenText.add(cleaned);
          const prefix = rel.version ? `[v${rel.version}] ` : '';
          clauses.push(`${prefix}${cleaned}`);
        }
      }
      if (clauses.length >= 8) break;
    }
    if (clauses.length >= 8) break;
  }

  return clauses;
}

function deduplicateVulnerabilities(vulns) {
  const rank = { critical: 3, high: 2, medium: 1 };
  const map = new Map();
  for (const v of vulns) {
    const cleanFixed =
      v.fixedVersion && !/^[0-9a-f]{16,}$/i.test(v.fixedVersion) && normalizeVersion(v.fixedVersion)
        ? v.fixedVersion
        : null;
    const key = v.cve || v.id;
    const existing = map.get(key);
    if (!existing) {
      map.set(key, { ...v, fixedVersion: cleanFixed });
      continue;
    }
    if ((rank[v.severity] || 0) > (rank[existing.severity] || 0)) {
      existing.severity = v.severity;
    }
    if (
      cleanFixed &&
      (!existing.fixedVersion || compareVersions(cleanFixed, existing.fixedVersion) > 0)
    ) {
      existing.fixedVersion = cleanFixed;
    }
  }
  return [...map.values()];
}

function computeFingerprint(manifestPath, ecosystem, pkgName, category, discriminator) {
  return crypto
    .createHash('sha256')
    .update(`${manifestPath}|${ecosystem}|${pkgName}|${category}|${discriminator}`)
    .digest('hex')
    .slice(0, 24);
}
