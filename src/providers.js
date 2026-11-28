import { isStableVersion, normalizeVersion } from './version.js';

const REQUEST_TIMEOUT_MS = 12_000;
const CONCURRENCY_LIMIT = 6;

export class IntelligenceProvider {
  constructor({ db, cacheTtlMinutes = 360, githubToken = '', fetchImpl = globalThis.fetch }) {
    this.db = db;
    this.ttlMs = cacheTtlMinutes * 60 * 1000;
    this.githubToken = githubToken;
    this.fetchImpl = fetchImpl;
  }

  async fetchJsonCached(cacheKey, url, options = {}) {
    const cached = this.db.getCache(cacheKey, false);
    if (cached !== null) {
      return cached;
    }

    try {
      const response = await this.fetchImpl(url, {
        ...options,
        headers: {
          'User-Agent': 'BreakGuard/1.0 (Local-Dependency-Denoiser)',
          Accept: 'application/json',
          ...(options.headers || {})
        },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
      });

      if (!response.ok) {
        if (response.status === 404) {
          this.db.setCache(cacheKey, { notFound: true }, this.ttlMs);
          return { notFound: true };
        }
        throw new Error(`HTTP ${response.status} from ${url}`);
      }

      const data = await response.json();
      this.db.setCache(cacheKey, data, this.ttlMs);
      return data;
    } catch (err) {
      // 若網路暫時離線或超時，優先回退至過期快取以確保穩定性
      const stale = this.db.getCache(cacheKey, true);
      if (stale !== null) return stale;
      throw new Error(`Failed fetching ${url}: ${err.message}`, { cause: err });
    }
  }

  async fetchTextCached(cacheKey, url, headers = {}) {
    const cached = this.db.getCache(cacheKey, false);
    if (cached !== null && typeof cached.text === 'string') {
      return cached.text;
    }

    try {
      const response = await this.fetchImpl(url, {
        headers: {
          'User-Agent': 'BreakGuard/1.0 (Local-Dependency-Denoiser)',
          ...headers
        },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
      });

      if (!response.ok) {
        this.db.setCache(cacheKey, { text: '' }, Math.min(this.ttlMs, 30 * 60 * 1000));
        return '';
      }

      const text = await response.text();
      this.db.setCache(cacheKey, { text }, this.ttlMs);
      return text;
    } catch {
      const stale = this.db.getCache(cacheKey, true);
      return stale?.text || '';
    }
  }

  /**
   * 使用 OSV.dev 官方批次端點一次查詢所有套件漏洞，避免 N+1 API 請求
   */
  async queryVulnerabilitiesBatch(depTuples) {
    const resultMap = new Map();
    if (!depTuples.length) return resultMap;

    const uncachedIndices = [];
    const queries = [];

    depTuples.forEach((tuple, idx) => {
      const key = `${tuple.ecosystem}:${tuple.name}@${tuple.resolvedVersion}`;
      const cached = this.db.getCache(`osv:${key}`, false);
      if (cached !== null) {
        resultMap.set(key, cached);
      } else {
        uncachedIndices.push({ idx, key, tuple });
        queries.push({
          version: tuple.resolvedVersion,
          package: {
            name: tuple.name,
            ecosystem: tuple.ecosystem
          }
        });
      }
    });

    if (queries.length === 0) {
      return resultMap;
    }

    // OSV querybatch 每次上限 1000 筆，分批處理
    const chunkSize = 500;
    for (let i = 0; i < queries.length; i += chunkSize) {
      const batchQueries = queries.slice(i, i + chunkSize);
      const batchMeta = uncachedIndices.slice(i, i + chunkSize);

      try {
        const res = await this.fetchImpl('https://api.osv.dev/v1/querybatch', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'User-Agent': 'BreakGuard/1.0'
          },
          body: JSON.stringify({ queries: batchQueries }),
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });

        if (!res.ok) {
          throw new Error(`OSV querybatch HTTP ${res.status}`);
        }

        const payload = await res.json();
        const results = payload.results || [];

        // 收集所有不重複 vuln ID 並補齊詳細資料
        const vulnIds = new Set();
        for (const entry of results) {
          for (const v of entry.vulns || []) {
            if (v.id) vulnIds.add(v.id);
          }
        }

        const vulnDetailMap = await this.hydrateVulnDetails([...vulnIds]);

        results.forEach((entry, localIdx) => {
          const { key } = batchMeta[localIdx];
          const hydrated = (entry.vulns || [])
            .map((v) => vulnDetailMap.get(v.id))
            .filter(Boolean);
          this.db.setCache(`osv:${key}`, hydrated, this.ttlMs);
          resultMap.set(key, hydrated);
        });
      } catch {
        // 批次失敗時保留空陣列避免中斷整體掃描
        for (const { key } of batchMeta) {
          const stale = this.db.getCache(`osv:${key}`, true);
          resultMap.set(key, stale || []);
        }
      }
    }

    return resultMap;
  }

  async hydrateVulnDetails(vulnIds) {
    const details = new Map();
    await runWithConcurrency(vulnIds, CONCURRENCY_LIMIT, async (id) => {
      try {
        const raw = await this.fetchJsonCached(
          `osv:vuln:${id}`,
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`
        );
        if (raw && !raw.notFound) {
          details.set(id, simplifyOsvVuln(raw));
        }
      } catch {
        // 單筆漏洞詳情失敗不阻斷整體流程
      }
    });
    return details;
  }

  async fetchPackageMetadata(ecosystem, pkgName, currentVersion) {
    if (ecosystem === 'npm') {
      return this.fetchNpmMetadata(pkgName, currentVersion);
    }
    if (ecosystem === 'PyPI') {
      return this.fetchPypiMetadata(pkgName, currentVersion);
    }
    return null;
  }

  async fetchNpmMetadata(pkgName, currentVersion) {
    const encoded = pkgName.startsWith('@')
      ? `@${encodeURIComponent(pkgName.slice(1))}`
      : encodeURIComponent(pkgName);

    const cacheKey = `npm:meta:${pkgName}`;
    let compact = this.db.getCache(cacheKey, false);

    if (!compact) {
      try {
        const raw = await this.fetchJsonCached(
          `npm:raw:${pkgName}`,
          `https://registry.npmjs.org/${encoded}`
        );
        if (!raw || raw.notFound) return null;

        const latestTag = raw['dist-tags']?.latest || findLatestStableKey(Object.keys(raw.versions || {}));
        const latestVerObj = (latestTag && raw.versions?.[latestTag]) || {};
        const currentVerObj = raw.versions?.[currentVersion] || {};
        const timeMap = raw.time || {};

        compact = {
          ecosystem: 'npm',
          name: pkgName,
          latestVersion: latestTag || currentVersion,
          latestPublishedAt: (latestTag && timeMap[latestTag]) || timeMap.modified || null,
          currentDeprecated: currentVerObj.deprecated || '',
          latestDeprecated: latestVerObj.deprecated || '',
          latestNodeEngine: latestVerObj.engines?.node || '',
          repoSlug: extractGithubSlug(latestVerObj.repository || raw.repository || raw.homepage),
          homepage: latestVerObj.homepage || raw.homepage || `https://www.npmjs.com/package/${pkgName}`
        };
        this.db.setCache(cacheKey, compact, this.ttlMs);
      } catch {
        return null;
      }
    }

    return compact;
  }

  async fetchPypiMetadata(pkgName, currentVersion) {
    const cacheKey = `pypi:meta:${pkgName}`;
    let compact = this.db.getCache(cacheKey, false);

    if (!compact) {
      try {
        const raw = await this.fetchJsonCached(
          `pypi:raw:${pkgName}`,
          `https://pypi.org/pypi/${encodeURIComponent(pkgName)}/json`
        );
        if (!raw || raw.notFound || !raw.info) return null;

        const info = raw.info;
        const releases = raw.releases || {};
        const latestVersion = info.version || findLatestStableKey(Object.keys(releases));
        const latestFiles = releases[latestVersion] || [];
        const currentFiles = releases[currentVersion] || [];

        const latestPublishedAt =
          latestFiles[0]?.upload_time_iso_8601 || latestFiles[0]?.upload_time || null;

        const currentYanked =
          currentFiles.length > 0 && currentFiles.every((f) => Boolean(f.yanked))
            ? currentFiles[0]?.yanked_reason || '此版本已遭維護者於 PyPI 標記撤回 (Yanked)'
            : '';

        const isInactive = (info.classifiers || []).some((c) =>
          c.includes('Development Status :: 7 - Inactive')
        );

        compact = {
          ecosystem: 'PyPI',
          name: pkgName,
          latestVersion: latestVersion || currentVersion,
          latestPublishedAt,
          currentDeprecated: currentYanked,
          latestDeprecated: isInactive ? 'PyPI 分類標記為 Development Status :: 7 - Inactive（停止維護）' : '',
          requiresPython: info.requires_python || '',
          repoSlug: extractGithubSlug(info.project_urls || info.home_page),
          homepage: info.package_url || info.home_page || `https://pypi.org/project/${pkgName}/`
        };
        this.db.setCache(cacheKey, compact, this.ttlMs);
      } catch {
        return null;
      }
    }

    return compact;
  }

  /**
   * 透過免認證的 GitHub Atom Feed 擷取最近發佈紀錄，徹底避開未認證 REST API 60 次/小時限制
   */
  async fetchGithubReleases(repoSlug) {
    if (!repoSlug) return [];
    const cacheKey = `gh:releases:${repoSlug}`;
    const cached = this.db.getCache(cacheKey, false);
    if (cached !== null) return cached;

    const headers = {
      Accept: 'application/atom+xml, application/xml, text/xml'
    };
    if (this.githubToken) {
      headers.Authorization = `Bearer ${this.githubToken}`;
    }

    const xml = await this.fetchTextCached(
      `gh:atom:${repoSlug}`,
      `https://github.com/${repoSlug}/releases.atom`,
      headers
    );

    if (!xml) {
      this.db.setCache(cacheKey, [], Math.min(this.ttlMs, 60 * 60 * 1000));
      return [];
    }

    const parsed = parseAtomReleases(xml);
    this.db.setCache(cacheKey, parsed, this.ttlMs);
    return parsed;
  }
}

export function parseAtomReleases(xml) {
  const entries = [];
  const entryRegex = /<entry>([\s\S]*?)<\/entry>/gi;
  let match;

  while ((match = entryRegex.exec(xml)) !== null) {
    const block = match[1];
    const title = decodeXmlEntities(extractTag(block, 'title')).trim();
    const updated = extractTag(block, 'updated').trim();
    const linkMatch = block.match(/<link[^>]+href=["']([^"']+)["']/i);
    const url = linkMatch ? decodeXmlEntities(linkMatch[1]) : '';
    const contentRaw = extractTag(block, 'content');
    const plainContent = stripHtmlToLines(decodeXmlEntities(contentRaw));

    // 從連結尾端或標題推斷版本號
    let tagCandidate = '';
    if (url.includes('/releases/tag/')) {
      tagCandidate = decodeURIComponent(url.split('/releases/tag/')[1] || '');
    }
    const versionObj = normalizeVersion(tagCandidate) || extractVersionFromTitle(title);

    entries.push({
      title: title || tagCandidate,
      version: versionObj ? versionObj.normalized : null,
      updatedAt: updated || null,
      url,
      textLines: plainContent
    });
  }

  return entries;
}

function extractTag(xmlBlock, tagName) {
  const re = new RegExp(`<${tagName}[^>]*>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const m = xmlBlock.match(re);
  return m ? m[1] : '';
}

function extractVersionFromTitle(title) {
  if (!title) return null;
  const m = title.match(/v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)/);
  return m ? normalizeVersion(m[1]) : null;
}

function decodeXmlEntities(str) {
  if (!str) return '';
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(Number.parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(Number.parseInt(dec, 10)))
    .replace(/&amp;/g, '&');
}

function stripHtmlToLines(html) {
  if (!html) return [];
  const withBreaks = html
    .replace(/<\/(?:p|li|h[1-6]|div|tr|blockquote|pre)>/gi, '\n')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<li[^>]*>/gi, '- ')
    .replace(/<[^>]+>/g, ' ');

  return decodeXmlEntities(withBreaks)
    .split(/\r?\n/)
    .map((line) => line.replace(/\s+/g, ' ').trim())
    .filter(Boolean);
}

export function extractGithubSlug(repoField) {
  if (!repoField) return null;
  const candidates = [];
  if (typeof repoField === 'string') {
    candidates.push(repoField);
  } else if (typeof repoField === 'object') {
    for (const val of Object.values(repoField)) {
      if (typeof val === 'string') candidates.push(val);
    }
  }

  for (const raw of candidates) {
    // 支援 github:owner/repo 或各種 github.com URL
    const shortMatch = raw.match(/^github:([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)$/i);
    if (shortMatch) return shortMatch[1].replace(/\.git$/i, '');

    const urlMatch = raw.match(/github\.com[/:]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/i);
    if (urlMatch) {
      const owner = urlMatch[1];
      const repo = urlMatch[2].replace(/\.git$/i, '').replace(/#.*$/, '');
      if (owner && repo && owner !== 'sponsors') {
        return `${owner}/${repo}`;
      }
    }
  }
  return null;
}

function findLatestStableKey(versions) {
  const stables = versions.filter((v) => isStableVersion(v));
  if (!stables.length) return versions[versions.length - 1] || null;
  return stables[stables.length - 1];
}

function simplifyOsvVuln(raw) {
  const aliases = raw.aliases || [];
  const cve = aliases.find((a) => a.startsWith('CVE-')) || raw.id;
  const fixedVersions = [];

  for (const aff of raw.affected || []) {
    for (const rng of aff.ranges || []) {
      if (rng.type === 'GIT') continue;
      for (const ev of rng.events || []) {
        if (ev.fixed && !/^[0-9a-f]{16,}$/i.test(ev.fixed) && normalizeVersion(ev.fixed)) {
          fixedVersions.push(ev.fixed);
        }
      }
    }
  }

  const dbSeverity = String(raw.database_specific?.severity || '').toUpperCase();
  let severity = 'high';
  if (dbSeverity === 'CRITICAL') severity = 'critical';
  else if (dbSeverity === 'MODERATE' || dbSeverity === 'MEDIUM' || dbSeverity === 'LOW') {
    severity = 'medium';
  } else if (Array.isArray(raw.severity)) {
    const cvss = raw.severity.find((s) => s.score)?.score || '';
    if (cvss.includes('9.') || cvss.includes('10.')) severity = 'critical';
  }

  const refUrl =
    raw.references?.find((r) => r.type === 'ADVISORY')?.url ||
    raw.references?.[0]?.url ||
    `https://osv.dev/vulnerability/${raw.id}`;

  return {
    id: raw.id,
    cve,
    summary: raw.summary || raw.details?.slice(0, 180) || `已知安全漏洞 (${raw.id})`,
    severity,
    fixedVersion: fixedVersions[0] || null,
    url: refUrl
  };
}

export async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let cursor = 0;

  async function next() {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx], idx);
    }
  }

  const runners = Array.from({ length: Math.min(limit, items.length) }, () => next());
  await Promise.all(runners);
  return results;
}
