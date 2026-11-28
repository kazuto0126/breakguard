import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';

import {
  classifyUpdateDelta,
  compareVersions,
  isNodeEngineCompatible,
  normalizeVersion
} from '../src/version.js';
import { discoverProjectsInRoot } from '../src/scanner.js';
import { parseAtomReleases } from '../src/providers.js';
import { evaluateDependencySignals, extractBreakingClausesSince } from '../src/denoiser.js';
import { createBreakGuardApp } from '../src/server.js';

test('version utilities normalize, compare, and validate Node engines', () => {
  assert.equal(normalizeVersion('^4.17.20').normalized, '4.17.20');
  assert.equal(normalizeVersion('>=2.1.0, <3.0.0').normalized, '2.1.0');
  assert.equal(normalizeVersion('workspace:*'), null);

  assert.equal(compareVersions('2.0.0', '1.9.9'), 1);
  assert.equal(compareVersions('1.2.0', '1.2.0-beta.1'), 1);
  assert.equal(classifyUpdateDelta('1.2.3', '1.2.9'), 'patch');
  assert.equal(classifyUpdateDelta('1.2.3', '1.4.0'), 'minor');
  assert.equal(classifyUpdateDelta('4.1.2', '5.3.0'), 'major');
  assert.equal(classifyUpdateDelta('0.3.1', '0.4.0'), 'ZeroMajorMinorJump');

  assert.equal(isNodeEngineCompatible('>=20.0.0', '24.21.0'), true);
  assert.equal(isNodeEngineCompatible('>=26.0.0', '24.21.0'), false);
  assert.equal(isNodeEngineCompatible('^18.18.0 || >=20.9.0', '24.21.0'), true);
});

test('scanner discovers Node lockfile exact versions and Python manifests', () => {
  const sampleRoot = path.resolve('examples/sample-workspace');
  const projects = discoverProjectsInRoot(sampleRoot);
  assert.equal(projects.length, 2);

  const nodeProj = projects.find((p) => p.ecosystem === 'npm');
  assert.ok(nodeProj);
  const lodash = nodeProj.dependencies.find((d) => d.name === 'lodash');
  const fastQs = nodeProj.dependencies.find((d) => d.name === 'fast-querystring');
  assert.equal(lodash.resolvedVersion, '4.17.20');
  // package.json 為 ^1.1.0，但 package-lock.json 鎖定為 1.1.1，應優先取 lockfile 版本
  assert.equal(fastQs.resolvedVersion, '1.1.1');

  const pyProj = projects.find((p) => p.ecosystem === 'PyPI');
  assert.ok(pyProj);
  assert.equal(pyProj.dependencies.length, 3);
});

test('Atom feed parser and breaking-change denoiser filter routine noise accurately', () => {
  const sampleAtom = `<?xml version="1.0" encoding="UTF-8"?>
  <feed xmlns="http://www.w3.org/2005/Atom">
    <entry>
      <title>v5.0.0</title>
      <updated>2026-05-01T10:00:00Z</updated>
      <link rel="alternate" type="text/html" href="https://github.com/chalk/chalk/releases/tag/v5.0.0"/>
      <content type="html">&lt;h2&gt;Breaking Changes&lt;/h2&gt;&lt;ul&gt;&lt;li&gt;chalk is now pure ESM and dropped CommonJS require support.&lt;/li&gt;&lt;li&gt;Minimum supported Node version is now 18.&lt;/li&gt;&lt;/ul&gt;</content>
    </entry>
  </feed>`;

  const releases = parseAtomReleases(sampleAtom);
  assert.equal(releases.length, 1);
  assert.equal(releases[0].version, '5.0.0');

  const clauses = extractBreakingClausesSince(releases, '4.1.2');
  assert.ok(clauses.some((c) => c.includes('pure ESM')));

  // 確保 "non-breaking changes" 不會被誤判為破壞性變更
  const nonBreakingClauses = extractBreakingClausesSince(
    [
      {
        version: '4.2.0',
        textLines: ['Several minor changes (considered non-breaking changes) are included.']
      }
    ],
    '4.1.2'
  );
  assert.equal(nonBreakingClauses.length, 0);

  // 常規 Patch 更新應被靜默為雜訊，不產生任何干擾信號
  const routineResult = evaluateDependencySignals({
    project: { manifestPath: '/app/package.json', name: 'app' },
    dependency: { ecosystem: 'npm', name: 'fast-querystring', resolvedVersion: '1.1.1' },
    metadata: {
      ecosystem: 'npm',
      name: 'fast-querystring',
      latestVersion: '1.1.3',
      latestPublishedAt: '2026-08-01T00:00:00Z',
      currentDeprecated: '',
      latestDeprecated: '',
      latestNodeEngine: '>=18.0.0'
    },
    vulnerabilities: [],
    releases: [],
    localNodeVersion: '24.21.0'
  });

  assert.equal(routineResult.rawUpdateDetected, true);
  assert.equal(routineResult.suppressedAsNoise, true);
  assert.equal(routineResult.signals.length, 0);
});

test('end-to-end scan engine, deduplicated webhook alerts, and HTTP API lifecycle', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'breakguard-test-'));
  const dbPath = path.join(tempDir, 'test.sqlite');
  let webhookCalls = 0;

  const mockFetch = async (url, options = {}) => {
    const u = String(url);

    if (u === 'https://webhook.local/notify') {
      webhookCalls += 1;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }

    if (u === 'https://api.osv.dev/v1/querybatch') {
      const body = JSON.parse(options.body);
      const results = body.queries.map((q) => {
        if (q.package.name === 'lodash' && q.version === '4.17.20') {
          return { vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] };
        }
        return { vulns: [] };
      });
      return new Response(JSON.stringify({ results }), { status: 200 });
    }

    if (u.includes('api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm')) {
      return new Response(
        JSON.stringify({
          id: 'GHSA-35jh-r3h4-6jhm',
          aliases: ['CVE-2021-23337'],
          summary: 'Command Injection in lodash template function',
          database_specific: { severity: 'HIGH' },
          affected: [{ ranges: [{ events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }],
          references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337' }]
        }),
        { status: 200 }
      );
    }

    if (u.includes('registry.npmjs.org/lodash')) {
      return new Response(
        JSON.stringify({
          'dist-tags': { latest: '4.17.21' },
          time: { '4.17.21': '2025-02-20T00:00:00Z' },
          versions: { '4.17.20': {}, '4.17.21': { engines: { node: '>=12' } } }
        }),
        { status: 200 }
      );
    }

    if (u.includes('registry.npmjs.org/request')) {
      return new Response(
        JSON.stringify({
          'dist-tags': { latest: '2.88.2' },
          time: { '2.88.2': '2020-02-11T00:00:00Z' },
          versions: {
            '2.88.2': { deprecated: 'request has been deprecated, see https://github.com/request/request/issues/3142' }
          }
        }),
        { status: 200 }
      );
    }

    if (u.includes('registry.npmjs.org/chalk')) {
      return new Response(
        JSON.stringify({
          'dist-tags': { latest: '5.3.0' },
          time: { '5.3.0': '2025-06-01T00:00:00Z' },
          repository: { url: 'https://github.com/chalk/chalk.git' },
          versions: { '4.1.2': {}, '5.3.0': { engines: { node: '^12.20.0 || ^14.13.1 || >=16.0.0' } } }
        }),
        { status: 200 }
      );
    }

    if (u.includes('github.com/chalk/chalk/releases.atom')) {
      return new Response(
        `<feed><entry><title>v5.0.0</title><link href="https://github.com/chalk/chalk/releases/tag/v5.0.0"/><content type="html">&lt;p&gt;BREAKING CHANGE: Converted package to pure ESM.&lt;/p&gt;</content></entry></feed>`,
        { status: 200 }
      );
    }

    if (u.includes('registry.npmjs.org/fast-querystring')) {
      return new Response(
        JSON.stringify({
          'dist-tags': { latest: '1.1.2' },
          time: { '1.1.2': '2026-04-01T00:00:00Z' },
          versions: { '1.1.1': {}, '1.1.2': {} }
        }),
        { status: 200 }
      );
    }

    if (u.includes('pypi.org/pypi/urllib3/json')) {
      return new Response(
        JSON.stringify({
          info: { version: '2.2.3', requires_python: '>=3.8' },
          releases: { '1.26.14': [{}], '2.2.3': [{ upload_time_iso_8601: '2026-01-15T00:00:00Z' }] }
        }),
        { status: 200 }
      );
    }

    if (u.includes('pypi.org/pypi/pydantic/json')) {
      return new Response(
        JSON.stringify({
          info: {
            version: '2.9.2',
            requires_python: '>=3.8',
            project_urls: { Source: 'https://github.com/pydantic/pydantic' }
          },
          releases: { '1.10.13': [{}], '2.9.2': [{ upload_time_iso_8601: '2026-03-10T00:00:00Z' }] }
        }),
        { status: 200 }
      );
    }

    if (u.includes('github.com/pydantic/pydantic/releases.atom')) {
      return new Response(
        `<feed><entry><title>v2.0.0</title><link href="https://github.com/pydantic/pydantic/releases/tag/v2.0.0"/><content type="html">&lt;p&gt;Migration Guide: BaseSettings moved to pydantic-settings package.&lt;/p&gt;</content></entry></feed>`,
        { status: 200 }
      );
    }

    if (u.includes('pypi.org/pypi/idna/json')) {
      return new Response(
        JSON.stringify({
          info: { version: '3.10', requires_python: '>=3.6' },
          releases: { '3.7': [{}], '3.10': [{ upload_time_iso_8601: '2026-05-10T00:00:00Z' }] }
        }),
        { status: 200 }
      );
    }

    return new Response('{}', { status: 404 });
  };

  const app = createBreakGuardApp({
    configOverrides: {
      PORT: '0',
      DB_PATH: dbPath,
      WATCH_PATHS: path.resolve('examples/sample-workspace'),
      SCAN_INTERVAL_MINUTES: '0',
      WEBHOOK_URL: 'https://webhook.local/notify',
      WEBHOOK_MIN_SEVERITY: 'high'
    },
    fetchImpl: mockFetch
  });

  async function invokeApp(method, reqPath, jsonBody = undefined) {
    const req = new PassThrough();
    req.method = method;
    req.url = reqPath;
    req.headers = { host: '127.0.0.1:4310' };

    const res = new PassThrough();
    let statusCode = 200;
    const resHeaders = {};
    const chunks = [];

    res.writeHead = (code, headers = {}) => {
      statusCode = code;
      Object.assign(resHeaders, headers);
      return res;
    };
    res.on('data', (c) => chunks.push(Buffer.from(c)));

    const done = new Promise((resolve) => {
      res.on('finish', () => {
        const rawText = Buffer.concat(chunks).toString('utf8');
        resolve({
          status: statusCode,
          headers: resHeaders,
          text: async () => rawText,
          json: async () => JSON.parse(rawText)
        });
      });
    });

    const runPromise = app.handleRequest(req, res);
    if (jsonBody !== undefined) {
      req.end(JSON.stringify(jsonBody));
    } else {
      req.end();
    }
    await runPromise;
    return done;
  }

  try {
    // 第 1 次掃描：應偵測漏洞、棄用、破壞性變更，並將 fast-querystring 與 idna 的無痛更新靜默為雜訊
    const firstStats = await app.engine.runScan('manual');
    assert.equal(firstStats.projectsScanned, 2);
    assert.equal(firstStats.depsChecked, 7);
    assert.equal(firstStats.noiseSuppressed, 2);
    assert.ok(firstStats.actionableSignals >= 4);
    assert.equal(webhookCalls, 1);

    // 第 2 次重複掃描：相同信號指紋不應再次發送重複推播（零通知疲勞）
    const secondStats = await app.engine.runScan('schedule');
    assert.equal(secondStats.newNotifications, 0);
    assert.equal(webhookCalls, 1);

    // 驗證 HTTP 靜態頁面與 API 狀態端點
    const htmlRes = await invokeApp('GET', '/');
    assert.equal(htmlRes.status, 200);
    const htmlText = await htmlRes.text();
    assert.ok(htmlText.includes('BreakGuard'));

    const stateRes = await invokeApp('GET', '/api/state?status=open');
    assert.equal(stateRes.status, 200);
    const stateJson = await stateRes.json();
    assert.equal(stateJson.summary.total_projects, 2);
    assert.ok(stateJson.signals.length >= 4);

    // 驗證信號狀態變更 (Acknowledge)
    const targetFp = stateJson.signals[0].fingerprint;
    const patchRes = await invokeApp('PATCH', `/api/signals/${targetFp}`, {
      status: 'acknowledged'
    });
    assert.equal(patchRes.status, 200);

    const ackStateRes = await invokeApp('GET', '/api/state?status=acknowledged');
    const ackState = await ackStateRes.json();
    assert.equal(ackState.signals.length, 1);
    assert.equal(ackState.signals.at(0).fingerprint, targetFp);

    // 驗證匯出雲端快照端點
    const snapRes = await invokeApp('GET', '/api/snapshot');
    assert.equal(snapRes.status, 200);
    const snapJson = await snapRes.json();
    assert.equal(snapJson.projects.length, 2);
  } finally {
    app.shutdown();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});
