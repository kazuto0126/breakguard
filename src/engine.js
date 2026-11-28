import path from 'node:path';
import { compareVersions } from './version.js';
import { evaluateDependencySignals } from './denoiser.js';
import { dispatchAlerts } from './notifier.js';
import { IntelligenceProvider, runWithConcurrency } from './providers.js';
import { buildPortableSnapshot, discoverProjectsInRoot } from './scanner.js';

export class ScanEngine {
  constructor({ db, config, fetchImpl = globalThis.fetch }) {
    this.db = db;
    this.config = config;
    this.fetchImpl = fetchImpl;
    this.provider = new IntelligenceProvider({
      db,
      cacheTtlMinutes: config.cacheTtlMinutes,
      githubToken: config.githubToken,
      fetchImpl
    });
    this.activeScanPromise = null;
  }

  isScanning() {
    return this.activeScanPromise !== null;
  }

  async runScan(triggerSource = 'manual') {
    if (this.activeScanPromise) {
      return this.activeScanPromise;
    }

    this.activeScanPromise = this.#executeScan(triggerSource).finally(() => {
      this.activeScanPromise = null;
    });
    return this.activeScanPromise;
  }

  async #executeScan(triggerSource) {
    const runId = this.db.startScanRun(triggerSource);
    const stats = {
      runId,
      triggerSource,
      projectsScanned: 0,
      depsChecked: 0,
      rawUpdatesSeen: 0,
      noiseSuppressed: 0,
      actionableSignals: 0,
      newNotifications: 0,
      errorMessage: null
    };

    try {
      const roots = this.db.listWatchedRoots().filter((r) => Boolean(r.enabled));
      const discoveredEntries = [];

      for (const root of roots) {
        const found = discoverProjectsInRoot(root.path);
        const activePaths = found.map((p) => p.manifestPath);
        this.db.pruneMissingProjects(root.id, activePaths);

        for (const proj of found) {
          const dbProj = this.db.upsertProject({
            rootId: root.id,
            manifestPath: proj.manifestPath,
            ecosystem: proj.ecosystem,
            name: proj.name,
            depCount: proj.dependencies.length,
            manifestHash: proj.manifestHash
          });
          this.db.replaceDependencies(dbProj.id, proj.dependencies);
          discoveredEntries.push({
            dbProject: dbProj,
            manifest: proj
          });
        }
        this.db.markRootScanned(root.id, new Date().toISOString());
      }

      stats.projectsScanned = discoveredEntries.length;

      // 彙整所有不重複 (ecosystem, name, resolvedVersion) 以執行單次批次與去重查詢
      const uniqueTupleMap = new Map();
      for (const { manifest } of discoveredEntries) {
        for (const dep of manifest.dependencies) {
          stats.depsChecked += 1;
          const key = `${dep.ecosystem}:${dep.name}@${dep.resolvedVersion}`;
          if (!uniqueTupleMap.has(key)) {
            uniqueTupleMap.set(key, dep);
          }
        }
      }

      const uniqueTuples = [...uniqueTupleMap.values()];
      const vulnMap = await this.provider.queryVulnerabilitiesBatch(uniqueTuples);

      // 針對不重複套件擷取註冊表資訊，僅在存在新版本時才進一步讀取 GitHub Release Atom Feed
      const intelByKey = new Map();
      await runWithConcurrency(uniqueTuples, 6, async (dep) => {
        const key = `${dep.ecosystem}:${dep.name}@${dep.resolvedVersion}`;
        const metadata = await this.provider.fetchPackageMetadata(
          dep.ecosystem,
          dep.name,
          dep.resolvedVersion
        );

        let releases = [];
        if (
          metadata?.repoSlug &&
          metadata?.latestVersion &&
          compareVersions(metadata.latestVersion, dep.resolvedVersion) > 0
        ) {
          releases = await this.provider.fetchGithubReleases(metadata.repoSlug);
        }

        intelByKey.set(key, {
          metadata,
          releases,
          vulnerabilities: vulnMap.get(key) || []
        });
      });

      const allNewlyAlertable = [];

      for (const { dbProject, manifest } of discoveredEntries) {
        const projectSignals = [];

        for (const dep of manifest.dependencies) {
          const key = `${dep.ecosystem}:${dep.name}@${dep.resolvedVersion}`;
          const intel = intelByKey.get(key) || {
            metadata: null,
            releases: [],
            vulnerabilities: []
          };

          const evaluation = evaluateDependencySignals({
            project: manifest,
            dependency: dep,
            metadata: intel.metadata,
            vulnerabilities: intel.vulnerabilities,
            releases: intel.releases,
            localNodeVersion: this.config.localNodeVersion
          });

          if (evaluation.rawUpdateDetected) stats.rawUpdatesSeen += 1;
          if (evaluation.suppressedAsNoise) stats.noiseSuppressed += 1;
          projectSignals.push(...evaluation.signals);
        }

        stats.actionableSignals += projectSignals.length;
        const newlyAlertable = this.db.syncProjectSignals(dbProject.id, projectSignals);
        allNewlyAlertable.push(...newlyAlertable);
      }

      if (allNewlyAlertable.length > 0 && this.config.webhookUrl) {
        try {
          const alertResult = await dispatchAlerts({
            webhookUrl: this.config.webhookUrl,
            minSeverity: this.config.webhookMinSeverity,
            signals: allNewlyAlertable,
            fetchImpl: this.fetchImpl
          });
          if (alertResult.sent) {
            this.db.markSignalsNotified(alertResult.notifiedFingerprints);
            stats.newNotifications = alertResult.notifiedFingerprints.length;
          }
        } catch (notifyErr) {
          // 推播端點異常不應讓本機資料庫結果失效，僅記錄於警告欄位
          stats.errorMessage = `Scan succeeded, webhook failed: ${notifyErr.message}`;
        }
      }

      this.db.finishScanRun(runId, stats);
      return stats;
    } catch (err) {
      stats.errorMessage = err.message;
      this.db.finishScanRun(runId, stats);
      throw err;
    }
  }

  /**
   * 產生脫敏依賴快照供離機 GitHub Actions 定期稽核
   */
  generatePortableSnapshot() {
    const roots = this.db.listWatchedRoots().filter((r) => Boolean(r.enabled));
    const allProjects = [];
    for (const root of roots) {
      allProjects.push(...discoverProjectsInRoot(root.path));
    }
    return buildPortableSnapshot(allProjects);
  }

  /**
   * 無狀態模式：直接針對 snapshot.json 執行雲端排程分析（適用於 GitHub Actions）
   */
  async evaluatePortableSnapshot(snapshotData) {
    const projects = snapshotData?.projects || [];
    const uniqueTupleMap = new Map();
    let depsChecked = 0;

    for (const proj of projects) {
      for (const dep of proj.dependencies || []) {
        depsChecked += 1;
        const key = `${dep.ecosystem}:${dep.name}@${dep.resolvedVersion}`;
        if (!uniqueTupleMap.has(key)) {
          uniqueTupleMap.set(key, dep);
        }
      }
    }

    const uniqueTuples = [...uniqueTupleMap.values()];
    const vulnMap = await this.provider.queryVulnerabilitiesBatch(uniqueTuples);
    const intelByKey = new Map();

    await runWithConcurrency(uniqueTuples, 6, async (dep) => {
      const key = `${dep.ecosystem}:${dep.name}@${dep.resolvedVersion}`;
      const metadata = await this.provider.fetchPackageMetadata(
        dep.ecosystem,
        dep.name,
        dep.resolvedVersion
      );
      let releases = [];
      if (
        metadata?.repoSlug &&
        metadata?.latestVersion &&
        compareVersions(metadata.latestVersion, dep.resolvedVersion) > 0
      ) {
        releases = await this.provider.fetchGithubReleases(metadata.repoSlug);
      }
      intelByKey.set(key, {
        metadata,
        releases,
        vulnerabilities: vulnMap.get(key) || []
      });
    });

    const detectedSignals = [];
    let rawUpdatesSeen = 0;
    let noiseSuppressed = 0;

    for (const proj of projects) {
      const virtualProject = {
        name: proj.name,
        manifestPath: path.posix.join(proj.relativeHint || 'snapshot', proj.name)
      };

      for (const dep of proj.dependencies || []) {
        const key = `${dep.ecosystem}:${dep.name}@${dep.resolvedVersion}`;
        const intel = intelByKey.get(key) || { metadata: null, releases: [], vulnerabilities: [] };
        const evaluation = evaluateDependencySignals({
          project: virtualProject,
          dependency: dep,
          metadata: intel.metadata,
          vulnerabilities: intel.vulnerabilities,
          releases: intel.releases,
          localNodeVersion: this.config.localNodeVersion
        });

        if (evaluation.rawUpdateDetected) rawUpdatesSeen += 1;
        if (evaluation.suppressedAsNoise) noiseSuppressed += 1;
        for (const sig of evaluation.signals) {
          detectedSignals.push({
            ...sig,
            projectName: proj.name
          });
        }
      }
    }

    if (detectedSignals.length > 0 && this.config.webhookUrl) {
      await dispatchAlerts({
        webhookUrl: this.config.webhookUrl,
        minSeverity: this.config.webhookMinSeverity,
        signals: detectedSignals,
        fetchImpl: this.fetchImpl
      });
    }

    return {
      projectsScanned: projects.length,
      depsChecked,
      rawUpdatesSeen,
      noiseSuppressed,
      actionableSignals: detectedSignals.length,
      signals: detectedSignals
    };
  }
}
