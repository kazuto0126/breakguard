import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, PROJECT_ROOT } from './config.js';
import { BreakGuardDB } from './db.js';
import { ScanEngine } from './engine.js';

async function main() {
  const args = process.argv.slice(2);
  const subcommand = args[0] || 'scan';
  const strict = args.includes('--strict');
  const jsonOutput = args.includes('--json');

  const config = loadConfig();
  const db = new BreakGuardDB(subcommand === 'scan-snapshot' ? ':memory:' : config.dbPath);
  db.ensureWatchedRoots(config.watchPaths);

  const engine = new ScanEngine({ db, config });

  try {
    if (subcommand === 'snapshot') {
      const outArgIdx = args.indexOf('--out');
      const outPath =
        outArgIdx !== -1 && args[outArgIdx + 1]
          ? path.resolve(process.cwd(), args[outArgIdx + 1])
          : path.join(PROJECT_ROOT, 'breakguard-snapshot.json');

      const snapshot = engine.generatePortableSnapshot();
      fs.writeFileSync(outPath, JSON.stringify(snapshot, null, 2), 'utf8');
      console.log(`Snapshot written to ${outPath} (${snapshot.projects.length} projects)`);
      return;
    }

    if (subcommand === 'scan-snapshot') {
      const fileIdx = args.indexOf('--file');
      const filePath =
        fileIdx !== -1 && args[fileIdx + 1]
          ? path.resolve(process.cwd(), args[fileIdx + 1])
          : path.join(PROJECT_ROOT, 'breakguard-snapshot.json');

      if (!fs.existsSync(filePath)) {
        console.error(`Snapshot file not found: ${filePath}`);
        process.exitCode = 1;
        return;
      }

      const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
      const report = await engine.evaluatePortableSnapshot(raw);
      printReport(report, report.signals, jsonOutput);
      if (strict && report.signals.some((s) => s.severity === 'critical' || s.severity === 'high')) {
        process.exitCode = 2;
      }
      return;
    }

    // 預設單鍵觸發本機掃描
    const stats = await engine.runScan('cli');
    const openSignals = db.listSignals({ status: 'open' });
    printReport(stats, openSignals, jsonOutput);

    if (strict && openSignals.some((s) => s.severity === 'critical' || s.severity === 'high')) {
      process.exitCode = 2;
    }
  } finally {
    db.close();
  }
}

function printReport(stats, signals, asJson) {
  if (asJson) {
    console.log(JSON.stringify({ stats, signals }, null, 2));
    return;
  }

  console.log('============================================================');
  console.log('BreakGuard 本機依賴異動與降噪稽核報告');
  console.log('============================================================');
  console.log(`掃描專案數       : ${stats.projectsScanned}`);
  console.log(`檢查依賴總數     : ${stats.depsChecked}`);
  console.log(`偵測上游新版本數 : ${stats.rawUpdatesSeen}`);
  console.log(`自動靜默一般更新 : ${stats.noiseSuppressed}`);
  console.log(`需關注高價值信號 : ${signals.length}`);
  console.log('------------------------------------------------------------');

  if (signals.length === 0) {
    console.log('目前無高風險安全漏洞、套件棄用或破壞性更新信號。');
    return;
  }

  for (const sig of signals) {
    const projLabel = sig.project_name || sig.projectName || 'Project';
    const curVer = sig.current_version || sig.currentVersion || '-';
    const tgtVer = sig.target_version || sig.targetVersion || '-';
    const advice = sig.action_advice || sig.actionAdvice || '-';
    console.log(`[${sig.severity.toUpperCase()}] [${sig.category}] (${projLabel}) ${sig.title}`);
    console.log(`  目前鎖定: ${curVer}  |  目標/最新: ${tgtVer}`);
    console.log(`  決策建議: ${advice}`);
    for (const ev of (sig.evidence || []).slice(0, 3)) {
      console.log(`    - ${ev}`);
    }
    console.log('');
  }
}

main().catch((err) => {
  console.error(`BreakGuard CLI Error: ${err.message}`);
  process.exitCode = 1;
});
