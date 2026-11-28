const CATEGORY_LABELS = {
  vulnerability: '安全漏洞 (OSV/CVE)',
  deprecated: '官方棄用 / 撤回',
  engine_incompatible: '環境不相容',
  breaking_major: '破壞性版本變更',
  unmaintained: '長期停滯維護'
};

const SEVERITY_NUMERIC = {
  critical: 3,
  high: 2,
  medium: 1
};

const collator = new Intl.Collator('zh-Hant', { numeric: true, sensitivity: 'base' });
const dateFormatter = new Intl.DateTimeFormat('zh-TW', {
  dateStyle: 'short',
  timeStyle: 'short'
});

const elements = {
  runtimeBadge: document.getElementById('runtime-badge'),
  triggerScanBtn: document.getElementById('trigger-scan-btn'),
  openRootDialogBtn: document.getElementById('open-root-dialog-btn'),

  metricOpenTotal: document.getElementById('metric-open-total'),
  metricSeverityBreakdown: document.getElementById('metric-severity-breakdown'),
  metricNoiseSuppressed: document.getElementById('metric-noise-suppressed'),
  metricRawUpdates: document.getElementById('metric-raw-updates'),
  metricProjectsDeps: document.getElementById('metric-projects-deps'),
  metricLastScan: document.getElementById('metric-last-scan'),
  metricAutomationMode: document.getElementById('metric-automation-mode'),
  metricAutomationDetail: document.getElementById('metric-automation-detail'),

  filterStatus: document.getElementById('filter-status'),
  filterSeverity: document.getElementById('filter-severity'),
  filterCategory: document.getElementById('filter-category'),
  filterProject: document.getElementById('filter-project'),

  signalsTable: document.getElementById('signals-table'),
  signalsTbody: document.getElementById('signals-tbody'),
  signalsEmptyHint: document.getElementById('signals-empty-hint'),
  sortStatus: document.getElementById('sort-status'),

  rootsList: document.getElementById('roots-list'),
  projectsList: document.getElementById('projects-list'),
  runsList: document.getElementById('runs-list'),

  signalDialog: document.getElementById('signal-dialog'),
  dialogMeta: document.getElementById('dialog-meta'),
  dialogTitle: document.getElementById('dialog-title'),
  dialogProject: document.getElementById('dialog-project'),
  dialogManifest: document.getElementById('dialog-manifest'),
  dialogCurrentVer: document.getElementById('dialog-current-ver'),
  dialogTargetVer: document.getElementById('dialog-target-ver'),
  dialogAdvice: document.getElementById('dialog-advice'),
  dialogEvidence: document.getElementById('dialog-evidence'),
  dialogSourceLink: document.getElementById('dialog-source-link'),

  rootDialog: document.getElementById('root-dialog'),
  addRootForm: document.getElementById('add-root-form'),
  rootPathInput: document.getElementById('root-path-input'),
  rootLabelInput: document.getElementById('root-label-input'),
  rootFormError: document.getElementById('root-form-error'),
  submitRootBtn: document.getElementById('submit-root-btn')
};

let activeDialogFingerprint = null;
let pollTimer = null;

function initScrollBarFallback() {
  if (!CSS.supports('container-type', 'scroll-state')) {
    const bar = document.querySelector('.top-bar');
    let lastY = scrollY;
    addEventListener(
      'scroll',
      () => {
        const y = Math.max(0, Math.min(scrollY, document.documentElement.scrollHeight - innerHeight));
        if (y === lastY) return;
        bar?.classList.toggle('is-hidden', y > lastY && y > bar.offsetHeight);
        lastY = y;
      },
      { passive: true }
    );
  }
}

function initDialogLightDismissFallback(dialogEl) {
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    dialogEl.addEventListener('click', (event) => {
      if (event.target !== dialogEl) return;
      const rect = dialogEl.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) {
        dialogEl.close();
      }
    });
  }
}

function initSortableTable() {
  const table = elements.signalsTable;

  table.addEventListener('command', (event) => {
    if (event.command === '--sort') {
      sortByHeaderButton(event.source);
    }
  });

  if (!('commandForElement' in HTMLButtonElement.prototype)) {
    for (const button of table.tHead.querySelectorAll('button[command="--sort"]')) {
      button.addEventListener('click', () => sortByHeaderButton(button));
    }
  }
}

function sortByHeaderButton(button) {
  const th = button.closest('th');
  if (!th) return;
  const currentSort = th.getAttribute('aria-sort');
  const direction = currentSort === 'ascending' ? 'descending' : 'ascending';

  for (const header of elements.signalsTable.tHead.rows[0].cells) {
    header.removeAttribute('aria-sort');
  }
  th.setAttribute('aria-sort', direction);

  const rows = [...elements.signalsTbody.rows];
  if (rows.length <= 1) return;

  const colIdx = th.cellIndex;
  const colType = th.dataset.type || 'text';
  const factor = direction === 'ascending' ? 1 : -1;

  const decorated = rows.map((row) => {
    const cell = row.cells[colIdx];
    const raw = cell?.dataset.value ?? cell?.textContent.trim() ?? '';
    return {
      row,
      val: colType === 'number' ? Number(raw) || 0 : raw
    };
  });

  decorated.sort((a, b) =>
    factor * (colType === 'number' ? a.val - b.val : collator.compare(a.val, b.val))
  );

  const orderedRows = decorated.map((d) => d.row);
  reorderTableRows(elements.signalsTable, elements.signalsTbody, orderedRows);

  const colLabel = button.textContent.trim();
  const dirLabel = direction === 'ascending' ? '由小至大' : '由大至小';
  elements.sortStatus.textContent = `已依「${colLabel}」${dirLabel}排序，共 ${orderedRows.length} 筆信號`;
}

function reorderTableRows(table, tbody, orderedRows) {
  const applyMove = () => {
    const move = Object.hasOwn(Element.prototype, 'moveBefore')
      ? (node) => tbody.moveBefore(node, null)
      : (node) => tbody.append(node);
    for (const row of orderedRows) {
      move(row);
    }
  };

  if (orderedRows.length < 150 && table.startViewTransition) {
    table.startViewTransition(applyMove);
  } else if (orderedRows.length < 150 && document.startViewTransition) {
    document.startViewTransition(applyMove);
  } else {
    applyMove();
  }
}

async function fetchStateAndRender() {
  const params = new URLSearchParams();
  params.set('status', elements.filterStatus.value);
  if (elements.filterSeverity.value) params.set('severity', elements.filterSeverity.value);
  if (elements.filterCategory.value) params.set('category', elements.filterCategory.value);
  if (elements.filterProject.value) params.set('projectId', elements.filterProject.value);

  const res = await fetch(`/api/state?${params.toString()}`, {
    signal: AbortSignal.timeout(10_000)
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const state = await res.json();

  renderSummary(state);
  syncProjectSelect(state.projects);
  renderSignalsTable(state.signals);
  renderRoots(state.roots);
  renderProjects(state.projects);
  renderRecentRuns(state.recentRuns);

  // 若後端正在掃描，每 2.5 秒自動刷新一次，掃描完畢後恢復低干擾靜止狀態
  if (state.scanning && !pollTimer) {
    pollTimer = setInterval(() => {
      fetchStateAndRender().catch(() => {});
    }, 2500);
  } else if (!state.scanning && pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function renderSummary(state) {
  const { summary, runtime, scanning } = state;
  elements.runtimeBadge.textContent = `Node v${runtime.nodeVersion}`;

  elements.metricOpenTotal.textContent = String(summary.open_total || 0);
  elements.metricSeverityBreakdown.textContent =
    `嚴重 ${summary.critical_open || 0} / 高風險 ${summary.high_open || 0} / 中度 ${summary.medium_open || 0}`;

  const latest = summary.latestRun;
  if (latest) {
    elements.metricNoiseSuppressed.textContent = String(latest.noise_suppressed || 0);
    elements.metricRawUpdates.textContent =
      `偵測 ${latest.raw_updates_seen || 0} 筆上游更新，已攔截無痛雜訊`;
    elements.metricLastScan.textContent =
      `上次完成：${formatIsoTime(latest.finished_at)} (${latest.trigger_source})`;
  } else {
    elements.metricNoiseSuppressed.textContent = '0';
    elements.metricRawUpdates.textContent = '等待首次掃描完成';
    elements.metricLastScan.textContent = '尚未完成掃描';
  }

  elements.metricProjectsDeps.textContent =
    `${summary.total_projects || 0} 專案 / ${summary.total_dependencies || 0} 套件`;

  elements.triggerScanBtn.disabled = scanning;
  elements.triggerScanBtn.textContent = scanning ? '背景掃描執行中...' : '立即執行掃描';

  elements.metricAutomationMode.textContent = scanning ? '掃描中' : '監聽待命';
  const intervalDesc =
    runtime.scanIntervalMinutes > 0 ? `每 ${runtime.scanIntervalMinutes} 分鐘排程` : '僅異動觸發';
  const webhookDesc = runtime.webhookConfigured ? '已啟用推播' : '本機靜默紀錄';
  elements.metricAutomationDetail.textContent = `清單異動監聽 · ${intervalDesc} · ${webhookDesc}`;
}

function syncProjectSelect(projects) {
  const prevValue = elements.filterProject.value;
  const defaultOpt = document.createElement('option');
  defaultOpt.value = '';
  defaultOpt.textContent = '全部專案';

  const options = projects.map((p) => {
    const opt = document.createElement('option');
    opt.value = String(p.id);
    opt.textContent = `${p.name} (${p.open_signals})`;
    return opt;
  });

  elements.filterProject.replaceChildren(defaultOpt, ...options);
  if (projects.some((p) => String(p.id) === prevValue)) {
    elements.filterProject.value = prevValue;
  }
}

function renderSignalsTable(signals) {
  if (!signals.length) {
    elements.signalsTbody.replaceChildren();
    elements.signalsEmptyHint.hidden = false;
    return;
  }

  elements.signalsEmptyHint.hidden = true;

  const rows = signals.map((sig) => {
    const tr = document.createElement('tr');
    tr.dataset.fingerprint = sig.fingerprint;

    // 1. Row Header: 套件與專案
    const th = document.createElement('th');
    th.scope = 'row';
    th.dataset.value = `${sig.package_name} ${sig.project_name}`;
    const pkgStrong = document.createElement('span');
    pkgStrong.textContent = sig.package_name;
    const subSpan = document.createElement('span');
    subSpan.className = 'pkg-sub';
    subSpan.textContent = `${sig.ecosystem} · ${sig.project_name}`;
    th.append(pkgStrong, subSpan);

    // 2. 風險等級
    const tdSev = document.createElement('td');
    tdSev.dataset.value = String(SEVERITY_NUMERIC[sig.severity] || 0);
    const badge = document.createElement('span');
    badge.className = `badge badge-${sig.severity}`;
    badge.textContent = sig.severity;
    tdSev.append(badge);

    // 3. 類別
    const tdCat = document.createElement('td');
    const catLabel = CATEGORY_LABELS[sig.category] || sig.category;
    tdCat.dataset.value = catLabel;
    tdCat.textContent = catLabel;

    // 4. 版本對照
    const tdVer = document.createElement('td');
    const codeVer = document.createElement('code');
    codeVer.textContent = `${sig.current_version} -> ${sig.target_version}`;
    tdVer.append(codeVer);

    // 5. 摘要與建議
    const tdSummary = document.createElement('td');
    const pTitle = document.createElement('p');
    pTitle.className = 'summary-title';
    pTitle.textContent = sig.title;
    const pAdvice = document.createElement('p');
    pAdvice.className = 'summary-advice';
    pAdvice.textContent = sig.action_advice;
    tdSummary.append(pTitle, pAdvice);

    // 6. 操作按鈕
    const tdActions = document.createElement('td');
    const btnGroup = document.createElement('div');
    btnGroup.className = 'row-actions';

    const detailBtn = document.createElement('button');
    detailBtn.type = 'button';
    detailBtn.className = 'btn-inline';
    detailBtn.textContent = '佐證詳情';
    detailBtn.addEventListener('click', () => openSignalDetail(sig.fingerprint));
    btnGroup.append(detailBtn);

    if (sig.status !== 'acknowledged') {
      const ackBtn = document.createElement('button');
      ackBtn.type = 'button';
      ackBtn.className = 'btn-inline';
      ackBtn.textContent = '知悉';
      ackBtn.addEventListener('click', () => changeSignalStatus(sig.fingerprint, 'acknowledged'));
      btnGroup.append(ackBtn);
    }

    if (sig.status !== 'muted') {
      const muteBtn = document.createElement('button');
      muteBtn.type = 'button';
      muteBtn.className = 'btn-inline';
      muteBtn.textContent = '靜音';
      muteBtn.addEventListener('click', () => changeSignalStatus(sig.fingerprint, 'muted'));
      btnGroup.append(muteBtn);
    }

    if (sig.status !== 'open') {
      const reopenBtn = document.createElement('button');
      reopenBtn.type = 'button';
      reopenBtn.className = 'btn-inline';
      reopenBtn.textContent = '重開';
      reopenBtn.addEventListener('click', () => changeSignalStatus(sig.fingerprint, 'open'));
      btnGroup.append(reopenBtn);
    }

    tdActions.append(btnGroup);
    tr.append(th, tdSev, tdCat, tdVer, tdSummary, tdActions);
    return tr;
  });

  elements.signalsTbody.replaceChildren(...rows);
}

function renderRoots(roots) {
  if (!roots.length) {
    const empty = document.createElement('li');
    empty.textContent = '尚未設定任何本機監控目錄。';
    elements.rootsList.replaceChildren(empty);
    return;
  }

  const items = roots.map((root) => {
    const li = document.createElement('li');
    const infoDiv = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = root.label;
    const meta = document.createElement('span');
    meta.className = 'item-meta';
    meta.textContent = `${root.path} · ${root.project_count} 專案 (${root.total_deps} 套件)`;
    infoDiv.append(title, meta);

    const actions = document.createElement('div');
    actions.className = 'row-actions';

    const toggleBtn = document.createElement('button');
    toggleBtn.type = 'button';
    toggleBtn.className = 'btn-inline';
    toggleBtn.textContent = root.enabled ? '停用' : '啟用';
    toggleBtn.addEventListener('click', async () => {
      await fetch(`/api/roots/${root.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !root.enabled })
      });
      await fetchStateAndRender();
    });

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn-inline';
    delBtn.textContent = '移除';
    delBtn.addEventListener('click', async () => {
      await fetch(`/api/roots/${root.id}`, { method: 'DELETE' });
      await fetchStateAndRender();
    });

    actions.append(toggleBtn, delBtn);
    li.append(infoDiv, actions);
    return li;
  });

  elements.rootsList.replaceChildren(...items);
}

function renderProjects(projects) {
  if (!projects.length) {
    const empty = document.createElement('li');
    empty.textContent = '尚未於監控目錄中掃描到專案清單檔。';
    elements.projectsList.replaceChildren(empty);
    return;
  }

  const items = projects.map((proj) => {
    const li = document.createElement('li');
    const info = document.createElement('div');
    const nameBtn = document.createElement('button');
    nameBtn.type = 'button';
    nameBtn.className = 'btn-inline';
    nameBtn.textContent = proj.name;
    nameBtn.addEventListener('click', () => {
      elements.filterProject.value = String(proj.id);
      fetchStateAndRender();
    });

    const meta = document.createElement('span');
    meta.className = 'item-meta';
    meta.textContent = `${proj.ecosystem} · ${proj.dep_count} 依賴 · ${proj.manifest_path}`;
    info.append(nameBtn, meta);

    const countSpan = document.createElement('span');
    countSpan.className = proj.open_signals > 0 ? 'badge badge-high' : 'meta-pill';
    countSpan.textContent = `${proj.open_signals} 待處理`;

    li.append(info, countSpan);
    return li;
  });

  elements.projectsList.replaceChildren(...items);
}

function renderRecentRuns(runs) {
  if (!runs.length) {
    const li = document.createElement('li');
    li.textContent = '尚無歷史執行紀錄。';
    elements.runsList.replaceChildren(li);
    return;
  }

  const items = runs.map((run) => {
    const li = document.createElement('li');
    const timeLabel = formatIsoTime(run.started_at);
    li.textContent =
      `#${run.id} [${run.trigger_source}] ${timeLabel} — 檢查 ${run.deps_checked} 套件，` +
      `靜默雜訊 ${run.noise_suppressed} 筆，高價值信號 ${run.actionable_signals} 筆 (${run.status})`;
    return li;
  });

  elements.runsList.replaceChildren(...items);
}

async function openSignalDetail(fingerprint) {
  const res = await fetch(`/api/signals/${encodeURIComponent(fingerprint)}`);
  if (!res.ok) return;
  const sig = await res.json();
  activeDialogFingerprint = sig.fingerprint;

  elements.dialogMeta.textContent =
    `${sig.severity.toUpperCase()} · ${CATEGORY_LABELS[sig.category] || sig.category} · 狀態：${sig.status}`;
  elements.dialogTitle.textContent = sig.title;
  elements.dialogProject.textContent = `${sig.project_name} (${sig.ecosystem})`;
  elements.dialogManifest.textContent = sig.manifest_path;
  elements.dialogCurrentVer.textContent = sig.current_version;
  elements.dialogTargetVer.textContent = sig.target_version;
  elements.dialogAdvice.textContent = sig.action_advice;

  const evNodes = (sig.evidence || []).map((line) => {
    const li = document.createElement('li');
    li.textContent = line;
    return li;
  });
  elements.dialogEvidence.replaceChildren(...evNodes);

  if (sig.source_url) {
    elements.dialogSourceLink.href = sig.source_url;
    elements.dialogSourceLink.hidden = false;
  } else {
    elements.dialogSourceLink.hidden = true;
  }

  elements.signalDialog.showModal();
}

async function changeSignalStatus(fingerprint, status) {
  await fetch(`/api/signals/${encodeURIComponent(fingerprint)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status })
  });
  await fetchStateAndRender();
}

function formatIsoTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return dateFormatter.format(d);
}

// 事件綁定
elements.triggerScanBtn.addEventListener('click', async () => {
  elements.triggerScanBtn.disabled = true;
  elements.triggerScanBtn.textContent = '背景掃描執行中...';
  try {
    await fetch('/api/scan', { method: 'POST' });
  } finally {
    await fetchStateAndRender();
  }
});

for (const selectEl of [
  elements.filterStatus,
  elements.filterSeverity,
  elements.filterCategory,
  elements.filterProject
]) {
  selectEl.addEventListener('change', () => {
    fetchStateAndRender();
  });
}

for (const btn of elements.signalDialog.querySelectorAll('[data-dialog-status]')) {
  btn.addEventListener('click', async () => {
    if (!activeDialogFingerprint) return;
    await changeSignalStatus(activeDialogFingerprint, btn.dataset.dialogStatus);
    elements.signalDialog.close();
  });
}

elements.openRootDialogBtn.addEventListener('click', () => {
  elements.rootFormError.hidden = true;
  elements.addRootForm.reset();
  elements.rootDialog.showModal();
});

elements.addRootForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  elements.submitRootBtn.disabled = true;
  elements.rootFormError.hidden = true;

  try {
    const res = await fetch('/api/roots', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        path: elements.rootPathInput.value.trim(),
        label: elements.rootLabelInput.value.trim()
      })
    });
    const data = await res.json();
    if (!res.ok) {
      elements.rootFormError.textContent = data.error || '新增目錄失敗';
      elements.rootFormError.hidden = false;
      return;
    }
    elements.rootDialog.close();
    await fetchStateAndRender();
  } catch (err) {
    elements.rootFormError.textContent = err.message;
    elements.rootFormError.hidden = false;
  } finally {
    elements.submitRootBtn.disabled = false;
  }
});

// 初始化啟動
initScrollBarFallback();
initDialogLightDismissFallback(elements.signalDialog);
initDialogLightDismissFallback(elements.rootDialog);
initSortableTable();
fetchStateAndRender().catch((err) => {
  console.error('Initial state load failed:', err);
});
