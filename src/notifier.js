const SEVERITY_RANK = {
  critical: 3,
  high: 2,
  medium: 1
};

export async function dispatchAlerts({
  webhookUrl,
  minSeverity = 'high',
  signals = [],
  fetchImpl = globalThis.fetch
}) {
  if (!webhookUrl || !signals.length) {
    return { sent: false, notifiedFingerprints: [] };
  }

  const threshold = SEVERITY_RANK[minSeverity] || SEVERITY_RANK.high;
  const eligible = signals.filter((s) => (SEVERITY_RANK[s.severity] || 0) >= threshold);

  if (eligible.length === 0) {
    return { sent: false, notifiedFingerprints: [] };
  }

  const lines = eligible.slice(0, 10).map(
    (s, idx) =>
      `${idx + 1}. [${s.severity.toUpperCase()}][${s.category}] ${s.title}\n   建議行動：${s.actionAdvice}`
  );
  if (eligible.length > 10) {
    lines.push(`...以及其他 ${eligible.length - 10} 筆高優先度依賴風險信號`);
  }

  const textBody = `BreakGuard 偵測到 ${eligible.length} 筆需關注的依賴異動信號：\n\n${lines.join('\n\n')}`;
  const isNtfy = /ntfy\.sh\//i.test(webhookUrl);
  const isDiscord = /discord(?:app)?\.com\/api\/webhooks/i.test(webhookUrl);
  const isSlack = /hooks\.slack\.com\//i.test(webhookUrl);

  let headers = { 'Content-Type': 'application/json' };
  let body;

  if (isNtfy) {
    headers = {
      'Content-Type': 'text/plain; charset=utf-8',
      Title: `BreakGuard Alert (${eligible.length} signals)`,
      Priority: eligible.some((s) => s.severity === 'critical') ? 'high' : 'default'
    };
    body = textBody;
  } else if (isDiscord) {
    body = JSON.stringify({ content: textBody.slice(0, 1950) });
  } else if (isSlack) {
    body = JSON.stringify({ text: textBody });
  } else {
    body = JSON.stringify({
      event: 'breakguard.signals.detected',
      generatedAt: new Date().toISOString(),
      count: eligible.length,
      text: textBody,
      signals: eligible
    });
  }

  const res = await fetchImpl(webhookUrl, {
    method: 'POST',
    headers,
    body,
    signal: AbortSignal.timeout(10_000)
  });

  if (!res.ok) {
    throw new Error(`Webhook delivery failed with HTTP ${res.status}`);
  }

  return {
    sent: true,
    notifiedFingerprints: eligible.map((s) => s.fingerprint)
  };
}
