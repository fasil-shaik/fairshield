const tabScan = document.getElementById('tab-scan');
const tabGateway = document.getElementById('tab-gateway');
const panelScan = document.getElementById('panel-scan');
const panelGateway = document.getElementById('panel-gateway');
const gwBadge = document.getElementById('gw-badge');

const btnScan = document.getElementById('btn-scan');
const scanSummary = document.getElementById('scan-summary');
const scanFindings = document.getElementById('scan-findings');

const gwUrlInput = document.getElementById('gw-url');
const gwTokenInput = document.getElementById('gw-token');
const btnSaveGw = document.getElementById('btn-save-gw');
const btnPingGw = document.getElementById('btn-ping-gw');
const toolNameInput = document.getElementById('tool-name');
const toolArgsInput = document.getElementById('tool-args');
const btnEval = document.getElementById('btn-eval');
const evalOutput = document.getElementById('eval-output');

function switchTab(mode) {
  const isScan = mode === 'scan';
  tabScan.classList.toggle('active', isScan);
  tabGateway.classList.toggle('active', !isScan);
  panelScan.classList.toggle('hidden', !isScan);
  panelGateway.classList.toggle('hidden', isScan);
}

tabScan.addEventListener('click', () => switchTab('scan'));
tabGateway.addEventListener('click', () => switchTab('gateway'));

async function pingGateway() {
  const res = await chrome.runtime.sendMessage({ type: 'PING_GATEWAY' });
  if (res?.ok) {
    gwBadge.textContent = 'Gateway: online';
    gwBadge.className = 'badge badge-ok';
  } else {
    gwBadge.textContent = 'Gateway: offline';
    gwBadge.className = 'badge badge-err';
  }
}

async function init() {
  const stored = await chrome.storage.local.get(['gatewayUrl', 'bearerToken']);
  gwUrlInput.value = stored.gatewayUrl || 'http://127.0.0.1:7433';
  gwTokenInput.value = stored.bearerToken || '';
  await pingGateway();
}

btnSaveGw.addEventListener('click', async () => {
  await chrome.storage.local.set({
    gatewayUrl: gwUrlInput.value.trim() || 'http://127.0.0.1:7433',
    bearerToken: gwTokenInput.value.trim(),
  });
  await pingGateway();
});

btnPingGw.addEventListener('click', pingGateway);

btnScan.addEventListener('click', async () => {
  scanFindings.replaceChildren();
  scanSummary.classList.remove('hidden');
  scanSummary.textContent = 'Scanning active tab...';

  const res = await chrome.runtime.sendMessage({ type: 'SCAN_ACTIVE_TAB' });
  if (!res?.ok) {
    scanSummary.textContent = `Error: ${res?.error || 'Scan failed'}`;
    return;
  }

  const { counts, findings } = res.result;
  scanSummary.textContent = `Findings: ${findings.length} (Critical: ${counts.critical}, High: ${counts.high}, Medium: ${counts.medium})`;

  if (findings.length === 0) {
    const clean = document.createElement('div');
    clean.className = 'finding';
    clean.textContent = 'No client-side secrets, injection sinks, or prompt-injection markers detected.';
    scanFindings.appendChild(clean);
    return;
  }

  for (const f of findings) {
    const card = document.createElement('div');
    card.className = `finding sev-${f.severity}`;

    const head = document.createElement('div');
    head.className = 'finding-head';
    head.textContent = `[${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}`;

    const meta = document.createElement('div');
    meta.className = 'finding-meta';
    meta.textContent = `${f.location} — ${f.remediation}`;

    const snip = document.createElement('pre');
    snip.className = 'finding-snippet';
    snip.textContent = f.snippet;

    card.append(head, meta, snip);
    scanFindings.appendChild(card);
  }
});

btnEval.addEventListener('click', async () => {
  evalOutput.classList.remove('hidden');
  let parsedArgs = {};
  try {
    parsedArgs = JSON.parse(toolArgsInput.value || '{}');
  } catch {
    evalOutput.textContent = 'Invalid JSON in Args field.';
    return;
  }
  evalOutput.textContent = 'Evaluating...';
  const res = await chrome.runtime.sendMessage({
    type: 'EVALUATE_CALL',
    tool: toolNameInput.value.trim(),
    args: parsedArgs,
  });
  evalOutput.textContent = JSON.stringify(res, null, 2);
});

init();
