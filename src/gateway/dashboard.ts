const PAGE_STYLE = `
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  .sub { color: #94a3b8; font-size: 13px; margin-bottom: 18px; }
  .bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 18px; }
  input, select, button { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 8px 10px; font-size: 13px; }
  button { background: #2563eb; border-color: #2563eb; font-weight: 600; cursor: pointer; }
  .cards { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
  .card { background: #1e293b; border-radius: 8px; padding: 12px 16px; min-width: 120px; }
  .card .num { font-size: 22px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #334155; font-size: 12px; }
  th { background: #0b1220; color: #94a3b8; text-transform: uppercase; font-size: 11px; }
  .pill { padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }
  .dec-allow { background: #14532d; color: #bbf7d0; }
  .dec-deny { background: #7f1d1d; color: #fecaca; }
  .dec-redact { background: #713f12; color: #fef08a; }
  .dec-rate_limit { background: #4c1d95; color: #ddd6fe; }
  .err { color: #fecaca; margin-bottom: 14px; }
`;

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Sign-in page for the dashboard. The dashboard is gated: this form posts an
 * admin agent token to `/dashboard/session`, which sets an HttpOnly session
 * cookie. No data is rendered on this page.
 */
export function renderDashboardLoginHtml(errorMessage?: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>FairShield Gateway Dashboard - sign in</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
  <h1>FairShield Gateway Dashboard</h1>
  <div class="sub">Admin sign-in required</div>
  ${errorMessage ? `<div class="err">${escapeHtml(errorMessage)}</div>` : ''}
  <form class="bar" method="post" action="/dashboard/session">
    <input name="token" type="password" placeholder="Admin agent Bearer token" autocomplete="off" required />
    <button type="submit">Sign in</button>
  </form>
  <div class="sub">Only agents configured with role "admin" can open the dashboard or read the full audit log.</div>
</body>
</html>`;
}

/**
 * Returns a self-contained, zero-dependency HTML dashboard for FairShield Gateway.
 * Uses only textContent / createElement (no innerHTML) to stay XSS-safe.
 */
export function renderDashboardHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>FairShield Gateway Dashboard</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  .sub { color: #94a3b8; font-size: 13px; margin-bottom: 18px; }
  .bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 18px; }
  input, select, button { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 8px 10px; font-size: 13px; }
  button { background: #2563eb; border-color: #2563eb; font-weight: 600; cursor: pointer; }
  .cards { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
  .card { background: #1e293b; border-radius: 8px; padding: 12px 16px; min-width: 120px; }
  .card .num { font-size: 22px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #334155; font-size: 12px; }
  th { background: #0b1220; color: #94a3b8; text-transform: uppercase; font-size: 11px; }
  .pill { padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }
  .dec-allow { background: #14532d; color: #bbf7d0; }
  .dec-deny { background: #7f1d1d; color: #fecaca; }
  .dec-redact { background: #713f12; color: #fef08a; }
  .dec-rate_limit { background: #4c1d95; color: #ddd6fe; }
</style>
</head>
<body>
  <h1>FairShield Gateway Dashboard</h1>
  <div class="sub">Live SHA-256 hash-chained audit inspector</div>
  <div class="bar">
    <input id="tok" type="password" placeholder="Agent Bearer token" />
    <select id="flt">
      <option value="all">All decisions</option>
      <option value="allow">allow</option>
      <option value="deny">deny</option>
      <option value="redact">redact</option>
      <option value="rate_limit">rate_limit</option>
    </select>
    <button id="load" type="button">Load Audit Log</button>
    <form method="post" action="/dashboard/logout" style="display:inline">
      <button type="submit">Sign out</button>
    </form>
    <span id="status"></span>
  </div>
  <div class="cards">
    <div class="card"><div>Total Events</div><div class="num" id="c-total">0</div></div>
    <div class="card"><div>Allowed</div><div class="num" id="c-allow">0</div></div>
    <div class="card"><div>Denied</div><div class="num" id="c-deny">0</div></div>
    <div class="card"><div>Redacted</div><div class="num" id="c-redact">0</div></div>
    <div class="card"><div>Rate Limited</div><div class="num" id="c-rate">0</div></div>
    <div class="card"><div>Chain Integrity</div><div class="num" id="c-chain">-</div></div>
  </div>
  <table>
    <thead><tr><th>#</th><th>Time</th><th>Agent</th><th>Tool</th><th>Phase</th><th>Decision</th><th>Reasons</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
<script>
const tokEl = document.getElementById('tok');
const fltEl = document.getElementById('flt');
const statusEl = document.getElementById('status');
const rowsEl = document.getElementById('rows');
let cachedEntries = [];

function render() {
  const f = fltEl.value;
  rowsEl.replaceChildren();
  const filtered = f === 'all' ? cachedEntries : cachedEntries.filter((e) => e.decision === f);
  for (const e of filtered.slice().reverse()) {
    const tr = document.createElement('tr');
    const cells = [e.seq, e.timestamp, e.agentId, e.tool, e.phase];
    for (const val of cells) {
      const td = document.createElement('td');
      td.textContent = String(val);
      tr.appendChild(td);
    }
    const decTd = document.createElement('td');
    const pill = document.createElement('span');
    pill.className = 'pill dec-' + e.decision;
    pill.textContent = e.decision;
    decTd.appendChild(pill);
    tr.appendChild(decTd);

    const rTd = document.createElement('td');
    rTd.textContent = Array.isArray(e.reasons) ? e.reasons.join('; ') : '';
    tr.appendChild(rTd);
    rowsEl.appendChild(tr);
  }
}

async function refresh() {
  const tok = tokEl.value.trim();
  statusEl.textContent = 'Loading...';
  // With a dashboard session cookie no token is needed; a typed token wins.
  const res = await fetch('/api/audit?limit=1000', tok ? { headers: { Authorization: 'Bearer ' + tok } } : {});
  if (!res.ok) { statusEl.textContent = 'Auth failed (HTTP ' + res.status + ')'; return; }
  const data = await res.json();
  cachedEntries = data.entries || [];
  const counts = { allow: 0, deny: 0, redact: 0, rate_limit: 0 };
  for (const e of cachedEntries) { if (counts[e.decision] !== undefined) counts[e.decision]++; }
  document.getElementById('c-total').textContent = String(data.total ?? cachedEntries.length);
  document.getElementById('c-allow').textContent = String(counts.allow);
  document.getElementById('c-deny').textContent = String(counts.deny);
  document.getElementById('c-redact').textContent = String(counts.redact);
  document.getElementById('c-rate').textContent = String(counts.rate_limit);
  document.getElementById('c-chain').textContent = data.verification
    ? (data.verification.valid ? 'VALID' : 'TAMPERED')
    : 'N/A';
  statusEl.textContent = 'Loaded';
  render();
}

document.getElementById('load').addEventListener('click', refresh);
fltEl.addEventListener('change', render);
</script>
</body>
</html>`;
}
