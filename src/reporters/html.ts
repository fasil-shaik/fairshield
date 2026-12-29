import type { ScanResult } from '../core/types.js';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatHtml(result: ScanResult): string {
  const c = result.summary.countsBySeverity;
  const rows = result.findings
    .map(
      (f) => `<tr>
  <td><span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
  <td><code>${escapeHtml(f.ruleId)}</code></td>
  <td><strong>${escapeHtml(f.title)}</strong><div class="msg">${escapeHtml(f.message)}</div>${
    f.snippet ? `<pre>${escapeHtml(f.snippet)}</pre>` : ''
  }</td>
  <td><code>${escapeHtml(f.file)}:${f.line}</code></td>
  <td>${escapeHtml(f.remediation)}</td>
</tr>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>FairShield Security Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
  h1 { margin: 0 0 8px; font-size: 24px; }
  .meta { color: #94a3b8; margin-bottom: 20px; font-size: 14px; }
  .cards { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }
  .card { background: #1e293b; border-radius: 8px; padding: 12px 16px; min-width: 110px; }
  .card .num { font-size: 22px; font-weight: 700; }
  table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }
  th, td { padding: 12px; text-align: left; border-bottom: 1px solid #334155; vertical-align: top; font-size: 13px; }
  th { background: #0b1220; color: #94a3b8; text-transform: uppercase; font-size: 11px; letter-spacing: .05em; }
  pre { background: #0b1220; padding: 8px; border-radius: 4px; overflow-x: auto; margin: 6px 0 0; font-size: 12px; }
  .msg { color: #cbd5e1; margin-top: 4px; }
  .sev { padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }
  .sev-critical { background: #7f1d1d; color: #fecaca; }
  .sev-high { background: #7c2d12; color: #fed7aa; }
  .sev-medium { background: #713f12; color: #fef08a; }
  .sev-low { background: #1e3a8a; color: #bfdbfe; }
  .sev-info { background: #334155; color: #e2e8f0; }
</style>
</head>
<body>
  <h1>FairShield Security Report</h1>
  <div class="meta">Target: <code>${escapeHtml(result.rootDir)}</code> | Scanned ${result.summary.totalFilesScanned} files in ${result.summary.durationMs}ms | ${escapeHtml(result.timestamp)}</div>
  <div class="cards">
    <div class="card"><div>Critical</div><div class="num">${c.critical}</div></div>
    <div class="card"><div>High</div><div class="num">${c.high}</div></div>
    <div class="card"><div>Medium</div><div class="num">${c.medium}</div></div>
    <div class="card"><div>Low</div><div class="num">${c.low}</div></div>
    <div class="card"><div>Info</div><div class="num">${c.info}</div></div>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Location</th><th>Remediation</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="5">No security findings detected.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}
