import type { ScanResult, Severity } from '../core/types.js';

const ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export function formatConsole(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(`FairShield Security Scan — ${result.rootDir}`);
  lines.push(
    `Scanned ${result.summary.totalFilesScanned} file(s) in ${result.summary.durationMs}ms (skipped ${result.summary.skippedFiles})`,
  );
  lines.push('');

  if (result.findings.length === 0) {
    lines.push('No security findings detected.');
  } else {
    for (const f of result.findings) {
      lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} — ${f.title}`);
      lines.push(`  Location: ${f.file}:${f.line}${f.column ? `:${f.column}` : ''}`);
      if (f.cwe || f.owasp) {
        lines.push(`  Tags:     ${[f.cwe, f.owasp].filter(Boolean).join(' | ')}`);
      }
      if (f.snippet) {
        lines.push(`  Snippet:  ${f.snippet}`);
      }
      if (f.triage) {
        lines.push(`  AI Triage:${f.triage.verdict} (${Math.round(f.triage.confidence * 100)}%) — ${f.triage.reason}`);
        if (f.triage.suggestedPatch) {
          lines.push(`  Patch:    ${f.triage.suggestedPatch}`);
        }
      }
      lines.push(`  Fix:      ${f.remediation}`);
      lines.push('');
    }
  }

  const summaryParts = ORDER.map((s) => `${s}=${result.summary.countsBySeverity[s]}`);
  lines.push(`Summary: ${summaryParts.join('  ')}`);
  return lines.join('\n');
}
