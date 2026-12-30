import { redactSecretString } from '../core/secrets.js';
import type { ScanResult } from '../core/types.js';

/** Defense in depth: no reporter ever emits a raw secret, even from external adapters. */
export function sanitizeScanResult(result: ScanResult): ScanResult {
  return {
    ...result,
    findings: result.findings.map((f) => ({
      ...f,
      title: redactSecretString(f.title).redacted,
      message: redactSecretString(f.message).redacted,
      remediation: redactSecretString(f.remediation).redacted,
      ...(f.snippet ? { snippet: redactSecretString(f.snippet).redacted } : {}),
      ...(f.triage
        ? {
            triage: {
              ...f.triage,
              reason: redactSecretString(f.triage.reason).redacted,
              ...(f.triage.suggestedPatch
                ? { suggestedPatch: redactSecretString(f.triage.suggestedPatch).redacted }
                : {}),
            },
          }
        : {}),
    })),
  };
}
import { formatConsole } from './console.js';
import { formatHtml } from './html.js';
import { formatJson } from './json.js';
import { formatSarif } from './sarif.js';

export type ReportFormat = 'console' | 'json' | 'sarif' | 'html';

export const REPORT_FORMATS: readonly ReportFormat[] = ['console', 'json', 'sarif', 'html'];

export function isReportFormat(value: string): value is ReportFormat {
  return (REPORT_FORMATS as readonly string[]).includes(value);
}

export function formatReport(rawResult: ScanResult, format: ReportFormat): string {
  const result = sanitizeScanResult(rawResult);
  switch (format) {
    case 'console':
      return formatConsole(result);
    case 'json':
      return formatJson(result);
    case 'sarif':
      return formatSarif(result);
    case 'html':
      return formatHtml(result);
    default:
      throw new Error(
        `Unknown report format "${String(format)}". Supported formats: ${REPORT_FORMATS.join(', ')}.`,
      );
  }
}
