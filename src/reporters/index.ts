import type { ScanResult } from '../core/types.js';
import { formatConsole } from './console.js';
import { formatHtml } from './html.js';
import { formatJson } from './json.js';
import { formatSarif } from './sarif.js';

export type ReportFormat = 'console' | 'json' | 'sarif' | 'html';

export const REPORT_FORMATS: readonly ReportFormat[] = ['console', 'json', 'sarif', 'html'];

export function isReportFormat(value: string): value is ReportFormat {
  return (REPORT_FORMATS as readonly string[]).includes(value);
}

/**
 * Renders a scan result. Throws on an unknown format rather than returning
 * undefined, so a bad --format surfaces as a clear error instead of a crash
 * while writing the file.
 */
export function formatReport(result: ScanResult, format: ReportFormat): string {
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
