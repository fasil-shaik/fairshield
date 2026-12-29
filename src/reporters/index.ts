import type { ScanResult } from '../core/types.js';
import { formatConsole } from './console.js';
import { formatHtml } from './html.js';
import { formatJson } from './json.js';
import { formatSarif } from './sarif.js';

export type ReportFormat = 'console' | 'json' | 'sarif' | 'html';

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
  }
}
