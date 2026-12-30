import { describe, it, expect } from 'vitest';
import type { ScanResult } from '../../src/core/types.js';
import { formatReport } from '../../src/reporters/index.js';
import { parseSarifToScanResult } from '../../src/reporters/sarif.js';

const sampleResult: ScanResult = {
  rootDir: '/repo',
  timestamp: '2026-12-30T00:00:00.000Z',
  findings: [
    {
      ruleId: 'FS-INJ-002',
      pack: 'code-injection',
      severity: 'high',
      title: 'Dynamic code execution via eval()',
      message: 'Avoid eval() on untrusted input.',
      file: 'src/app.ts',
      line: 12,
      column: 1,
      snippet: 'eval(userInput)',
      cwe: 'CWE-95',
      owasp: 'A03:2021',
      remediation: 'Use JSON.parse or a safe parser instead of eval().',
    },
  ],
  summary: {
    totalFilesScanned: 3,
    skippedFiles: 1,
    durationMs: 15,
    countsBySeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
  },
};

describe('reporters', () => {
  it('throws a clear error for an unknown format instead of returning undefined', () => {
    expect(() => formatReport(sampleResult, 'yaml' as never)).toThrow(/Unknown report format "yaml"/);
  });

  it('formats valid SARIF 2.1.0 output', () => {
    const out = formatReport(sampleResult, 'sarif');
    const parsed = JSON.parse(out);
    expect(parsed.version).toBe('2.1.0');
    expect(parsed.runs[0].tool.driver.name).toBe('FairShield');
    expect(parsed.runs[0].tool.driver.rules).toHaveLength(1);
    expect(parsed.runs[0].results[0].ruleId).toBe('FS-INJ-002');
    expect(parsed.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe('src/app.ts');
  });

  it('formats JSON output', () => {
    const out = formatReport(sampleResult, 'json');
    const parsed = JSON.parse(out);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.summary.countsBySeverity.high).toBe(1);
  });

  it('formats Console output', () => {
    const out = formatReport(sampleResult, 'console');
    expect(out).toContain('FS-INJ-002');
    expect(out).toContain('src/app.ts:12');
    expect(out).toContain('HIGH');
  });

  it('formats self-contained HTML report with XSS-safe escaping', () => {
    const xssResult: ScanResult = {
      ...sampleResult,
      findings: [
        {
          ...sampleResult.findings[0]!,
          snippet: '<script>alert(1)</script>',
        },
      ],
    };
    const out = formatReport(xssResult, 'html');
    expect(out).toContain('<!DOCTYPE html>');
    expect(out).toContain('FairShield Security Report');
    expect(out).not.toContain('<script>alert(1)</script>');
    expect(out).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  });

  it('preserves critical severity across SARIF round-trip', () => {
    const critResult: ScanResult = {
      ...sampleResult,
      findings: [{ ...sampleResult.findings[0]!, severity: 'critical' }],
      summary: { ...sampleResult.summary, countsBySeverity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 } },
    };
    const sarif = JSON.parse(formatReport(critResult, 'sarif')) as Record<string, unknown>;
    const roundTripped = parseSarifToScanResult(sarif);
    expect(roundTripped.findings[0]?.severity).toBe('critical');
    expect(roundTripped.summary.countsBySeverity.critical).toBe(1);
    expect(roundTripped.summary.countsBySeverity.high).toBe(0);
  });
});
