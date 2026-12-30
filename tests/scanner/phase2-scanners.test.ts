import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runExternalAdapters } from '../../src/scanner/adapters.js';
import { queryOsvDependencies } from '../../src/scanner/osv.js';

describe('scanner/phase2 (external adapters & OSV)', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-p2-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('normalizes semgrep, trivy, and gitleaks JSON outputs and skips missing binaries', async () => {
    // Semgrep only runs with a local rule file unless the hosted registry is opted into.
    writeFileSync(join(dir, 'fairshield-semgrep.yml'), 'rules: []\n');
    const execMock = async (cmd: string) => {
      if (cmd === 'semgrep') {
        return {
          stdout: JSON.stringify({
            results: [
              {
                check_id: 'javascript.lang.security.audit.sqli',
                path: 'src/db.ts',
                start: { line: 14, col: 5 },
                extra: { message: 'Possible SQL injection', severity: 'ERROR', lines: 'db.query(q)' },
              },
            ],
          }),
        };
      }
      if (cmd === 'trivy') {
        return {
          stdout: JSON.stringify({
            Results: [
              {
                Target: 'package-lock.json',
                Vulnerabilities: [
                  {
                    VulnerabilityID: 'CVE-2024-9999',
                    PkgName: 'lodash',
                    InstalledVersion: '4.17.20',
                    FixedVersion: '4.17.21',
                    Severity: 'HIGH',
                    Title: 'Prototype Pollution',
                  },
                ],
              },
            ],
          }),
        };
      }
      if (cmd === 'gitleaks') {
        const err = new Error('spawn gitleaks ENOENT') as NodeJS.ErrnoException;
        err.code = 'ENOENT';
        throw err;
      }
      return { stdout: '' };
    };

    const res = await runExternalAdapters(dir, ['semgrep', 'trivy', 'gitleaks'], execMock);
    expect(res.findings).toHaveLength(2);
    expect(res.findings[0]?.ruleId).toBe('semgrep:javascript.lang.security.audit.sqli');
    expect(res.findings[0]?.severity).toBe('high');
    expect(res.findings[1]?.ruleId).toBe('trivy:CVE-2024-9999');
    expect(res.warnings.some((w) => w.includes('gitleaks'))).toBe(true);
  });

  it('queries OSV batch API for pinned npm dependencies and maps advisories to findings', async () => {
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'demo', dependencies: { lodash: '^4.17.20', cleanpkg: '1.0.0' } }),
    );

    const fetchMock = async () =>
      new Response(
        JSON.stringify({
          results: [
            {
              vulns: [
                {
                  id: 'GHSA-35jh-r3h4-6jhm',
                  summary: 'Command Injection in lodash',
                  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
                },
              ],
            },
            { vulns: [] },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );

    const findings = await queryOsvDependencies(dir, fetchMock);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe('OSV:GHSA-35jh-r3h4-6jhm');
    // CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H scores 9.8, which is critical
    expect(findings[0]?.severity).toBe('critical');
    expect(findings[0]?.file).toBe('package.json');
  });
});
