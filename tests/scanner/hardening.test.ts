import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runCli } from '../../src/cli/index.js';
import { loadConfig } from '../../src/core/config.js';
import { runExternalAdapters } from '../../src/scanner/adapters.js';
import { scanPath } from '../../src/scanner/index.js';
import { cvssV3BaseScore, inferSeverity, severityFromCvssScore } from '../../src/scanner/osv.js';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));

describe('scanner hardening', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-hard-scan-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('scans its own repository with no critical or high findings', async () => {
    const out: string[] = [];
    const code = await runCli(['scan', REPO_ROOT, '--format', 'json'], {
      log: (s) => out.push(s),
      err: (s) => out.push(s),
    });
    const result = JSON.parse(out.join('\n')) as {
      findings: Array<{ ruleId: string; severity: string; file: string }>;
    };
    const serious = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
    expect(serious).toEqual([]);
    expect(code).toBe(0);
  });

  it('honours glob ignore patterns from .gitignore', async () => {
    mkdirSync(join(dir, 'dist'), { recursive: true });
    mkdirSync(join(dir, 'sub'), { recursive: true });
    writeFileSync(join(dir, '.gitignore'), 'dist/**\n**/*.min.js\n');
    writeFileSync(join(dir, 'dist', 'bundle.js'), 'eval(fromBundle);\n');
    writeFileSync(join(dir, 'sub', 'vendor.min.js'), 'eval(fromVendor);\n');
    writeFileSync(join(dir, 'sub', 'real.js'), 'export const ok = 1;\n');

    const res = await scanPath(dir);
    expect(res.findings).toEqual([]);
    expect(res.summary.totalFilesScanned).toBe(2); // .gitignore + sub/real.js
  });

  it('merges user ignore patterns with the defaults instead of replacing them', async () => {
    mkdirSync(join(dir, 'node_modules'), { recursive: true });
    mkdirSync(join(dir, '.git'), { recursive: true });
    mkdirSync(join(dir, 'custom'), { recursive: true });
    writeFileSync(
      join(dir, 'fairshield.config.json'),
      JSON.stringify({ scanner: { ignorePatterns: ['custom'] } }),
    );
    writeFileSync(join(dir, 'node_modules', 'x.js'), 'eval(a);\n');
    writeFileSync(join(dir, '.git', 'config'), 'eval(b);\n');
    writeFileSync(join(dir, 'custom', 'y.js'), 'eval(c);\n');
    writeFileSync(join(dir, 'keep.js'), 'eval(d);\n');

    const config = loadConfig(dir);
    const res = await scanPath(dir, { config });
    const files = new Set(res.findings.map((f) => f.file));
    expect(files.has('keep.js')).toBe(true);
    expect(files.has('custom/y.js')).toBe(false);
    expect(files.has('node_modules/x.js')).toBe(false);
    expect(files.has('.git/config')).toBe(false);
  });

  it('lets a user re-enable a default ignore with a negation', async () => {
    mkdirSync(join(dir, 'coverage'), { recursive: true });
    writeFileSync(join(dir, 'coverage', 'a.js'), 'eval(x);\n');
    writeFileSync(
      join(dir, 'fairshield.config.json'),
      JSON.stringify({ scanner: { ignorePatterns: ['!coverage'] } }),
    );

    const config = loadConfig(dir);
    const res = await scanPath(dir, { config });
    expect(res.findings.some((f) => f.file === 'coverage/a.js')).toBe(true);
  });

  it('scans test paths for secrets but not for injection patterns', async () => {
    mkdirSync(join(dir, 'tests'), { recursive: true });
    writeFileSync(
      join(dir, 'tests', 'fixture.ts'),
      ['const fakeAws = "AKIA' + 'IOSFODNN7EXAMPLE";', 'eval(untrusted);'].join('\n'),
    );

    const res = await scanPath(dir);
    const inFixture = res.findings.filter((f) => f.file === 'tests/fixture.ts');
    expect(inFixture.some((f) => f.ruleId === 'FS-SEC-001')).toBe(true);
    expect(inFixture.some((f) => f.ruleId.startsWith('FS-INJ-'))).toBe(false);
  });

  it('maps OSV advisories from CVSS instead of calling every severity array high', () => {
    expect(cvssV3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8);
    expect(cvssV3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N')).toBe(4.3);
    expect(cvssV3BaseScore('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeNull();

    expect(severityFromCvssScore(9.8)).toBe('critical');
    expect(severityFromCvssScore(7.5)).toBe('high');
    expect(severityFromCvssScore(5.3)).toBe('medium');
    expect(severityFromCvssScore(2.1)).toBe('low');
    expect(severityFromCvssScore(0)).toBe('info');

    expect(
      inferSeverity({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }),
    ).toBe('critical');
    expect(
      inferSeverity({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N' }] }),
    ).toBe('medium');
    expect(inferSeverity({ database_specific: { severity: 'CRITICAL' } })).toBe('critical');
    expect(inferSeverity({ ecosystem_specific: { severity: 'LOW' } })).toBe('low');
    expect(inferSeverity({})).toBe('medium');
  });

  it('only runs semgrep offline unless the hosted registry is explicitly allowed', async () => {
    const calls: string[][] = [];
    const execMock = async (cmd: string, args: readonly string[]) => {
      calls.push([cmd, ...args]);
      return { stdout: JSON.stringify({ results: [] }) };
    };

    const skipped = await runExternalAdapters(dir, ['semgrep'], execMock);
    expect(calls).toHaveLength(0);
    expect(skipped.warnings.join(' ')).toMatch(/semgrep/i);

    writeFileSync(join(dir, 'fairshield-semgrep.yml'), 'rules: []\n');
    await runExternalAdapters(dir, ['semgrep'], execMock);
    expect(calls[0]).toContain('fairshield-semgrep.yml');
    expect(calls[0]).not.toContain('auto');

    rmSync(join(dir, 'fairshield-semgrep.yml'));
    await runExternalAdapters(dir, ['semgrep'], execMock, { allowRemoteRegistry: true });
    expect(calls[1]).toContain('auto');
  });
});
