import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { runCli } from '../../src/cli/index.js';

describe('cli', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-cli-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('initializes fairshield.config.json via init', async () => {
    const out: string[] = [];
    const code = await runCli(['init', dir], { log: (s) => out.push(s), err: (s) => out.push(s) });
    expect(code).toBe(0);
    expect(existsSync(join(dir, 'fairshield.config.json'))).toBe(true);
  });

  it('scans a repo and writes SARIF report, returning non-zero when high/critical findings exist', async () => {
    writeFileSync(join(dir, 'vuln.js'), 'eval(userInput);\n');
    const sarifOut = join(dir, 'out.sarif');
    const out: string[] = [];
    const code = await runCli(['scan', dir, '--format', 'sarif', '--output', sarifOut], {
      log: (s) => out.push(s),
      err: (s) => out.push(s),
    });
    expect(code).toBe(1);
    const sarif = JSON.parse(readFileSync(sarifOut, 'utf8'));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
  });

  it('checks an agent tool call via check-call', async () => {
    const out: string[] = [];
    const code = await runCli(
      ['check-call', '--agent', 'bot', '--tool', 'read_file', '--args', '{"path":"../../etc/passwd"}', '--dir', dir],
      { log: (s) => out.push(s), err: (s) => out.push(s) },
    );
    expect(code).toBe(1);
    const verdict = JSON.parse(out.join('\n'));
    expect(verdict.decision).toBe('deny');
  });

  it('rejects an unknown --format with a clear error instead of crashing', async () => {
    writeFileSync(join(dir, 'vuln.js'), 'eval(userInput);\n');
    const out: string[] = [];
    const code = await runCli(['scan', dir, '--format', 'yaml'], { log: (s) => out.push(s), err: (s) => out.push(s) });
    expect(code).toBe(2);
    const text = out.join('\n');
    expect(text).toContain('Unknown --format "yaml"');
    expect(text).toContain('console, json, sarif, html');
  });

  it('rejects an unknown report format too', async () => {
    writeFileSync(join(dir, 'out.json'), JSON.stringify({ findings: [], summary: {} }));
    const out: string[] = [];
    const code = await runCli(['report', '--input', join(dir, 'out.json'), '--format', 'pdf'], {
      log: (s) => out.push(s),
      err: (s) => out.push(s),
    });
    expect(code).toBe(2);
    expect(out.join('\n')).toContain('Unknown --format "pdf"');
  });

  it('prints its version', async () => {
    const out: string[] = [];
    const code = await runCli(['--version'], { log: (s) => out.push(s), err: (s) => out.push(s) });
    expect(code).toBe(0);
    expect(out.join('\n').trim()).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('renders HTML report from SARIF input and writes --output', async () => {
    writeFileSync(join(dir, 'vuln.js'), 'eval(userInput);\n');
    const sarifOut = join(dir, 'out.sarif');
    const htmlOut = join(dir, 'out.html');
    await runCli(['scan', dir, '--format', 'sarif', '--output', sarifOut], { log: () => {}, err: () => {} });

    const out: string[] = [];
    const code = await runCli(['report', '--input', sarifOut, '--format', 'html', '--output', htmlOut], {
      log: (s) => out.push(s),
      err: (s) => out.push(s),
    });
    expect(code).toBe(0);
    expect(existsSync(htmlOut)).toBe(true);
    const html = readFileSync(htmlOut, 'utf8');
    expect(html).toContain('FairShield Security Report');
    expect(html).toContain('FS-INJ-002');
  });

  it('runs CLI when invoked through a symlink/junction (npx entrypoint regression)', () => {
    const distCli = resolve('dist', 'cli', 'index.js');
    if (!existsSync(distCli)) {
      execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['run', 'build'], { stdio: 'ignore' });
    }
    const linkedDist = join(dir, 'linked-dist');
    symlinkSync(resolve('dist'), linkedDist, process.platform === 'win32' ? 'junction' : 'dir');
    const cliViaLink = join(linkedDist, 'cli', 'index.js');

    const helpOut = execFileSync(process.execPath, [cliViaLink, '--help'], { encoding: 'utf8' });
    expect(helpOut).toContain('FairShield - Open-Source Security Scanner');

    writeFileSync(join(dir, 'vuln.js'), 'eval(userInput);\n');
    let scanExit = 0;
    let scanOut = '';
    try {
      scanOut = execFileSync(process.execPath, [cliViaLink, 'scan', dir], { encoding: 'utf8' });
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      scanExit = e.status ?? 0;
      scanOut = String(e.stdout ?? '');
    }
    expect(scanExit).toBe(1);
    expect(scanOut).toContain('FS-INJ-002');
  });
});
