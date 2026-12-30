import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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
    await runCli(['agent', 'add', 'bot', '--dir', dir], { log: () => {}, err: () => {} });
    const code = await runCli(
      ['check-call', '--agent', 'bot', '--tool', 'read_file', '--args', '{"path":"../../etc/passwd"}', '--dir', dir],
      { log: (s) => out.push(s), err: (s) => out.push(s) },
    );
    expect(code).toBe(1);
    const verdict = JSON.parse(out.join('\n'));
    expect(verdict.decision).toBe('deny');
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
});
