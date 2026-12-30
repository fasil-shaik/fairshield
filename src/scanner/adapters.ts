import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { Finding, Severity } from '../core/types.js';
import { redactSecretString, redactSnippet } from '../core/secrets.js';

const execFileAsync = promisify(execFile);

export type ExternalAdapterName = 'semgrep' | 'trivy' | 'gitleaks';

export type ExecCommandFn = (
  cmd: string,
  args: readonly string[],
  cwd: string,
) => Promise<{ stdout: string }>;

export interface ExternalAdapterResult {
  readonly findings: Finding[];
  readonly warnings: string[];
}

const defaultExec: ExecCommandFn = async (cmd, args, cwd) => {
  const { stdout } = await execFileAsync(cmd, [...args], { cwd, maxBuffer: 20 * 1024 * 1024 });
  return { stdout };
};

function mapSeverity(raw?: string): Severity {
  const s = (raw ?? '').toUpperCase();
  if (s === 'CRITICAL') return 'critical';
  if (s === 'ERROR' || s === 'HIGH') return 'high';
  if (s === 'WARNING' || s === 'MEDIUM') return 'medium';
  if (s === 'INFO' || s === 'LOW') return 'low';
  return 'info';
}

function parseSemgrep(stdout: string): Finding[] {
  if (!stdout.trim()) return [];
  const data = JSON.parse(stdout) as { results?: Array<Record<string, unknown>> };
  return (data.results ?? []).map((r) => {
    const extra = (r['extra'] as Record<string, unknown> | undefined) ?? {};
    const start = (r['start'] as Record<string, unknown> | undefined) ?? {};
    const checkId = String(r['check_id'] ?? 'semgrep-rule');
    return {
      ruleId: `semgrep:${checkId}`,
      pack: 'custom',
      severity: mapSeverity(typeof extra['severity'] === 'string' ? extra['severity'] : undefined),
      title: checkId,
      message: redactSecretString(String(extra['message'] ?? 'Semgrep finding')).redacted,
      file: String(r['path'] ?? 'unknown').replace(/\\/g, '/'),
      line: typeof start['line'] === 'number' ? start['line'] : 1,
      ...(typeof start['col'] === 'number' ? { column: start['col'] } : {}),
      ...(typeof extra['lines'] === 'string' ? { snippet: redactSnippet(extra['lines']) } : {}),
      remediation: 'Review Semgrep rule guidance and remediate the flagged pattern.',
    };
  });
}

function parseTrivy(stdout: string): Finding[] {
  if (!stdout.trim()) return [];
  const data = JSON.parse(stdout) as { Results?: Array<Record<string, unknown>> };
  const findings: Finding[] = [];
  for (const res of data.Results ?? []) {
    const target = String(res['Target'] ?? 'unknown').replace(/\\/g, '/');
    const vulns = (res['Vulnerabilities'] as Array<Record<string, unknown>> | undefined) ?? [];
    for (const v of vulns) {
      const id = String(v['VulnerabilityID'] ?? 'TRIVY-VULN');
      const pkg = String(v['PkgName'] ?? 'package');
      const installed = String(v['InstalledVersion'] ?? '');
      const fixed = typeof v['FixedVersion'] === 'string' ? v['FixedVersion'] : undefined;
      findings.push({
        ruleId: `trivy:${id}`,
        pack: 'infra-manifests',
        severity: mapSeverity(typeof v['Severity'] === 'string' ? v['Severity'] : undefined),
        title: String(v['Title'] ?? `${id} in ${pkg}`),
        message: `${pkg}@${installed} has known vulnerability ${id}.`,
        file: target,
        line: 1,
        remediation: fixed ? `Upgrade ${pkg} to ${fixed} or later.` : `Review advisory ${id} for ${pkg}.`,
      });
    }
  }
  return findings;
}

function parseGitleaks(stdout: string): Finding[] {
  if (!stdout.trim()) return [];
  const items = JSON.parse(stdout) as Array<Record<string, unknown>>;
  return items.map((item) => ({
    ruleId: `gitleaks:${String(item['RuleID'] ?? 'secret')}`,
    pack: 'secrets',
    severity: 'critical',
    title: String(item['Description'] ?? 'Secret detected by Gitleaks'),
    message: 'Potential hardcoded secret detected by Gitleaks.',
    file: String(item['File'] ?? 'unknown').replace(/\\/g, '/'),
    line: typeof item['StartLine'] === 'number' ? item['StartLine'] : 1,
    remediation: 'Revoke and rotate the exposed credential and remove it from history.',
  }));
}

/**
 * Runs optional external CLI scanners (semgrep, trivy, gitleaks) and normalizes their JSON output.
 */
export async function runExternalAdapters(
  targetDir: string,
  adapters: readonly ExternalAdapterName[],
  execFn: ExecCommandFn = defaultExec,
): Promise<ExternalAdapterResult> {
  const findings: Finding[] = [];
  const warnings: string[] = [];

  for (const name of adapters) {
    try {
      if (name === 'semgrep') {
        const { stdout } = await execFn('semgrep', ['--config', 'auto', '--json', '--quiet', '.'], targetDir);
        findings.push(...parseSemgrep(stdout));
      } else if (name === 'trivy') {
        const { stdout } = await execFn('trivy', ['fs', '--format', 'json', '--quiet', '.'], targetDir);
        findings.push(...parseTrivy(stdout));
      } else if (name === 'gitleaks') {
        const { stdout } = await execFn(
          'gitleaks',
          ['detect', '--no-git', '--report-format', 'json', '--report-path', '-', '--exit-code', '0'],
          targetDir,
        );
        findings.push(...parseGitleaks(stdout));
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      warnings.push(`External adapter "${name}" skipped: ${msg}`);
    }
  }

  return { findings, warnings };
}
