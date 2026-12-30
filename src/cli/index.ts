#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { CONFIG_FILENAME, createDefaultConfig, loadConfig } from '../core/config.js';
import type { ScanResult, Severity } from '../core/types.js';
import { verifyAuditLog } from '../gateway/audit-log.js';
import { sendWebhookAlert } from '../gateway/alerts.js';
import { hashTokenSha256 } from '../gateway/auth.js';
import { installPreCommitHook, uninstallPreCommitHook } from './hook.js';
import { FairShieldGuard } from '../gateway/guard.js';
import { startMcpStdioWrapper } from '../gateway/mcp-stdio.js';
import { buildMcpToolPins } from '../gateway/mcp-pinning.js';
import { startGatewayServer } from '../gateway/server.js';
import { formatReport, type ReportFormat } from '../reporters/index.js';
import { parseSarifToScanResult } from '../reporters/sarif.js';
import { runExternalAdapters, type ExternalAdapterName } from '../scanner/adapters.js';
import { analyzeToolPoisoningWithAi, triageFindingsWithAi } from '../scanner/ai-triage.js';
import { scanGitHistory } from '../scanner/git-history.js';
import { scanPath } from '../scanner/index.js';
import { queryOsvDependencies } from '../scanner/osv.js';
import { loadCustomRuleAdapter } from '../scanner/rules/custom.js';
import { generateCycloneDxSbom, scanLicenses } from '../scanner/sbom.js';
import {
  filterBaselinedFindings,
  filterInlineSuppressions,
  writeBaselineFile,
} from '../scanner/suppressions.js';

export interface CliIo {
  log: (msg: string) => void;
  err: (msg: string) => void;
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const REPORT_FORMATS: readonly ReportFormat[] = ['console', 'json', 'sarif', 'html'];

function getFlag(args: readonly string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx < 0) return undefined;
  const value = args[idx + 1];
  return value === undefined || value.startsWith('--') ? undefined : value;
}

/** Reads the package version next to the compiled CLI (repo root package.json). */
export function readPackageVersion(): string {
  try {
    const raw = readFileSync(new URL('../../package.json', import.meta.url), 'utf8');
    const parsed = JSON.parse(raw) as { version?: unknown };
    return typeof parsed.version === 'string' ? parsed.version : '0.0.0';
  } catch {
    return '0.0.0';
  }
}

function parseFormat(raw: string | undefined, fallback: ReportFormat, io: CliIo): ReportFormat | null {
  if (raw === undefined) return fallback;
  const candidate = raw.trim().toLowerCase();
  if ((REPORT_FORMATS as readonly string[]).includes(candidate)) return candidate as ReportFormat;
  io.err(
    `Unknown --format "${raw}". Supported formats: ${REPORT_FORMATS.join(', ')}.`,
  );
  return null;
}

const HELP_TEXT = [
  'FairShield - Open-Source Security Scanner & Agent Fair-Usage Gateway',
  '',
  'Commands:',
  '  fairshield init [dir]                  Create fairshield.config.json',
  '  fairshield scan [dir] [options]        Scan a codebase (--format console|json|sarif|html, --output <file>)',
  '      --osv                              Also query the OSV advisory database (network)',
  '      --git-history                      Scan git commit diffs for historical secrets',
  '      --licenses                         Flag copyleft/restricted SPDX licenses',
  '      --webhook <url>                    Post scan summary to a Slack/Discord webhook',
  '      --adapters semgrep,trivy,gitleaks  Run external scanners when installed',
  '      --semgrep-remote-registry          Let Semgrep fetch hosted rules (uploads code)',
  '      --ai [--ai-provider ollama|openai] [--ai-url URL] [--ai-model NAME]',
  '                                         Triage findings with a local or remote model',
  '      --baseline <file>                  Hide findings already in a baseline',
  '      --update-baseline <file>           Write the current findings as a baseline',
  '  fairshield agent add <id> [--role admin|agent] [--rotate] [--dir .]',
  '                                         Register an agent and print its Bearer token once',
  '  fairshield agent list [--dir .]        List registered agent ids',
  '  fairshield check-call [options]        Evaluate an agent tool call (--agent, --tool, --args, --dir)',
  '  fairshield guard [dir]                 Start the FairShield HTTP/MCP security gateway',
  '  fairshield mcp-stdio [--dir .] [--agent id] -- <command> [args...]',
  '                                         Wrap a stdio MCP server with FairShield policy',
  '  fairshield mcp-pin --url <mcp-url>     Print tool pins for gateway.mcpToolPins',
  '  fairshield verify-audit [file]         Verify the hash chain and head anchor of an audit log',
  '  fairshield report --input <file>       Re-render a JSON or SARIF report (--format, --output)',
  '  fairshield sbom [dir] [--output file]  Generate a CycloneDX 1.5 JSON SBOM',
  '  fairshield hook <install|uninstall> [dir]  Manage git pre-commit hook',
  '  fairshield --version                   Print the version',
].join('\n');

export async function runCli(
  argv: readonly string[],
  io: CliIo = { log: console.log, err: console.error },
): Promise<number> {
  const cmd = argv[0];
  const rest = argv.slice(1);

  if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
    io.log(readPackageVersion());
    return 0;
  }

  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    io.log(HELP_TEXT);
    return 0;
  }

  if (cmd === 'sbom') {
    const targetDir = rest[0] && !rest[0].startsWith('--') ? rest[0] : '.';
    const outputFile = getFlag(rest, '--output');
    const sbom = JSON.stringify(generateCycloneDxSbom(targetDir), null, 2);
    if (outputFile) {
      mkdirSync(dirname(resolve(outputFile)), { recursive: true });
      writeFileSync(outputFile, sbom, 'utf8');
      io.log(`Wrote CycloneDX SBOM to ${outputFile}`);
    } else {
      io.log(sbom);
    }
    return 0;
  }

  if (cmd === 'init') {
    const dir = resolve(rest[0] ?? '.');
    const target = join(dir, CONFIG_FILENAME);
    if (existsSync(target)) {
      io.log(`${CONFIG_FILENAME} already exists at ${target}`);
      return 0;
    }
    const cfg = createDefaultConfig(dir);
    writeFileSync(target, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
    io.log(`Created ${target}`);
    return 0;
  }

  if (cmd === 'scan') {
    const targetDir = rest[0] && !rest[0].startsWith('--') ? rest[0] : '.';
    const format = parseFormat(getFlag(rest, '--format'), 'console', io);
    if (!format) return 2;
    const outputFile = getFlag(rest, '--output');
    const adaptersFlag = getFlag(rest, '--adapters');
    const useOsv = rest.includes('--osv');
    const useStaged = rest.includes('--staged');
    const useGitHistory = rest.includes('--git-history');
    const useLicenses = rest.includes('--licenses');
    const useAi = rest.includes('--ai');
    const allowSemgrepRegistry = rest.includes('--semgrep-remote-registry');
    const baselineFile = getFlag(rest, '--baseline');
    const updateBaselineFile = getFlag(rest, '--update-baseline');
    const rulesFile = getFlag(rest, '--rules');
    const config = loadConfig(targetDir);
    let customAdapters: ReturnType<typeof loadCustomRuleAdapter>[] = [];
    if (rulesFile) {
      try {
        customAdapters = [loadCustomRuleAdapter(rulesFile)];
      } catch (err) {
        io.err(`Invalid --rules file "${rulesFile}": ${err instanceof Error ? err.message : String(err)}`);
        return 2;
      }
    }
    let baseResult: ScanResult;
    let extraFindings: typeof baseResult.findings extends readonly (infer T)[] ? T[] : never;
    if (useStaged) {
      const stagedDir = mkdtempSync(join(tmpdir(), 'fairshield-staged-'));
      try {
        let stagedOut = '';
        try {
          stagedOut = execFileSync(
            'git',
            ['diff', '--cached', '--name-only', '--diff-filter=ACMR'],
            { cwd: resolve(targetDir), encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
          );
        } catch {
          io.err('--staged requires a git repository');
          return 1;
        }
        const stagedFiles = stagedOut
          .split(/\r?\n/)
          .map((s) => s.trim().replace(/\\/g, '/'))
          .filter(Boolean);
        for (const rel of stagedFiles) {
          const buf = execFileSync('git', ['show', `:${rel}`], {
            cwd: resolve(targetDir),
            maxBuffer: 20 * 1024 * 1024,
            stdio: ['ignore', 'pipe', 'ignore'],
          });
          const dest = join(stagedDir, rel);
          mkdirSync(dirname(dest), { recursive: true });
          writeFileSync(dest, buf);
        }
        baseResult = await scanPath(stagedDir, { config, adapters: customAdapters });
        baseResult = { ...baseResult, rootDir: resolve(targetDir) };
        extraFindings = [...baseResult.findings];

        if (adaptersFlag) {
          const names = adaptersFlag
            .split(',')
            .map((s) => s.trim())
            .filter((s): s is ExternalAdapterName => s === 'semgrep' || s === 'trivy' || s === 'gitleaks');
          const ext = await runExternalAdapters(stagedDir, names, undefined, { allowRemoteRegistry: allowSemgrepRegistry });
          for (const w of ext.warnings) io.err(w);
          extraFindings.push(...ext.findings);
        }
        if (useOsv) extraFindings.push(...(await queryOsvDependencies(stagedDir)));
        if (useLicenses) extraFindings.push(...scanLicenses(stagedDir));
        extraFindings = filterInlineSuppressions(stagedDir, extraFindings);
      } finally {
        rmSync(stagedDir, { recursive: true, force: true });
      }
    } else {
      baseResult = await scanPath(targetDir, { config, adapters: customAdapters });
      extraFindings = [...baseResult.findings];

      if (adaptersFlag) {
        const names = adaptersFlag
          .split(',')
          .map((s) => s.trim())
          .filter((s): s is ExternalAdapterName => s === 'semgrep' || s === 'trivy' || s === 'gitleaks');
        const ext = await runExternalAdapters(targetDir, names, undefined, { allowRemoteRegistry: allowSemgrepRegistry });
        for (const w of ext.warnings) io.err(w);
        extraFindings.push(...ext.findings);
      }

      if (useOsv) {
        extraFindings.push(...(await queryOsvDependencies(targetDir)));
      }

      if (useGitHistory) {
        extraFindings.push(...scanGitHistory(targetDir, 200, undefined, config.scanner.ignorePatterns));
      }

      if (useLicenses) {
        extraFindings.push(...scanLicenses(targetDir));
      }

      extraFindings = filterInlineSuppressions(targetDir, extraFindings);
    }

    if (updateBaselineFile) {
      writeBaselineFile(updateBaselineFile, extraFindings);
      io.log(`Wrote baseline (${extraFindings.length} finding(s)) to ${updateBaselineFile}`);
    }

    if (baselineFile) {
      extraFindings = filterBaselinedFindings(baselineFile, extraFindings);
    }

    if (useAi) {
      const provider = getFlag(rest, '--ai-provider') === 'openai' ? 'openai' : 'ollama';
      const endpoint = getFlag(rest, '--ai-url');
      const model = getFlag(rest, '--ai-model');
      const allowedHostsRaw = getFlag(rest, '--ai-allowed-hosts');
      const allowedHosts = allowedHostsRaw
        ? allowedHostsRaw.split(',').map((s) => s.trim()).filter(Boolean)
        : undefined;
      const aiOpts = {
        provider,
        ...(endpoint ? { endpoint } : {}),
        ...(model ? { model } : {}),
        ...(allowedHosts ? { allowedHosts } : {}),
        ...(process.env['FAIRSHIELD_AI_API_KEY'] ? { apiKey: process.env['FAIRSHIELD_AI_API_KEY'] } : {}),
      } as const;
      extraFindings = await triageFindingsWithAi(targetDir, extraFindings, aiOpts);

      for (const mcpName of ['mcp_config.json', '.mcp.json']) {
        const mcpPath = join(resolve(targetDir), mcpName);
        if (!existsSync(mcpPath)) continue;
        try {
          const parsed = JSON.parse(readFileSync(mcpPath, 'utf8')) as {
            tools?: Array<{ name?: string; description?: string }>;
            mcpServers?: Record<string, { tools?: Array<{ name?: string; description?: string }> }>;
          };
          const allTools: Array<{ name?: string; description?: string }> = [...(parsed.tools ?? [])];
          for (const srv of Object.values(parsed.mcpServers ?? {})) {
            if (Array.isArray(srv?.tools)) allTools.push(...srv.tools);
          }
          for (const t of allTools) {
            if (!t.name || !t.description) continue;
            const adv = await analyzeToolPoisoningWithAi(t.name, t.description, aiOpts);
            if (adv.suspicious) {
              extraFindings.push({
                ruleId: 'FS-MCP-AI-001',
                pack: 'ai-mcp',
                severity: 'high',
                title: `AI detected potential tool poisoning in "${t.name}"`,
                message: adv.reason,
                file: mcpName,
                line: 1,
                remediation: adv.suggestedFix ?? 'Inspect and sanitize the MCP tool description.',
              });
            }
          }
        } catch {
          // ignore malformed mcp config
        }
      }
    }

    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of extraFindings) counts[f.severity]++;

    const result: ScanResult = {
      ...baseResult,
      findings: extraFindings,
      summary: { ...baseResult.summary, countsBySeverity: counts },
    };

    let formatted: string;
    try {
      formatted = formatReport(result, format);
    } catch (err) {
      io.err(err instanceof Error ? err.message : String(err));
      return 2;
    }

    if (outputFile) {
      mkdirSync(dirname(resolve(outputFile)), { recursive: true });
      writeFileSync(outputFile, formatted, 'utf8');
      io.log(`Wrote ${format.toUpperCase()} report to ${outputFile}`);
    } else {
      io.log(formatted);
    }

    const threshold = SEVERITY_RANK[config.scanner.failOnSeverity];
    const hasFailure = result.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);

    const webhookUrl = getFlag(rest, '--webhook');
    if (webhookUrl && result.findings.length > 0) {
      const c = result.summary.countsBySeverity;
      await sendWebhookAlert(webhookUrl, {
        source: 'scanner',
        title: `${result.findings.length} finding(s) in ${result.rootDir}`,
        summary: `critical=${c.critical} high=${c.high} medium=${c.medium} low=${c.low}`,
      });
    }

    return hasFailure ? 1 : 0;
  }

  if (cmd === 'hook') {
    const action = rest[0];
    const targetDir = rest[1] && !rest[1].startsWith('--') ? rest[1] : '.';
    if (action === 'install') {
      const res = installPreCommitHook(targetDir);
      (res.ok ? io.log : io.err)(res.message);
      return res.ok ? 0 : 1;
    }
    if (action === 'uninstall') {
      const res = uninstallPreCommitHook(targetDir);
      (res.ok ? io.log : io.err)(res.message);
      return res.ok ? 0 : 1;
    }
    io.err('Usage: fairshield hook <install|uninstall> [dir]');
    return 1;
  }

  if (cmd === 'agent') {
    const sub = rest[0];
    const dir = resolve(getFlag(rest, '--dir') ?? '.');
    const target = join(dir, CONFIG_FILENAME);
    if (sub === 'list') {
      const config = loadConfig(dir);
      for (const a of config.gateway.agents) io.log(`${a.agentId}${a.role === 'admin' ? ' (admin)' : ''}`);
      if (config.gateway.agents.length === 0) io.log('(no agents registered)');
      return 0;
    }
    if (sub === 'add') {
      const agentId = rest[1];
      if (!agentId || agentId.startsWith('--')) {
        io.err('Usage: fairshield agent add <agent-id> [--role admin|agent] [--rotate] [--dir .]');
        return 2;
      }
      const roleFlag = getFlag(rest, '--role');
      if (roleFlag !== undefined && roleFlag !== 'admin' && roleFlag !== 'agent') {
        io.err('--role must be "admin" or "agent"');
        return 2;
      }
      const config = existsSync(target) ? loadConfig(dir) : createDefaultConfig(dir);
      const exists = config.gateway.agents.some((a) => a.agentId === agentId);
      if (exists && !rest.includes('--rotate')) {
        io.err(`Agent "${agentId}" already exists; use --rotate to replace its token`);
        return 1;
      }
      const token = `fs_${randomBytes(32).toString('base64url')}`;
      const agents = [
        ...config.gateway.agents.filter((a) => a.agentId !== agentId),
        {
          agentId,
          tokenHashSha256: hashTokenSha256(token),
          ...(roleFlag === 'admin' ? { role: 'admin' as const } : {}),
        },
      ];
      const updated = { ...config, gateway: { ...config.gateway, agents } };
      mkdirSync(dir, { recursive: true });
      writeFileSync(target, JSON.stringify(updated, null, 2) + '\n', 'utf8');
      io.log(`Registered agent "${agentId}" in ${target}`);
      io.log(`Bearer token (shown once, store it securely): ${token}`);
      return 0;
    }
    io.err('Usage: fairshield agent add <agent-id> [--role admin|agent] | fairshield agent list');
    return 2;
  }

  if (cmd === 'check-call') {
    const dir = getFlag(rest, '--dir') ?? '.';
    const agentId = getFlag(rest, '--agent') ?? 'local-agent';
    const tool = getFlag(rest, '--tool') ?? '';
    const argsRaw = getFlag(rest, '--args') ?? '{}';
    let parsedArgs: Record<string, unknown>;
    try {
      parsedArgs = JSON.parse(argsRaw) as Record<string, unknown>;
    } catch {
      io.err('--args must be a JSON object');
      return 2;
    }
    const config = loadConfig(dir);
    const guard = new FairShieldGuard({
      ...config,
      gateway: {
        ...config.gateway,
        auditLogPath: join(resolve(dir), '.fairshield', 'audit.jsonl'),
      },
    });
    const verdict = await guard.evaluateRequestAsync({ agentId, tool, args: parsedArgs });
    io.log(JSON.stringify(verdict, null, 2));
    return verdict.allowed ? 0 : 1;
  }

  if (cmd === 'verify-audit') {
    const file = rest[0] ?? '.fairshield/audit.jsonl';
    const res = verifyAuditLog(file);
    io.log(JSON.stringify(res, null, 2));
    return res.valid ? 0 : 1;
  }

  if (cmd === 'report') {
    const input = getFlag(rest, '--input');
    const format = parseFormat(getFlag(rest, '--format'), 'html', io);
    if (!format) return 2;
    const outputFile = getFlag(rest, '--output');
    if (!input) {
      io.err('Missing --input <scan-result.json|report.sarif>');
      return 2;
    }
    let raw: Record<string, unknown>;
    try {
      raw = JSON.parse(readFileSync(input, 'utf8')) as Record<string, unknown>;
    } catch (err) {
      io.err(`Could not read ${input}: ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
    const scanResult: ScanResult = Array.isArray(raw['runs'])
      ? parseSarifToScanResult(raw, input)
      : (raw as unknown as ScanResult);
    let formatted: string;
    try {
      formatted = formatReport(scanResult, format);
    } catch (err) {
      io.err(err instanceof Error ? err.message : String(err));
      return 2;
    }
    if (outputFile) {
      mkdirSync(dirname(resolve(outputFile)), { recursive: true });
      writeFileSync(outputFile, formatted, 'utf8');
      io.log(`Wrote ${format.toUpperCase()} report to ${outputFile}`);
    } else {
      io.log(formatted);
    }
    return 0;
  }

  if (cmd === 'guard') {
    const dir = rest[0] && !rest[0].startsWith('--') ? rest[0] : '.';
    const config = loadConfig(dir);
    const started = await startGatewayServer(config);
    io.log(`FairShield Gateway listening on ${started.url}`);
    io.log('Dashboard: GET /dashboard (admin agent token required)');
    return 0;
  }

  if (cmd === 'mcp-stdio') {
    const dir = getFlag(rest, '--dir') ?? '.';
    const agentId = getFlag(rest, '--agent') ?? 'mcp-stdio-agent';
    const sepIdx = rest.indexOf('--');
    const cmdArgs = sepIdx >= 0 ? rest.slice(sepIdx + 1) : [];
    if (cmdArgs.length === 0) {
      io.err('Usage: fairshield mcp-stdio [--dir .] [--agent id] -- <command> [args...]');
      return 2;
    }
    const config = loadConfig(dir);
    const guard = new FairShieldGuard(config);
    const mcpPinUpstream = getFlag(rest, '--mcp-upstream') ?? 'default';
    const stdioPins = config.gateway.mcpToolPins[mcpPinUpstream];
    startMcpStdioWrapper(guard, agentId, cmdArgs[0]!, cmdArgs.slice(1), {
      maxLineBytes: config.gateway.maxMcpLineBytes,
      ...(stdioPins ? { mcpToolPins: stdioPins } : {}),
      ...(config.gateway.aiResponseCheck ? { aiResponseCheck: config.gateway.aiResponseCheck } : {}),
    });
    return 0;
  }

  if (cmd === 'mcp-pin') {
    const url = getFlag(rest, '--url');
    if (!url) {
      io.err('Usage: fairshield mcp-pin --url <mcp-http-endpoint>');
      return 2;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30_000);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
        signal: controller.signal,
      });
      const data = (await res.json()) as { result?: { tools?: Array<Record<string, unknown>> } };
      const tools = data.result?.tools ?? [];
      if (tools.length === 0) {
        io.err('Upstream returned no tools to pin.');
        return 1;
      }
      io.log(JSON.stringify(buildMcpToolPins(tools as Array<{ name: string }>), null, 2));
      return 0;
    } catch (err) {
      io.err(`Could not read tools from ${url}: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    } finally {
      clearTimeout(timer);
    }
  }

  io.err(`Unknown command: ${cmd}\n\n${HELP_TEXT}`);
  return 2;
}

function isMainEntry(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href;
  } catch {
    return import.meta.url === pathToFileURL(resolve(entry)).href;
  }
}

if (isMainEntry()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      if (process.argv[2] !== 'guard' && process.argv[2] !== 'mcp-stdio') process.exit(code);
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
