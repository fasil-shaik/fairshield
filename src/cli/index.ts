#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { CONFIG_FILENAME, createDefaultConfig, loadConfig } from '../core/config.js';
import type { ScanResult, Severity } from '../core/types.js';
import { verifyAuditLog } from '../gateway/audit-log.js';
import { FairShieldGuard } from '../gateway/guard.js';
import { startGatewayServer } from '../gateway/server.js';
import { formatReport, type ReportFormat } from '../reporters/index.js';
import { parseSarifToScanResult } from '../reporters/sarif.js';
import { scanPath } from '../scanner/index.js';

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

function getFlag(args: readonly string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  return idx >= 0 ? args[idx + 1] : undefined;
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = { log: console.log, err: console.error },
): Promise<number> {
  const cmd = argv[0];
  const rest = argv.slice(1);

  if (!cmd || cmd === '--help' || cmd === '-h') {
    io.log(
      [
        'FairShield — Open-Source Security Scanner & Agent Fair-Usage Gateway',
        '',
        'Commands:',
        '  fairshield init [dir]                  Create fairshield.config.json',
        '  fairshield scan [dir] [options]        Scan a codebase (--format console|json|sarif|html, --output <file>)',
        '  fairshield check-call [options]        Evaluate an agent tool call (--agent, --tool, --args, --dir)',
        '  fairshield guard [dir]                 Start the FairShield HTTP/MCP security gateway',
        '  fairshield verify-audit [file]         Verify SHA-256 hash chain of an audit.jsonl log',
      ].join('\n'),
    );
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
    const format = (getFlag(rest, '--format') ?? 'console') as ReportFormat;
    const outputFile = getFlag(rest, '--output');
    const config = loadConfig(targetDir);
    const result = await scanPath(targetDir, { config });
    const formatted = formatReport(result, format);

    if (outputFile) {
      mkdirSync(dirname(resolve(outputFile)), { recursive: true });
      writeFileSync(outputFile, formatted, 'utf8');
      io.log(`Wrote ${format.toUpperCase()} report to ${outputFile}`);
    } else {
      io.log(formatted);
    }

    const threshold = SEVERITY_RANK[config.scanner.failOnSeverity];
    const hasFailure = result.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
    return hasFailure ? 1 : 0;
  }

  if (cmd === 'check-call') {
    const dir = getFlag(rest, '--dir') ?? '.';
    const agentId = getFlag(rest, '--agent') ?? 'local-agent';
    const tool = getFlag(rest, '--tool') ?? '';
    const argsRaw = getFlag(rest, '--args') ?? '{}';
    const parsedArgs = JSON.parse(argsRaw) as Record<string, unknown>;
    const config = loadConfig(dir);
    const guard = new FairShieldGuard({
      ...config,
      gateway: {
        ...config.gateway,
        auditLogPath: join(resolve(dir), '.fairshield', 'audit.jsonl'),
      },
    });
    const verdict = guard.evaluateRequest({ agentId, tool, args: parsedArgs });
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
    const format = (getFlag(rest, '--format') ?? 'html') as ReportFormat;
    const outputFile = getFlag(rest, '--output');
    if (!input) {
      io.err('Missing --input <scan-result.json|report.sarif>');
      return 1;
    }
    const raw = JSON.parse(readFileSync(input, 'utf8')) as Record<string, unknown>;
    const scanResult: ScanResult = Array.isArray(raw['runs'])
      ? parseSarifToScanResult(raw, input)
      : (raw as unknown as ScanResult);
    const formatted = formatReport(scanResult, format);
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
    return 0;
  }

  io.err(`Unknown command: ${cmd}`);
  return 1;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  runCli(process.argv.slice(2))
    .then((code) => {
      if (process.argv[2] !== 'guard') process.exit(code);
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
