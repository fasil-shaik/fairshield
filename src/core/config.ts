import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { FairShieldConfig, RulePackId, Severity } from './types.js';

export const CONFIG_FILENAME = 'fairshield.config.json';

/**
 * Patterns that are always ignored, on top of whatever the user configures.
 * The walker merges these with the configured list, so a user pattern starting
 * with `!` removes a default (for example `!tests`).
 */
export const DEFAULT_IGNORE_PATTERNS: readonly string[] = [
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.next',
  'examples/vulnerable-app',
  '.nuxt',
  '.cache',
  'vendor',
  '*.min.js',
  '*.min.css',
];
const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const PACKS: readonly RulePackId[] = ['secrets', 'code-injection', 'infra-manifests', 'ai-mcp'];

export function createDefaultConfig(rootDir = '.'): FairShieldConfig {
  return {
    version: 1,
    scanner: {
      enabledPacks: ['secrets', 'code-injection', 'infra-manifests', 'ai-mcp'],
      maxFileSizeBytes: 1_048_576,
      ignorePatterns: [...DEFAULT_IGNORE_PATTERNS],
      failOnSeverity: 'high',
    },
    gateway: {
      port: 7433,
      host: '127.0.0.1',
      allowedRoots: [resolve(rootDir)],
      blockPathTraversal: true,
      blockDangerousCommands: true,
      blockSSRF: true,
      redactSecrets: true,
      promptInjectionAction: 'redact',
      rateLimit: { maxRequests: 60, windowMs: 60_000, maxBudgetPerWindow: 1000 },
      agents: [],
      allowUnknownAgents: false,
      upstreams: {},
      auditLogPath: '.fairshield/audit.jsonl',
      mcpToolPins: {},
      upstreamTimeoutMs: 10_000,
      maxUpstreamResponseBytes: 5_242_880,
      maxMcpLineBytes: 1_048_576,
    },
  };
}

function fail(msg: string): never { throw new Error(`Invalid ${CONFIG_FILENAME}: ${msg}`); }
function isRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}
function checkKeys(obj: Record<string, unknown>, allowed: readonly string[], where: string): void {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) fail(`unknown key "${where}.${k}" (a typo would silently disable a control)`);
  }
}
function posInt(v: unknown, where: string, max = Number.MAX_SAFE_INTEGER): void {
  if (typeof v !== 'number' || !Number.isInteger(v) || v <= 0 || v > max) fail(`${where} must be a positive integer`);
}
function stringArray(v: unknown, where: string, nonEmpty = false): void {
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string' || x.length === 0)) {
    fail(`${where} must be an array of non-empty strings`);
  }
  if (nonEmpty && (v as unknown[]).length === 0) fail(`${where} must not be empty`);
}
function validateRateLimit(v: unknown, where: string): void {
  if (!isRecord(v)) fail(`${where} must be an object`);
  checkKeys(v, ['maxRequests', 'windowMs', 'maxBudgetPerWindow'], where);
  posInt(v['maxRequests'], `${where}.maxRequests`);
  posInt(v['windowMs'], `${where}.windowMs`);
  if (v['maxBudgetPerWindow'] !== undefined) {
    const b = v['maxBudgetPerWindow'];
    if (typeof b !== 'number' || !Number.isFinite(b) || b <= 0) fail(`${where}.maxBudgetPerWindow must be a positive finite number`);
  }
}

/** Validates a merged config; throws precisely instead of silently weakening controls. */
export function validateConfig(cfg: FairShieldConfig): FairShieldConfig {
  const c = cfg as unknown as Record<string, unknown>;
  checkKeys(c, ['version', 'scanner', 'gateway'], 'config');
  if (c['version'] !== 1) fail('version must be 1');
  const scanner = c['scanner'];
  const gateway = c['gateway'];
  if (!isRecord(scanner)) fail('scanner must be an object');
  if (!isRecord(gateway)) fail('gateway must be an object');
  checkKeys(scanner, ['enabledPacks', 'maxFileSizeBytes', 'ignorePatterns', 'failOnSeverity'], 'scanner');
  checkKeys(gateway, ['port', 'host', 'allowedRoots', 'blockPathTraversal', 'blockDangerousCommands', 'blockSSRF', 'redactSecrets', 'promptInjectionAction', 'rateLimit', 'agents', 'allowUnknownAgents', 'upstreams', 'auditLogPath', 'requireApprovalTools', 'approvalTtlMs', 'alertWebhookUrl', 'aiResponseCheck', 'mcpToolPins', 'semanticCheck', 'upstreamTimeoutMs', 'maxUpstreamResponseBytes', 'maxMcpLineBytes'], 'gateway');

  if (!Array.isArray(scanner['enabledPacks']) || scanner['enabledPacks'].length === 0 ||
      scanner['enabledPacks'].some((p) => !PACKS.includes(p as RulePackId))) {
    fail(`scanner.enabledPacks must be a non-empty subset of ${PACKS.join(', ')}`);
  }
  posInt(scanner['maxFileSizeBytes'], 'scanner.maxFileSizeBytes', 100 * 1024 * 1024);
  stringArray(scanner['ignorePatterns'], 'scanner.ignorePatterns');
  if (!SEVERITIES.includes(scanner['failOnSeverity'] as Severity)) {
    fail(`scanner.failOnSeverity must be one of ${SEVERITIES.join(', ')}`);
  }

  const port = gateway['port'];
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 0 || port > 65_535) {
    fail('gateway.port must be an integer between 0 and 65535');
  }
  if (typeof gateway['host'] !== 'string' || gateway['host'].length === 0) fail('gateway.host must be a non-empty string');
  stringArray(gateway['allowedRoots'], 'gateway.allowedRoots', true);
  for (const k of ['blockPathTraversal', 'blockDangerousCommands', 'blockSSRF', 'redactSecrets'] as const) {
    if (typeof gateway[k] !== 'boolean') fail(`gateway.${k} must be a boolean`);
  }
  if (gateway['allowUnknownAgents'] !== undefined && typeof gateway['allowUnknownAgents'] !== 'boolean') {
    fail('gateway.allowUnknownAgents must be a boolean');
  }
  if (!['deny', 'redact', 'warn'].includes(gateway['promptInjectionAction'] as string)) {
    fail('gateway.promptInjectionAction must be deny, redact, or warn');
  }
  if (gateway['requireApprovalTools'] !== undefined) {
    stringArray(gateway['requireApprovalTools'], 'gateway.requireApprovalTools');
  }
  if (gateway['approvalTtlMs'] !== undefined) {
    posInt(gateway['approvalTtlMs'], 'gateway.approvalTtlMs', 86_400_000);
  }
  if (gateway['aiResponseCheck'] !== undefined) {
    if (!isRecord(gateway['aiResponseCheck'])) fail('gateway.aiResponseCheck must be an object');
    checkKeys(gateway['aiResponseCheck'], ['provider', 'endpoint', 'model', 'allowedHosts'], 'gateway.aiResponseCheck');
    if (gateway['aiResponseCheck']['allowedHosts'] !== undefined) {
      stringArray(gateway['aiResponseCheck']['allowedHosts'], 'gateway.aiResponseCheck.allowedHosts');
    }
  }
  if (gateway['alertWebhookUrl'] !== undefined) {
    let wh: URL | undefined;
    try { wh = new URL(String(gateway['alertWebhookUrl'])); } catch { fail('gateway.alertWebhookUrl must be a valid URL'); }
    if (wh && wh.protocol !== 'http:' && wh.protocol !== 'https:') {
      fail('gateway.alertWebhookUrl must use http or https');
    }
  }
  validateRateLimit(gateway['rateLimit'], 'gateway.rateLimit');

  if (!Array.isArray(gateway['agents'])) fail('gateway.agents must be an array');
  const seen = new Set<string>();
  for (const [i, agent] of (gateway['agents'] as unknown[]).entries()) {
    const where = `gateway.agents[${i}]`;
    if (!isRecord(agent)) fail(`${where} must be an object`);
    checkKeys(agent, ['agentId', 'tokenHashSha256', 'role', 'allowedTools', 'deniedTools', 'requireApprovalTools', 'rateLimit'], where);
    if (agent['role'] !== undefined && agent['role'] !== 'admin' && agent['role'] !== 'agent') {
      fail(`${where}.role must be "admin" or "agent"`);
    }
    if (typeof agent['agentId'] !== 'string' || agent['agentId'].length === 0) fail(`${where}.agentId must be a non-empty string`);
    if (seen.has(agent['agentId'] as string)) fail(`duplicate agentId "${String(agent['agentId'])}"`);
    seen.add(agent['agentId'] as string);
    if (typeof agent['tokenHashSha256'] !== 'string' || !/^[a-f0-9]{64}$/i.test(agent['tokenHashSha256'])) {
      fail(`${where}.tokenHashSha256 must be a 64-character SHA-256 hex digest (use: fairshield agent add <id>)`);
    }
    if (agent['allowedTools'] !== undefined) stringArray(agent['allowedTools'], `${where}.allowedTools`);
    if (agent['deniedTools'] !== undefined) stringArray(agent['deniedTools'], `${where}.deniedTools`);
    if (agent['requireApprovalTools'] !== undefined) stringArray(agent['requireApprovalTools'], `${where}.requireApprovalTools`);
    if (agent['rateLimit'] !== undefined) validateRateLimit(agent['rateLimit'], `${where}.rateLimit`);
  }

  if (!isRecord(gateway['upstreams'])) fail('gateway.upstreams must be an object');
  for (const [name, up] of Object.entries(gateway['upstreams'])) {
    if (!isRecord(up)) fail(`gateway.upstreams.${name} must be an object`);
    checkKeys(up, ['url', 'headers'], `gateway.upstreams.${name}`);
    let url: URL | undefined;
    try { url = new URL(String(up['url'] ?? '')); } catch { fail(`gateway.upstreams.${name}.url must be a valid URL`); }
    if (url && url.protocol !== 'http:' && url.protocol !== 'https:') fail(`gateway.upstreams.${name}.url must use http or https`);
    if (up['headers'] !== undefined &&
        (!isRecord(up['headers']) || Object.values(up['headers']).some((v) => typeof v !== 'string'))) {
      fail(`gateway.upstreams.${name}.headers must be an object of strings`);
    }
  }
  if (typeof gateway['auditLogPath'] !== 'string' || gateway['auditLogPath'].length === 0) {
    fail('gateway.auditLogPath must be a non-empty string');
  }

  posInt(gateway['upstreamTimeoutMs'], 'gateway.upstreamTimeoutMs', 600_000);
  posInt(gateway['maxUpstreamResponseBytes'], 'gateway.maxUpstreamResponseBytes', 512 * 1024 * 1024);
  posInt(gateway['maxMcpLineBytes'], 'gateway.maxMcpLineBytes', 512 * 1024 * 1024);

  if (!isRecord(gateway['mcpToolPins'])) fail('gateway.mcpToolPins must be an object');
  for (const [upstream, pins] of Object.entries(gateway['mcpToolPins'])) {
    const where = `gateway.mcpToolPins.${upstream}`;
    if (!isRecord(pins)) fail(`${where} must be an object of tool name to sha256`);
    for (const [tool, hash] of Object.entries(pins)) {
      if (typeof hash !== 'string' || !/^[a-f0-9]{64}$/i.test(hash)) {
        fail(`${where}.${tool} must be a 64-character SHA-256 hex digest (use: fairshield mcp-pin)`);
      }
    }
  }

  if (gateway['semanticCheck'] !== undefined) {
    const sem = gateway['semanticCheck'];
    if (!isRecord(sem)) fail('gateway.semanticCheck must be an object');
    checkKeys(sem, ['url', 'timeoutMs'], 'gateway.semanticCheck');
    let semUrl: URL | undefined;
    try { semUrl = new URL(String(sem['url'] ?? '')); } catch { fail('gateway.semanticCheck.url must be a valid URL'); }
    if (semUrl && semUrl.protocol !== 'http:' && semUrl.protocol !== 'https:') {
      fail('gateway.semanticCheck.url must use http or https');
    }
    posInt(sem['timeoutMs'], 'gateway.semanticCheck.timeoutMs', 600_000);
  }
  return cfg;
}

export function loadConfig(dir = '.'): FairShieldConfig {
  const defaults = createDefaultConfig(dir);
  const configPath = join(resolve(dir), CONFIG_FILENAME);
  if (!existsSync(configPath)) return validateConfig(defaults);
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(configPath, 'utf8'));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to parse ${CONFIG_FILENAME} at ${configPath}: ${msg}`);
  }
  if (!isRecord(raw)) fail('root must be a JSON object');
  checkKeys(raw, ['version', 'scanner', 'gateway'], 'config');
  if (raw['version'] !== undefined && raw['version'] !== 1) fail('version must be 1');
  const scannerIn = raw['scanner'] === undefined ? {} : raw['scanner'];
  const gatewayIn = raw['gateway'] === undefined ? {} : raw['gateway'];
  if (!isRecord(scannerIn)) fail('scanner must be an object');
  if (!isRecord(gatewayIn)) fail('gateway must be an object');
  const rateLimitIn = gatewayIn['rateLimit'] === undefined ? {} : gatewayIn['rateLimit'];
  if (!isRecord(rateLimitIn)) fail('gateway.rateLimit must be an object');
  const merged: FairShieldConfig = {
    version: 1,
    scanner: { ...defaults.scanner, ...(scannerIn as Partial<FairShieldConfig['scanner']>) },
    gateway: {
      ...defaults.gateway,
      ...(gatewayIn as Partial<FairShieldConfig['gateway']>),
      rateLimit: { ...defaults.gateway.rateLimit, ...(rateLimitIn as Partial<FairShieldConfig['gateway']['rateLimit']>) },
      allowedRoots: Array.isArray(gatewayIn['allowedRoots'])
        ? (gatewayIn['allowedRoots'] as unknown[]).map((r) => resolve(dir, String(r)))
        : defaults.gateway.allowedRoots,
    },
  };
  return validateConfig(merged);
}
