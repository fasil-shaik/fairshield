import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { FairShieldConfig } from './types.js';

export const CONFIG_FILENAME = 'fairshield.config.json';

/**
 * Patterns that are always ignored, on top of whatever the user configures.
 * A user pattern starting with `!` removes a default (for example `!tests`).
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
  '.nuxt',
  '.cache',
  'vendor',
  'tests',
  'test',
  '__tests__',
  'fixtures',
  'testdata',
  '*.min.js',
  '*.min.css',
];

export function createDefaultConfig(rootDir = '.'): FairShieldConfig {
  return {
    version: 1,
    scanner: {
      enabledPacks: ['secrets', 'code-injection', 'infra-manifests', 'ai-mcp'],
      maxFileSizeBytes: 1_048_576, // 1 MiB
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
      rateLimit: {
        maxRequests: 60,
        windowMs: 60_000,
        maxBudgetPerWindow: 1000,
      },
      agents: [],
      upstreams: {},
      auditLogPath: '.fairshield/audit.jsonl',
      mcpToolPins: {},
      upstreamTimeoutMs: 30_000,
      maxUpstreamResponseBytes: 5_242_880, // 5 MiB
      maxMcpLineBytes: 1_048_576, // 1 MiB
    },
  };
}

export function loadConfig(dir = '.'): FairShieldConfig {
  const defaults = createDefaultConfig(dir);
  const configPath = join(resolve(dir), CONFIG_FILENAME);
  if (!existsSync(configPath)) {
    return defaults;
  }

  let raw: unknown;
  try {
    const content = readFileSync(configPath, 'utf8');
    raw = JSON.parse(content);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to parse ${CONFIG_FILENAME} at ${configPath}: ${msg}`);
  }

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid ${CONFIG_FILENAME}: root must be a JSON object`);
  }

  const obj = raw as Record<string, unknown>;
  const scannerIn = (obj['scanner'] && typeof obj['scanner'] === 'object' ? obj['scanner'] : {}) as Record<
    string,
    unknown
  >;
  const gatewayIn = (obj['gateway'] && typeof obj['gateway'] === 'object' ? obj['gateway'] : {}) as Record<
    string,
    unknown
  >;
  const rateLimitIn = (
    gatewayIn['rateLimit'] && typeof gatewayIn['rateLimit'] === 'object' ? gatewayIn['rateLimit'] : {}
  ) as Record<string, unknown>;

  return {
    version: 1,
    scanner: {
      ...defaults.scanner,
      ...(scannerIn as Partial<FairShieldConfig['scanner']>),
    },
    gateway: {
      ...defaults.gateway,
      ...(gatewayIn as Partial<FairShieldConfig['gateway']>),
      rateLimit: {
        ...defaults.gateway.rateLimit,
        ...(rateLimitIn as Partial<FairShieldConfig['gateway']['rateLimit']>),
      },
    },
  };
}
