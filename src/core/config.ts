import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { FairShieldConfig } from './types.js';

export const CONFIG_FILENAME = 'fairshield.config.json';

export function createDefaultConfig(rootDir = '.'): FairShieldConfig {
  return {
    version: 1,
    scanner: {
      enabledPacks: ['secrets', 'code-injection', 'infra-manifests', 'ai-mcp'],
      maxFileSizeBytes: 1_048_576, // 1 MiB
      ignorePatterns: ['.git', 'node_modules', 'dist', 'build', 'coverage', '.next'],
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
