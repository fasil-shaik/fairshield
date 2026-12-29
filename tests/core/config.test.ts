import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDefaultConfig, loadConfig } from '../../src/core/config.js';

describe('core/config', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-cfg-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('creates a valid default config', () => {
    const cfg = createDefaultConfig();
    expect(cfg.version).toBe(1);
    expect(cfg.scanner.enabledPacks).toEqual(['secrets', 'code-injection', 'infra-manifests', 'ai-mcp']);
    expect(cfg.gateway.rateLimit.maxRequests).toBeGreaterThan(0);
    expect(cfg.gateway.promptInjectionAction).toBe('redact');
  });

  it('loads and merges fairshield.config.json from directory', () => {
    writeFileSync(
      join(dir, 'fairshield.config.json'),
      JSON.stringify({
        scanner: { enabledPacks: ['secrets'] },
        gateway: {
          rateLimit: { maxRequests: 10, windowMs: 5000 },
        },
      }),
    );
    const cfg = loadConfig(dir);
    expect(cfg.scanner.enabledPacks).toEqual(['secrets']);
    expect(cfg.gateway.rateLimit.maxRequests).toBe(10);
    expect(cfg.gateway.rateLimit.windowMs).toBe(5000);
    expect(cfg.gateway.blockSSRF).toBe(true);
  });

  it('throws a clear error on invalid JSON config', () => {
    writeFileSync(join(dir, 'fairshield.config.json'), '{ invalid json');
    expect(() => loadConfig(dir)).toThrow(/fairshield\.config\.json/i);
  });
});
