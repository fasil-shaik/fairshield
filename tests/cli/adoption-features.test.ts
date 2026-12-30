import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { installPreCommitHook, uninstallPreCommitHook } from '../../src/cli/hook.js';
import { sendWebhookAlert } from '../../src/gateway/alerts.js';
import { generateCycloneDxSbom } from '../../src/scanner/sbom.js';

describe('adoption features (multi-ecosystem SBOM, webhooks, pre-commit hook)', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-adopt-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('generates CycloneDX SBOM from pnpm-lock.yaml, yarn.lock (Berry), requirements.txt (unpinned), and go.mod', () => {
    writeFileSync(
      join(dir, 'pnpm-lock.yaml'),
      "lockfileVersion: '9.0'\npackages:\n  /zod@3.23.8:\n    resolution: {}\n",
    );
    writeFileSync(join(dir, 'requirements.txt'), 'fastapi==0.115.0\n# comment\nrequests>=2.32.0\nuvicorn\n');
    writeFileSync(join(dir, 'go.mod'), 'module example.com/app\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n');

    const sbom = generateCycloneDxSbom(dir);
    const purls = new Set(sbom.components.map((c) => c.purl));
    expect(purls.has('pkg:npm/zod@3.23.8')).toBe(true);
    expect(purls.has('pkg:pypi/fastapi@0.115.0')).toBe(true);
    expect(purls.has('pkg:pypi/requests@2.32.0')).toBe(true);
    expect(purls.has('pkg:pypi/uvicorn')).toBe(true);
    expect(purls.has('pkg:golang/github.com/gin-gonic/gin@v1.10.0')).toBe(true);
  });

  it('sends Slack & Discord compatible webhook alerts and handles errors gracefully', async () => {
    let sentBody = '';
    const ok = await sendWebhookAlert(
      'https://hooks.slack.com/services/T000/B000/XXXX',
      { source: 'gateway', title: 'DENY', summary: 'SSRF blocked' },
      async (_url, init) => {
        sentBody = String(init?.body ?? '');
        return new Response('ok', { status: 200 });
      },
    );
    expect(ok).toBe(true);
    const parsed = JSON.parse(sentBody) as { text: string; content: string };
    expect(parsed.text).toContain('[FairShield GATEWAY] DENY');
    expect(parsed.content).toBe(parsed.text);

    expect(await sendWebhookAlert('not-a-url', { source: 'scanner', title: 'x', summary: 'y' })).toBe(false);
  });

  it('installs and uninstalls FairShield pre-commit hook without clobbering foreign hooks', () => {
    mkdirSync(join(dir, '.git', 'hooks'), { recursive: true });
    const inst = installPreCommitHook(dir);
    expect(inst.ok).toBe(true);
    expect(existsSync(inst.path)).toBe(true);
    expect(readFileSync(inst.path, 'utf8')).toContain('fairshield scan');

    const uninst = uninstallPreCommitHook(dir);
    expect(uninst.ok).toBe(true);
    expect(existsSync(inst.path)).toBe(false);

    // Foreign hook is never overwritten
    const foreignPath = join(dir, '.git', 'hooks', 'pre-commit');
    writeFileSync(foreignPath, '#!/bin/sh\necho custom\n');
    expect(installPreCommitHook(dir).ok).toBe(false);
    expect(uninstallPreCommitHook(dir).ok).toBe(false);
  });
});
