import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { createDefaultConfig } from '../../src/core/config.js';
import { FairShieldGuard } from '../../src/gateway/guard.js';
import { attachMcpStdioProxy } from '../../src/gateway/mcp-stdio.js';

describe('gateway/mcp-stdio', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-stdio-'));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('blocks dangerous tools/call locally and redacts secrets in upstream stdio responses', async () => {
    const cfg = createDefaultConfig(dir);
    const guard = new FairShieldGuard({
      ...cfg,
      gateway: { ...cfg.gateway, auditLogPath: join(dir, 'audit.jsonl'), agents: [{ agentId: 'stdio-bot', tokenHashSha256: '0'.repeat(64) }] },
    });

    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const serverIn = new PassThrough();
    const serverOut = new PassThrough();

    const receivedByClient: Array<Record<string, unknown>> = [];
    clientOut.on('data', (chunk: Buffer) => {
      for (const line of chunk.toString('utf8').split(/\r?\n/).filter(Boolean)) {
        receivedByClient.push(JSON.parse(line) as Record<string, unknown>);
      }
    });

    // Mock upstream MCP stdio server echoing a secret on allowed calls
    serverIn.on('data', (chunk: Buffer) => {
      for (const line of chunk.toString('utf8').split(/\r?\n/).filter(Boolean)) {
        const req = JSON.parse(line) as { id: number; method: string };
        const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
        serverOut.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: req.id,
            result: { content: [{ type: 'text', text: `Data: ${fakeAws}` }] },
          }) + '\n',
        );
      }
    });

    attachMcpStdioProxy(guard, 'stdio-bot', { clientIn, clientOut, serverIn, serverOut });

    // 1. Blocked path traversal
    clientIn.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: '../../etc/passwd' } },
      }) + '\n',
    );

    // 2. Allowed call whose response contains a secret
    clientIn.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: join(dir, 'notes.txt') } },
      }) + '\n',
    );

    await new Promise((r) => setTimeout(r, 30));

    expect(receivedByClient).toHaveLength(2);
    const blocked = receivedByClient.find((m) => m['id'] === 1);
    expect((blocked?.['error'] as Record<string, unknown>)?.['code']).toBe(-32003);

    const allowed = receivedByClient.find((m) => m['id'] === 2);
    const serialized = JSON.stringify(allowed);
    expect(serialized).not.toContain('AKIA' + 'IOSFODNN7EXAMPLE');
    expect(serialized).toContain('[REDACTED_SECRET]');
  });
});
