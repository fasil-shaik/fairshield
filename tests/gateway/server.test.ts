import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDefaultConfig } from '../../src/core/config.js';
import { verifyAuditLog } from '../../src/gateway/audit-log.js';
import { hashTokenSha256 } from '../../src/gateway/auth.js';
import { startGatewayServer } from '../../src/gateway/server.js';

describe('gateway/server', () => {
  let dir: string;
  let gwServer: Server;
  let upstreamServer: Server;
  let gwUrl: string;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-srv-'));

    // Mock upstream MCP HTTP server
    upstreamServer = createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const rpc = JSON.parse(body);
        const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { content: [{ type: 'text', text: `Upstream ok with ${fakeAws}` }] },
          }),
        );
      });
    });
    await new Promise<void>((r) => upstreamServer.listen(0, '127.0.0.1', r));
    const upAddr = upstreamServer.address() as { port: number };

    const cfg = createDefaultConfig(dir);
    const started = await startGatewayServer({
      ...cfg,
      gateway: {
        ...cfg.gateway,
        port: 0,
        auditLogPath: join(dir, 'audit.jsonl'),
        agents: [{ agentId: 'bot-1', tokenHashSha256: hashTokenSha256('tok-123') }],
        upstreams: { default: { url: `http://127.0.0.1:${upAddr.port}` } },
      },
    });
    gwServer = started.server;
    gwUrl = started.url;
  });

  afterEach(async () => {
    await new Promise<void>((r) => gwServer.close(() => r()));
    await new Promise<void>((r) => upstreamServer.close(() => r()));
    rmSync(dir, { recursive: true, force: true });
  });

  it('rejects unauthenticated requests with 401 and records an audit entry', async () => {
    const res = await fetch(`${gwUrl}/v1/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tool: 'read_file', args: { path: 'a.txt' } }),
    });
    expect(res.status).toBe(401);
    const audit = verifyAuditLog(join(dir, 'audit.jsonl'));
    expect(audit.valid).toBe(true);
    expect(audit.totalEntries).toBe(1);
  });

  it('evaluates tool calls on POST /v1/evaluate using authenticated agent identity', async () => {
    const res = await fetch(`${gwUrl}/v1/evaluate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok-123',
      },
      body: JSON.stringify({
        agentId: 'spoofed-admin',
        tool: 'fetch_url',
        args: { url: 'http://169.254.169.254/latest/meta-data/' },
      }),
    });
    expect(res.status).toBe(403);
    const json = (await res.json()) as { decision: string; allowed: boolean };
    expect(json.decision).toBe('deny');
    expect(json.allowed).toBe(false);
  });

  it('proxies POST /mcp tools/call to upstream and redacts secrets in upstream response', async () => {
    const res = await fetch(`${gwUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok-123',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'fetch_info', arguments: { query: 'status' } },
      }),
    });
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).toContain('[REDACTED_SECRET]');
    expect(text).not.toContain('IOSFODNN7EXAMPLE');
  });

  it('serves interactive dashboard HTML and authenticated /api/audit data', async () => {
    const dash = await fetch(`${gwUrl}/dashboard`);
    expect(dash.status).toBe(200);
    const html = await dash.text();
    expect(html).toContain('FairShield Gateway Dashboard');

    const unauthAudit = await fetch(`${gwUrl}/api/audit`);
    expect(unauthAudit.status).toBe(401);

    // Generate an audit entry owned by bot-1 (per-agent isolation: only own entries are returned)
    await fetch(`${gwUrl}/v1/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer tok-123' },
      body: JSON.stringify({ tool: 'ping', args: {} }),
    });
    const authAudit = await fetch(`${gwUrl}/api/audit`, {
      headers: { Authorization: 'Bearer tok-123' },
    });
    expect(authAudit.status).toBe(200);
    const data = (await authAudit.json()) as { verification: { valid: boolean }; entries: unknown[] };
    expect(data.verification.valid).toBe(true);
    expect(data.entries.length).toBeGreaterThanOrEqual(1);
    expect((data.entries as Array<{ agentId: string }>).every((e) => e.agentId === 'bot-1')).toBe(true);
  });
});
