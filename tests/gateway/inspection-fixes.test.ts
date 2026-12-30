import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { createServer, type Server } from 'node:http';
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createDefaultConfig } from '../../src/core/config.js';
import type { FairShieldConfig } from '../../src/core/types.js';
import { auditHeadPath, verifyAuditLog } from '../../src/gateway/audit-log.js';
import { hashTokenSha256 } from '../../src/gateway/auth.js';
import { detectSSRFAsync, isPrivateAddress } from '../../src/gateway/detectors.js';
import { FairShieldGuard } from '../../src/gateway/guard.js';
import { startGatewayServer } from '../../src/gateway/server.js';

const AGENTS = [{ agentId: 'agent-a', tokenHashSha256: '0'.repeat(64) }];
const FAKE_AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';

function makeGuard(dir: string, extra: Record<string, unknown> = {}): FairShieldGuard {
  const cfg = createDefaultConfig(dir);
  return new FairShieldGuard({
    ...cfg,
    gateway: { ...cfg.gateway, auditLogPath: join(dir, 'audit.jsonl'), agents: AGENTS, ...extra },
  } as FairShieldConfig);
}

describe('inspection fixes', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'fairshield-insp-'));
  });
  afterEach(() => {
    delete process.env['FAIRSHIELD_AUDIT_KEY'];
    rmSync(dir, { recursive: true, force: true });
  });

  it('1+2: HMAC audit log verifies, and deleting only the anchor fails', () => {
    process.env['FAIRSHIELD_AUDIT_KEY'] = 'test-audit-key';
    const auditPath = join(dir, 'audit.jsonl');
    const guard = makeGuard(dir);
    guard.evaluateRequest({ agentId: 'agent-a', tool: 'ping', args: {} });
    guard.evaluateRequest({ agentId: 'agent-a', tool: 'ping', args: {} });
    expect(verifyAuditLog(auditPath)).toEqual({ valid: true, totalEntries: 2 });

    // Tail truncation + anchor deletion must not verify.
    const lines = readFileSync(auditPath, 'utf8').trim().split('\n');
    rmSync(auditHeadPath(auditPath));
    const noAnchor = verifyAuditLog(auditPath);
    expect(noAnchor.valid).toBe(false);
    expect(noAnchor.reason).toMatch(/head record is missing/i);
    expect(lines).toHaveLength(2);
  });

  it('2: unkeyed log with anchor deleted fails verification', () => {
    const auditPath = join(dir, 'audit.jsonl');
    const guard = makeGuard(dir);
    guard.evaluateRequest({ agentId: 'agent-a', tool: 'ping', args: {} });
    expect(verifyAuditLog(auditPath).valid).toBe(true);
    rmSync(auditHeadPath(auditPath));
    expect(verifyAuditLog(auditPath).valid).toBe(false);
  });

  it('3: semantic deny writes one entry and does not consume quota', async () => {
    const guard = makeGuard(dir, { rateLimit: { maxRequests: 1, windowMs: 60_000 } });
    const call = { agentId: 'agent-a', tool: 'read_file', args: { path: join(dir, 'notes.txt') } };
    const denied = await guard.evaluateRequestWithSemanticCheck(call, async () => ({ block: true, reason: 'no' }));
    expect(denied.allowed).toBe(false);
    const allowed = await guard.evaluateRequestWithSemanticCheck(call, async () => ({ block: false }));
    expect(allowed.allowed).toBe(true);
    const lines = readFileSync(join(dir, 'audit.jsonl'), 'utf8').trim().split('\n');
    expect(lines).toHaveLength(2);
  });

  it('6: SSRF fails closed on hostname cap and DNS failure; IPv6 ranges classified', async () => {
    const many: Record<string, unknown> = {};
    for (let i = 0; i < 17; i++) many[`u${i}`] = `https://host${i}.example.com/`;
    expect(await detectSSRFAsync(many, { resolveHost: async () => ['93.184.216.34'] })).toMatch(/too many hostnames/i);

    expect(
      await detectSSRFAsync(
        { url: 'https://unresolvable.example.com/' },
        { resolveHost: async () => { throw new Error('ENOTFOUND'); } },
      ),
    ).toMatch(/could not be resolved/i);
    expect(
      await detectSSRFAsync({ url: 'https://empty.example.com/' }, { resolveHost: async () => [] }),
    ).toMatch(/no addresses/i);

    for (const addr of ['ff02::1', 'fec0::1', '100::1', '2001:db8::1', '64:ff9b::7f00:1', '64:ff9b:1::1',
      '2002:7f00:1::1', '::ffff:7f00:1', 'fe9a::1', '5f00::1']) {
      expect(isPrivateAddress(addr), addr).toBe(true);
    }
    for (const addr of ['2606:4700:4700::1111', '64:ff9b::5db8:d822', '2002:5db8:d822::1']) {
      expect(isPrivateAddress(addr), addr).toBe(false);
    }
  });

  it('7: traversal under unlisted keys is blocked; content blobs still allowed', () => {
    const guard = makeGuard(dir);
    for (const args of [
      { location: '../../etc/passwd' },
      { uriPath: '..\\..\\secret.txt' },
      { whatever: { deep: ['../../etc/passwd'] } },
      { fileLocation: '/etc/passwd' },
    ]) {
      const v = guard.evaluateRequest({ agentId: 'agent-a', tool: 'read_file', args });
      expect(v.allowed, JSON.stringify(args)).toBe(false);
      expect(v.ruleHits).toContain('FS-GW-PATH-TRAVERSAL');
    }
    const write = guard.evaluateRequest({
      agentId: 'agent-a',
      tool: 'write_file',
      args: { path: join(dir, 'a.txt'), content: 'import x from ../../lib/x' },
    });
    expect(write.allowed).toBe(true);
  });

  describe('server: session scope, MCP guarding, audit pagination', () => {
    let gw: Server;
    let upstream: Server;
    let gwUrl: string;
    let upstreamBodies: Array<Record<string, unknown>>;

    beforeEach(async () => {
      upstreamBodies = [];
      upstream = createServer((req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          const rpc = JSON.parse(body) as Record<string, unknown>;
          upstreamBodies.push(rpc);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc['id'] ?? null, result: { ok: true, params: rpc['params'] } }));
        });
      });
      await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', r));
      const upstreamPort = (upstream.address() as { port: number }).port;
      const cfg = createDefaultConfig(dir);
      const started = await startGatewayServer({
        ...cfg,
        gateway: {
          ...cfg.gateway,
          port: 0,
          auditLogPath: join(dir, 'audit.jsonl'),
          agents: [
            { agentId: 'bot-1', tokenHashSha256: hashTokenSha256('tok-123') },
            { agentId: 'admin-1', tokenHashSha256: hashTokenSha256('admin-123'), role: 'admin' },
          ],
          upstreams: { default: { url: `http://127.0.0.1:${upstreamPort}` } },
          mcpToolPins: {},
        },
      });
      gw = started.server;
      gwUrl = started.url;
    });

    afterEach(async () => {
      gw.closeAllConnections?.();
      upstream.closeAllConnections?.();
      await new Promise<void>((r) => gw.close(() => r()));
      await new Promise<void>((r) => upstream.close(() => r()));
    });

    async function login(): Promise<string> {
      const res = await fetch(`${gwUrl}/dashboard/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'token=admin-123',
        redirect: 'manual',
      });
      expect(res.status).toBe(303);
      return (res.headers.get('set-cookie') ?? '').split(';')[0]!;
    }

    it('5: dashboard cookie cannot call evaluate/MCP; logout revokes it', async () => {
      const cookie = await login();
      expect((await fetch(`${gwUrl}/dashboard`, { headers: { cookie } })).status).toBe(200);
      expect((await fetch(`${gwUrl}/api/audit`, { headers: { cookie } })).status).toBe(200);

      const evaluate = await fetch(`${gwUrl}/v1/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', cookie },
        body: JSON.stringify({ tool: 'ping', args: {} }),
      });
      expect(evaluate.status).toBe(401);

      const mcp = await fetch(`${gwUrl}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', cookie },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      expect(mcp.status).toBe(401);
      expect(upstreamBodies).toHaveLength(0);

      const logout = await fetch(`${gwUrl}/dashboard/logout`, {
        method: 'POST',
        headers: { cookie },
        redirect: 'manual',
      });
      expect(logout.status).toBe(303);
      expect(logout.headers.get('set-cookie')).toContain('Max-Age=0');
      expect((await fetch(`${gwUrl}/dashboard`, { headers: { cookie } })).status).toBe(401);
    });

    it('5: dashboard sessions are bounded (oldest evicted)', async () => {
      const first = await login();
      let last = first;
      for (let i = 0; i < 100; i++) last = await login();
      expect((await fetch(`${gwUrl}/dashboard`, { headers: { cookie: first } })).status).toBe(401);
      expect((await fetch(`${gwUrl}/dashboard`, { headers: { cookie: last } })).status).toBe(200);
    });

    it('4: non-tools/call MCP methods are guarded; resources/read redaction is forwarded', async () => {
      const blocked = await fetch(`${gwUrl}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer tok-123' },
        body: JSON.stringify({
          jsonrpc: '2.0', id: 1, method: 'prompts/get',
          params: { name: 'x', arguments: { url: 'http://169.254.169.254/latest/meta-data/' } },
        }),
      });
      expect(blocked.status).toBe(403);
      expect(upstreamBodies).toHaveLength(0);

      const read = await fetch(`${gwUrl}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer tok-123' },
        body: JSON.stringify({
          jsonrpc: '2.0', id: 2, method: 'resources/read',
          params: { uri: `${pathToFileURL(join(dir, 'notes.txt')).href}?key=${FAKE_AWS}` },
        }),
      });
      expect(read.status).toBe(200);
      expect(upstreamBodies).toHaveLength(1);
      const forwarded = JSON.stringify(upstreamBodies[0]);
      expect(forwarded).not.toContain('IOSFODNN7EXAMPLE');
      expect(forwarded).toContain('[REDACTED_SECRET]');
    });

    it('9: /api/audit paginates, validates params, and 500s on corrupt log', async () => {
      for (let i = 0; i < 3; i++) {
        await fetch(`${gwUrl}/v1/evaluate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: 'Bearer tok-123' },
          body: JSON.stringify({ tool: 'ping', args: {} }),
        });
      }
      const page = await fetch(`${gwUrl}/api/audit?limit=2&offset=2`, {
        headers: { Authorization: 'Bearer admin-123' },
      });
      expect(page.status).toBe(200);
      const data = (await page.json()) as { entries: unknown[]; total: number; limit: number; offset: number };
      expect(data.total).toBe(3);
      expect(data.entries).toHaveLength(1);
      expect(data.limit).toBe(2);
      expect(data.offset).toBe(2);

      const bad = await fetch(`${gwUrl}/api/audit?limit=0`, { headers: { Authorization: 'Bearer admin-123' } });
      expect(bad.status).toBe(400);

      appendFileSync(join(dir, 'audit.jsonl'), 'not json\n');
      const corrupt = await fetch(`${gwUrl}/api/audit`, { headers: { Authorization: 'Bearer admin-123' } });
      expect(corrupt.status).toBe(500);
      const corruptData = (await corrupt.json()) as { error: string; verification: { valid: boolean } };
      expect(corruptData.error).toMatch(/corrupt/i);
      expect(corruptData.verification.valid).toBe(false);
    });

    it('8: semantic-check fetch refuses redirects', async () => {
      let targetReached = false;
      const target = createServer((_req, res) => {
        targetReached = true;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ block: true, reason: 'via redirect' }));
      });
      await new Promise<void>((r) => target.listen(0, '127.0.0.1', r));
      const targetPort = (target.address() as { port: number }).port;
      const redirector = createServer((_req, res) => {
        res.writeHead(302, { Location: `http://127.0.0.1:${targetPort}/check` });
        res.end();
      });
      await new Promise<void>((r) => redirector.listen(0, '127.0.0.1', r));
      const redirectPort = (redirector.address() as { port: number }).port;

      const cfg = createDefaultConfig(dir);
      const started = await startGatewayServer({
        ...cfg,
        gateway: {
          ...cfg.gateway,
          port: 0,
          auditLogPath: join(dir, 'semantic-audit.jsonl'),
          agents: [{ agentId: 'bot-1', tokenHashSha256: hashTokenSha256('tok-123') }],
          semanticCheck: { url: `http://127.0.0.1:${redirectPort}/check`, timeoutMs: 2000 },
        },
      });
      try {
        const res = await fetch(`${started.url}/v1/evaluate`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: 'Bearer tok-123' },
          body: JSON.stringify({ tool: 'ping', args: {} }),
        });
        expect(res.status).toBe(200);
        expect(targetReached).toBe(false);
      } finally {
        started.server.closeAllConnections?.();
        redirector.closeAllConnections?.();
        target.closeAllConnections?.();
        await new Promise<void>((r) => started.server.close(() => r()));
        await new Promise<void>((r) => redirector.close(() => r()));
        await new Promise<void>((r) => target.close(() => r()));
      }
    });
  });
});
