import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AuditEvent, FairShieldConfig } from '../core/types.js';
import { verifyAuditLog } from './audit-log.js';
import { authenticateBearerToken } from './auth.js';
import { renderDashboardHtml } from './dashboard.js';
import { FairShieldGuard } from './guard.js';

function readJsonBody(req: IncomingMessage, maxBytes = 1_048_576): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve((raw ? JSON.parse(raw) : {}) as Record<string, unknown>);
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

export interface StartedGateway {
  readonly server: Server;
  readonly url: string;
}

/**
 * Starts FairShield's authenticated HTTP Policy & MCP-over-HTTP Reverse-Proxy Gateway.
 */
export async function startGatewayServer(config: FairShieldConfig): Promise<StartedGateway> {
  const guard = new FairShieldGuard(config);

  const server = createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      sendJson(res, 200, { ok: true, service: 'fairshield-gateway' });
      return;
    }

    if (req.method === 'GET' && req.url === '/dashboard') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderDashboardHtml());
      return;
    }

    const agent = authenticateBearerToken(req.headers['authorization'], config.gateway.agents);
    if (!agent) {
      guard.recordAuthFailure(req.url ?? '/');
      sendJson(res, 401, { error: 'Unauthorized: valid Bearer token required' });
      return;
    }

    if (req.method === 'GET' && req.url === '/api/audit') {
      const logPath = config.gateway.auditLogPath;
      const entries: AuditEvent[] = existsSync(logPath)
        ? readFileSync(logPath, 'utf8')
            .split(/\r?\n/)
            .filter((l) => l.trim().length > 0)
            .map((l) => JSON.parse(l) as AuditEvent)
        : [];
      // Per-agent isolation: an agent only ever sees its own audit entries.
      const own = entries.filter((e) => e.agentId === agent.agentId);
      sendJson(res, 200, { verification: verifyAuditLog(logPath), entries: own });
      return;
    }

    let body: Record<string, unknown>;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, 400, { error: err instanceof Error ? err.message : 'Bad request' });
      return;
    }

    if (req.method === 'POST' && req.url === '/v1/evaluate') {
      const tool = String(body['tool'] ?? '');
      const args = (body['args'] && typeof body['args'] === 'object' ? body['args'] : {}) as Record<string, unknown>;
      const cost = typeof body['cost'] === 'number' ? body['cost'] : 1;

      // Always bind identity to the authenticated Bearer token, ignoring any caller-supplied agentId.
      const verdict = guard.evaluateRequest({ agentId: agent.agentId, tool, args, cost });
      const status = verdict.decision === 'rate_limit' ? 429 : verdict.allowed ? 200 : 403;
      sendJson(res, status, verdict);
      return;
    }

    if (req.method === 'POST' && req.url?.startsWith('/mcp')) {
      const method = String(body['method'] ?? '');
      const rpcId = body['id'] ?? null;
      const params = (body['params'] && typeof body['params'] === 'object' ? body['params'] : {}) as Record<
        string,
        unknown
      >;

      let forwardBody = body;
      if (method === 'tools/call' || method === 'resources/read') {
        const toolName = method === 'tools/call' ? String(params['name'] ?? 'mcp_tool') : 'resources/read';
        const args = (
          method === 'tools/call' && params['arguments'] && typeof params['arguments'] === 'object'
            ? params['arguments']
            : params
        ) as Record<string, unknown>;

        const verdict = guard.evaluateRequest({ agentId: agent.agentId, tool: toolName, args });
        if (!verdict.allowed) {
          const code = verdict.decision === 'rate_limit' ? -32029 : -32003;
          sendJson(res, verdict.decision === 'rate_limit' ? 429 : 403, {
            jsonrpc: '2.0',
            id: rpcId,
            error: { code, message: verdict.reasons.join('; '), data: verdict },
          });
          return;
        }
        if (verdict.decision === 'redact' && method === 'tools/call') {
          forwardBody = {
            ...body,
            params: { ...params, arguments: verdict.redactedPayload },
          };
        }
      }

      const upstreamKey = new URL(req.url, 'http://localhost').searchParams.get('upstream') ?? 'default';
      const upstream = config.gateway.upstreams[upstreamKey];
      if (!upstream) {
        sendJson(res, 502, { error: `Unknown upstream MCP server "${upstreamKey}"` });
        return;
      }

      try {
        const upRes = await fetch(upstream.url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(upstream.headers ?? {}),
          },
          body: JSON.stringify(forwardBody),
          redirect: 'error',
          signal: AbortSignal.timeout(10_000),
        });
        const upJson = (await upRes.json()) as unknown;
        const respVerdict = guard.evaluateResponse({
          agentId: agent.agentId,
          tool: method || 'mcp',
          response: upJson,
        });
        if (!respVerdict.allowed) {
          sendJson(res, 403, {
            jsonrpc: '2.0',
            id: rpcId,
            error: { code: -32003, message: respVerdict.reasons.join('; ') },
          });
          return;
        }
        sendJson(res, upRes.status, respVerdict.redactedPayload ?? upJson);
      } catch (err) {
        sendJson(res, 502, { error: err instanceof Error ? err.message : 'Upstream MCP error' });
      }
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });

  await new Promise<void>((resolveListen) => {
    server.listen(config.gateway.port, config.gateway.host, resolveListen);
  });

  const addr = server.address() as { address: string; port: number };
  return { server, url: `http://${addr.address}:${addr.port}` };
}
