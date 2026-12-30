import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type {
  AgentPolicy,
  AuditEvent,
  FairShieldConfig,
  SemanticCheckConfig,
  ToolCallRequest,
} from '../core/types.js';
import { verifyAuditLog } from './audit-log.js';
import { authenticateBearerToken } from './auth.js';
import { renderDashboardHtml, renderDashboardLoginHtml } from './dashboard.js';
import { FairShieldGuard } from './guard.js';
import { verifyMcpToolPins } from './mcp-pinning.js';

const SESSION_COOKIE = 'fs_dash';
const SESSION_TTL_MS = 60 * 60 * 1000;

interface DashboardSession {
  readonly agentId: string;
  readonly expiresAt: number;
}

function readBody(req: IncomingMessage, maxBytes = 1_048_576): Promise<string> {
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
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJsonBody(req: IncomingMessage, maxBytes = 1_048_576): Promise<Record<string, unknown>> {
  const raw = await readBody(req, maxBytes);
  if (!raw) return {};
  try {
    return JSON.parse(raw) as Record<string, unknown>;
  } catch {
    throw new Error('Invalid JSON body');
  }
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

/** Reads a fetch Response body, aborting as soon as it exceeds `maxBytes`. */
async function readCappedBody(res: Response, maxBytes: number): Promise<string> {
  const stream = res.body;
  if (!stream) return '';
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        throw new Error(`Upstream response exceeded the ${maxBytes}-byte cap`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

function makeSemanticEvaluator(
  cfg: SemanticCheckConfig,
): (req: ToolCallRequest) => Promise<{ block: boolean; reason?: string }> {
  return async (req) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), cfg.timeoutMs);
    try {
      const res = await fetch(cfg.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agentId: req.agentId, tool: req.tool, args: req.args }),
        signal: controller.signal,
      });
      if (!res.ok) return { block: false };
      const data = (await res.json()) as Record<string, unknown>;
      if (data['block'] === true) {
        const reason = typeof data['reason'] === 'string' ? data['reason'].slice(0, 300) : undefined;
        return reason ? { block: true, reason } : { block: true };
      }
      return { block: false };
    } catch {
      // A semantic check that cannot answer must not take the gateway down.
      return { block: false };
    } finally {
      clearTimeout(timer);
    }
  };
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
  const sessions = new Map<string, DashboardSession>();
  const semantic = config.gateway.semanticCheck ? makeSemanticEvaluator(config.gateway.semanticCheck) : undefined;

  function findAgent(agentId: string): AgentPolicy | undefined {
    return config.gateway.agents.find((a) => a.agentId === agentId);
  }

  function sessionAgent(req: IncomingMessage): AgentPolicy | null {
    const sid = parseCookies(req.headers['cookie'])[SESSION_COOKIE];
    if (!sid) return null;
    const session = sessions.get(sid);
    if (!session) return null;
    if (session.expiresAt < Date.now()) {
      sessions.delete(sid);
      return null;
    }
    return findAgent(session.agentId) ?? null;
  }

  function authenticate(req: IncomingMessage): AgentPolicy | null {
    return authenticateBearerToken(req.headers['authorization'], config.gateway.agents) ?? sessionAgent(req);
  }

  const server = createServer(async (req, res) => {
    const pathname = (req.url ?? '/').split('?')[0] ?? '/';

    if (req.method === 'GET' && pathname === '/healthz') {
      sendJson(res, 200, { ok: true, service: 'fairshield-gateway' });
      return;
    }

    if (req.method === 'GET' && pathname === '/dashboard') {
      const admin = authenticate(req);
      if (!admin || admin.role !== 'admin') {
        sendHtml(res, 401, renderDashboardLoginHtml('Sign in with an admin agent token.'));
        return;
      }
      sendHtml(res, 200, renderDashboardHtml());
      return;
    }

    if (req.method === 'POST' && pathname === '/dashboard/session') {
      let form: URLSearchParams;
      try {
        form = new URLSearchParams(await readBody(req, 8192));
      } catch {
        sendHtml(res, 400, renderDashboardLoginHtml('Request too large.'));
        return;
      }
      const token = (form.get('token') ?? '').trim();
      const policy = token ? authenticateBearerToken(`Bearer ${token}`, config.gateway.agents) : null;
      if (!policy || policy.role !== 'admin') {
        guard.recordAuthFailure(pathname, 'Unauthorized: valid Bearer token required', req.socket.remoteAddress ?? 'unknown');
        sendHtml(res, 401, renderDashboardLoginHtml('That token is not an admin agent token.'));
        return;
      }
      const sid = randomBytes(32).toString('hex');
      sessions.set(sid, { agentId: policy.agentId, expiresAt: Date.now() + SESSION_TTL_MS });
      res.writeHead(303, {
        Location: '/dashboard',
        'Set-Cookie': `${SESSION_COOKIE}=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(
          SESSION_TTL_MS / 1000,
        )}`,
      });
      res.end();
      return;
    }

    const agent = authenticate(req);
    if (!agent) {
      guard.recordAuthFailure(req.url ?? '/', 'Unauthorized: valid Bearer token required', req.socket.remoteAddress ?? 'unknown');
      sendJson(res, 401, { error: 'Unauthorized: valid Bearer token required' });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/audit') {
      const logPath = config.gateway.auditLogPath;
      const entries: AuditEvent[] = existsSync(logPath)
        ? readFileSync(logPath, 'utf8')
            .split(/\r?\n/)
            .filter((l) => l.trim().length > 0)
            .map((l) => JSON.parse(l) as AuditEvent)
        : [];

      if (agent.role === 'admin') {
        sendJson(res, 200, { scope: 'admin', verification: verifyAuditLog(logPath), entries });
        return;
      }
      // Non-admin agents may only see their own trail; the chain verdict covers
      // the whole file, so it is admin-only.
      sendJson(res, 200, {
        scope: 'agent',
        verification: null,
        entries: entries.filter((e) => e.agentId === agent.agentId),
      });
      return;
    }

    let body: Record<string, unknown>;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, 400, { error: err instanceof Error ? err.message : 'Bad request' });
      return;
    }

    if (req.method === 'POST' && pathname === '/v1/evaluate') {
      const tool = String(body['tool'] ?? '');
      const args = (body['args'] && typeof body['args'] === 'object' ? body['args'] : {}) as Record<string, unknown>;
      const cost = typeof body['cost'] === 'number' ? body['cost'] : 1;

      // Always bind identity to the authenticated Bearer token, ignoring any caller-supplied agentId.
      const call: ToolCallRequest = { agentId: agent.agentId, tool, args, cost };
      const verdict = semantic
        ? await guard.evaluateRequestWithSemanticCheck(call, semantic)
        : await guard.evaluateRequestAsync(call);
      const status = verdict.decision === 'rate_limit' ? 429 : verdict.allowed ? 200 : 403;
      sendJson(res, status, verdict);
      return;
    }

    if (req.method === 'POST' && pathname.startsWith('/mcp')) {
      const method = String(body['method'] ?? '');
      const rpcId = body['id'] ?? null;
      const params = (body['params'] && typeof body['params'] === 'object' ? body['params'] : {}) as Record<
        string,
        unknown
      >;

      const upstreamKey = new URL(req.url ?? '/mcp', 'http://localhost').searchParams.get('upstream') ?? 'default';
      const upstream = config.gateway.upstreams[upstreamKey];
      if (!upstream) {
        sendJson(res, 502, { error: `Unknown upstream MCP server "${upstreamKey}"` });
        return;
      }
      const pins = config.gateway.mcpToolPins[upstreamKey];

      let forwardBody = body;
      if (method === 'tools/call' || method === 'resources/read') {
        const toolName = method === 'tools/call' ? String(params['name'] ?? 'mcp_tool') : 'resources/read';
        const args = (
          method === 'tools/call' && params['arguments'] && typeof params['arguments'] === 'object'
            ? params['arguments']
            : params
        ) as Record<string, unknown>;

        if (pins && Object.keys(pins).length > 0 && !Object.prototype.hasOwnProperty.call(pins, toolName)) {
          sendJson(res, 403, {
            jsonrpc: '2.0',
            id: rpcId,
            error: {
              code: -32003,
              message: `Tool "${toolName}" is not pinned for upstream "${upstreamKey}"`,
            },
          });
          return;
        }

        const call: ToolCallRequest = { agentId: agent.agentId, tool: toolName, args };
        const verdict = semantic
          ? await guard.evaluateRequestWithSemanticCheck(call, semantic)
          : await guard.evaluateRequestAsync(call);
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

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), config.gateway.upstreamTimeoutMs);
      try {
        const upRes = await fetch(upstream.url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(upstream.headers ?? {}),
          },
          body: JSON.stringify(forwardBody),
          signal: controller.signal,
          // A redirect could point the gateway at an internal address that the
          // request-side SSRF check never saw, so a redirect is an error.
          redirect: 'error',
        });

        const rawBody = await readCappedBody(upRes, config.gateway.maxUpstreamResponseBytes);
        let upJson: unknown;
        try {
          upJson = rawBody ? (JSON.parse(rawBody) as unknown) : null;
        } catch {
          sendJson(res, 502, { error: 'Upstream MCP response was not valid JSON' });
          return;
        }

        if (method === 'tools/list' && pins && Object.keys(pins).length > 0) {
          const tools = (upJson as { result?: { tools?: unknown } } | null)?.result?.tools;
          if (Array.isArray(tools)) {
            const check = verifyMcpToolPins(
              tools as Array<{ name: string; description?: string; inputSchema?: unknown }>,
              pins,
            );
            if (!check.valid) {
              guard.evaluateResponse({ agentId: agent.agentId, tool: 'tools/list', response: upJson });
              sendJson(res, 403, {
                jsonrpc: '2.0',
                id: rpcId,
                error: {
                  code: -32003,
                  message: `MCP tool definitions changed since they were pinned (changed: ${
                    check.changed.join(', ') || 'none'
                  }; added: ${check.added.join(', ') || 'none'})`,
                },
              });
              return;
            }
          }
        }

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
        const message =
          err instanceof Error && err.name === 'AbortError'
            ? `Upstream MCP server did not respond within ${config.gateway.upstreamTimeoutMs}ms`
            : err instanceof Error
              ? err.message
              : 'Upstream MCP error';
        sendJson(res, 502, { error: message });
      } finally {
        clearTimeout(timeout);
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
