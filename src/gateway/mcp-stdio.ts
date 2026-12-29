import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import type { FairShieldGuard } from './guard.js';

export interface McpStdioStreams {
  readonly clientIn: Readable;
  readonly clientOut: Writable;
  readonly serverIn: Writable;
  readonly serverOut: Readable;
}

/**
 * Attaches FairShield request/response policy enforcement to an MCP JSON-RPC 2.0 stdio stream pair.
 */
export function attachMcpStdioProxy(
  guard: FairShieldGuard,
  agentId: string,
  streams: McpStdioStreams,
): void {
  const inRl = createInterface({ input: streams.clientIn, crlfDelay: Infinity });
  inRl.on('line', (line) => {
    if (!line.trim()) return;
    let rpc: Record<string, unknown>;
    try {
      rpc = JSON.parse(line) as Record<string, unknown>;
    } catch {
      streams.clientOut.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n',
      );
      return;
    }

    const method = String(rpc['method'] ?? '');
    const rpcId = rpc['id'] ?? null;
    const params = (rpc['params'] && typeof rpc['params'] === 'object' ? rpc['params'] : {}) as Record<
      string,
      unknown
    >;

    if (method === 'tools/call' || method === 'resources/read') {
      const tool = method === 'tools/call' ? String(params['name'] ?? 'mcp_tool') : 'resources/read';
      const args = (
        method === 'tools/call'
          ? (params['arguments'] ?? {})
          : { uri: params['uri'] ?? '' }
      ) as Record<string, unknown>;

      const verdict = guard.evaluateRequest({ agentId, tool, args });
      if (!verdict.allowed) {
        streams.clientOut.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpcId,
            error: {
              code: -32003,
              message: `FairShield blocked ${method}: ${verdict.reasons.join('; ')}`,
              data: verdict,
            },
          }) + '\n',
        );
        return;
      }

      if (verdict.redactedPayload && method === 'tools/call') {
        const forwarded = {
          ...rpc,
          params: { ...params, arguments: verdict.redactedPayload },
        };
        streams.serverIn.write(JSON.stringify(forwarded) + '\n');
        return;
      }
    }

    streams.serverIn.write(JSON.stringify(rpc) + '\n');
  });

  const outRl = createInterface({ input: streams.serverOut, crlfDelay: Infinity });
  outRl.on('line', (line) => {
    if (!line.trim()) return;
    let rpc: Record<string, unknown>;
    try {
      rpc = JSON.parse(line) as Record<string, unknown>;
    } catch {
      streams.clientOut.write(line + '\n');
      return;
    }

    if (rpc['result'] !== undefined) {
      const check = guard.evaluateResponse({
        agentId,
        tool: 'mcp_stdio_response',
        response: rpc['result'],
      });
      if (!check.allowed) {
        streams.clientOut.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: rpc['id'] ?? null,
            error: {
              code: -32003,
              message: `FairShield blocked upstream response: ${check.reasons.join('; ')}`,
            },
          }) + '\n',
        );
        return;
      }
      if (check.redactedPayload !== undefined) {
        streams.clientOut.write(JSON.stringify({ ...rpc, result: check.redactedPayload }) + '\n');
        return;
      }
    }

    streams.clientOut.write(JSON.stringify(rpc) + '\n');
  });
}

/**
 * Spawns an upstream MCP stdio server and wraps it with FairShieldGuard.
 */
export function startMcpStdioWrapper(
  guard: FairShieldGuard,
  agentId: string,
  command: string,
  args: readonly string[],
) {
  const child = spawn(command, [...args], { stdio: ['pipe', 'pipe', 'inherit'] });
  attachMcpStdioProxy(guard, agentId, {
    clientIn: process.stdin,
    clientOut: process.stdout,
    serverIn: child.stdin,
    serverOut: child.stdout,
  });
  return child;
}
