import { spawn } from 'node:child_process';
import type { Readable, Writable } from 'node:stream';
import type { FairShieldGuard } from './guard.js';
import { detectCrossServerShadowing, verifyMcpToolPins, type McpToolDefinition } from './mcp-pinning.js';

export interface McpStdioStreams {
  readonly clientIn: Readable;
  readonly clientOut: Writable;
  readonly serverIn: Writable;
  readonly serverOut: Readable;
}

export interface McpStdioOptions {
  /** Hard cap on one JSON-RPC line, in bytes. Oversized lines are dropped with an error. */
  readonly maxLineBytes?: number;
  readonly mcpToolPins?: Readonly<Record<string, string>>;
  readonly aiResponseCheck?: {
    readonly provider?: 'ollama' | 'openai';
    readonly endpoint?: string;
    readonly model?: string;
    readonly allowedHosts?: readonly string[];
  };
}

/**
 * Reads newline-delimited text from a stream with a hard cap on line length, so
 * a hostile peer cannot grow the buffer without bound.
 */
export function attachLineReader(
  stream: Readable,
  maxBytes: number,
  onLine: (line: string) => void,
  onOverflow: (bytes: number) => void,
): void {
  let buffer = '';
  let discardingOversizedLine = false;
  stream.setEncoding('utf8');
  stream.on('data', (chunk: string) => {
    buffer += chunk;
    let newlineIndex = buffer.indexOf('\n');
    while (newlineIndex >= 0) {
      const line = buffer.slice(0, newlineIndex);
      buffer = buffer.slice(newlineIndex + 1);
      if (discardingOversizedLine) {
        discardingOversizedLine = false;
      } else if (line.length > maxBytes) {
        onOverflow(line.length);
      } else if (line.trim()) {
        onLine(line);
      }
      newlineIndex = buffer.indexOf('\n');
    }
    if (buffer.length > maxBytes) {
      onOverflow(buffer.length);
      buffer = '';
      discardingOversizedLine = true;
    }
  });
}

function writeLine(stream: Writable, payload: unknown): void {
  stream.write(JSON.stringify(payload) + '\n');
}

/**
 * Attaches FairShield request/response policy enforcement to an MCP JSON-RPC 2.0 stdio stream pair.
 */
export function attachMcpStdioProxy(
  guard: FairShieldGuard,
  agentId: string,
  streams: McpStdioStreams,
  options: McpStdioOptions = {},
): void {
  const maxLineBytes = options.maxLineBytes ?? 1_048_576;

  attachLineReader(
    streams.clientIn,
    maxLineBytes,
    (line) => {
      let rpc: Record<string, unknown>;
      try {
        rpc = JSON.parse(line) as Record<string, unknown>;
      } catch {
        writeLine(streams.clientOut, {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        });
        return;
      }

      const method = String(rpc['method'] ?? '');
      const rpcId = rpc['id'] ?? null;
      const params = (rpc['params'] && typeof rpc['params'] === 'object' ? rpc['params'] : {}) as Record<
        string,
        unknown
      >;

      if (!method) {
        // A client response to a server-initiated request (e.g. sampling):
        // run it through response policy instead of forwarding it raw.
        if (rpc['result'] !== undefined || rpc['error'] !== undefined) {
          const check = guard.evaluateResponse({
            agentId,
            tool: 'mcp_stdio_client_response',
            response: rpc['result'] ?? rpc['error'],
          });
          if (!check.allowed) {
            writeLine(streams.clientOut, {
              jsonrpc: '2.0',
              id: rpcId,
              error: { code: -32003, message: `FairShield blocked client response: ${check.reasons.join('; ')}` },
            });
            return;
          }
          if (check.redactedPayload !== undefined && rpc['result'] !== undefined) {
            writeLine(streams.serverIn, { ...rpc, result: check.redactedPayload });
            return;
          }
          writeLine(streams.serverIn, rpc);
          return;
        }
        writeLine(streams.clientOut, {
          jsonrpc: '2.0',
          id: rpcId,
          error: { code: -32600, message: 'Invalid Request: method is required' },
        });
        return;
      }

      // Every method is guarded/charged/audited, not just tools/call.
      {
        const tool = method === 'tools/call' ? String(params['name'] ?? 'mcp_tool') : method;
        const args = (
          method === 'tools/call' && params['arguments'] && typeof params['arguments'] === 'object'
            ? params['arguments']
            : params
        ) as Record<string, unknown>;

        // The stdio proxy runs in-process, so the synchronous detector set is
        // used here: no DNS resolution for SSRF hostnames.
        const verdict = guard.evaluateRequest({ agentId, tool, args });
        if (!verdict.allowed) {
          writeLine(streams.clientOut, {
            jsonrpc: '2.0',
            id: rpcId,
            error: {
              code: verdict.decision === 'rate_limit' ? -32029 : -32003,
              message: `FairShield blocked ${method}: ${verdict.reasons.join('; ')}`,
              data: verdict,
            },
          });
          return;
        }

        if (verdict.decision === 'redact' && verdict.redactedPayload !== undefined) {
          const forwarded =
            method === 'tools/call'
              ? { ...rpc, params: { ...params, arguments: verdict.redactedPayload } }
              : { ...rpc, params: verdict.redactedPayload };
          writeLine(streams.serverIn, forwarded);
          return;
        }
      }

      writeLine(streams.serverIn, rpc);
    },
    (bytes) => {
      writeLine(streams.clientOut, {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32600,
          message: `FairShield dropped a JSON-RPC line of ${bytes} bytes: over the ${maxLineBytes}-byte cap`,
        },
      });
    },
  );

  attachLineReader(
    streams.serverOut,
    maxLineBytes,
    (line) => {
      void (async () => {
        let rpc: Record<string, unknown>;
        try {
          rpc = JSON.parse(line) as Record<string, unknown>;
        } catch {
          streams.clientOut.write(line + '\n');
          return;
        }

        if (rpc['result'] !== undefined) {
          const tools = (rpc['result'] as { tools?: unknown } | null)?.tools;
          if (Array.isArray(tools)) {
            const typedTools = tools as McpToolDefinition[];
            const shadow = detectCrossServerShadowing([{ server: agentId, tools: typedTools }]);
            if (!shadow.valid) {
              writeLine(streams.clientOut, {
                jsonrpc: '2.0',
                id: rpc['id'] ?? null,
                error: {
                  code: -32003,
                  message: 'FairShield blocked tools/list due to shadowing directive',
                },
              });
              return;
            }
            if (options.mcpToolPins && Object.keys(options.mcpToolPins).length > 0) {
              const pinCheck = verifyMcpToolPins(typedTools, options.mcpToolPins);
              if (!pinCheck.valid) {
                writeLine(streams.clientOut, {
                  jsonrpc: '2.0',
                  id: rpc['id'] ?? null,
                  error: {
                    code: -32003,
                    message: `MCP stdio tools/list changed since pinning (changed: ${pinCheck.changed.join(', ') || 'none'}; added: ${pinCheck.added.join(', ') || 'none'}; removed: ${pinCheck.removed.join(', ') || 'none'})`,
                  },
                });
                return;
              }
            }
          }
          const aiRespCfg = options.aiResponseCheck;
          const check = aiRespCfg
            ? await guard.evaluateResponseWithAiCheck(
                { agentId, tool: 'mcp_stdio_response', response: rpc['result'] },
                {
                  ...(aiRespCfg.provider ? { provider: aiRespCfg.provider } : {}),
                  ...(aiRespCfg.endpoint ? { endpoint: aiRespCfg.endpoint } : {}),
                  ...(aiRespCfg.model ? { model: aiRespCfg.model } : {}),
                  ...(aiRespCfg.allowedHosts ? { allowedHosts: aiRespCfg.allowedHosts } : {}),
                  ...(process.env['FAIRSHIELD_AI_API_KEY'] ? { apiKey: process.env['FAIRSHIELD_AI_API_KEY'] } : {}),
                },
              )
            : guard.evaluateResponse({
                agentId,
                tool: 'mcp_stdio_response',
                response: rpc['result'],
              });
          if (!check.allowed) {
            writeLine(streams.clientOut, {
              jsonrpc: '2.0',
              id: rpc['id'] ?? null,
              error: {
                code: -32003,
                message: `FairShield blocked upstream response: ${check.reasons.join('; ')}`,
              },
            });
            return;
          }
          if (check.redactedPayload !== undefined) {
            writeLine(streams.clientOut, { ...rpc, result: check.redactedPayload });
            return;
          }
        }

        writeLine(streams.clientOut, rpc);
      })();
    },
    (bytes) => {
      writeLine(streams.clientOut, {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32600,
          message: `FairShield dropped an upstream JSON-RPC line of ${bytes} bytes: over the ${maxLineBytes}-byte cap`,
        },
      });
    },
  );
}

/**
 * Spawns an upstream MCP stdio server and wraps it with FairShieldGuard.
 */
export function startMcpStdioWrapper(
  guard: FairShieldGuard,
  agentId: string,
  command: string,
  args: readonly string[],
  options: McpStdioOptions = {},
) {
  const child = spawn(command, [...args], { stdio: ['pipe', 'pipe', 'inherit'] });
  attachMcpStdioProxy(
    guard,
    agentId,
    {
      clientIn: process.stdin,
      clientOut: process.stdout,
      serverIn: child.stdin,
      serverOut: child.stdout,
    },
    options,
  );
  return child;
}
