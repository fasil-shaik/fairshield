import { createHash } from 'node:crypto';

export interface McpToolDefinition {
  readonly name: string;
  readonly description?: string;
  readonly inputSchema?: unknown;
}

export interface McpPinCheckResult {
  readonly valid: boolean;
  readonly changed: readonly string[];
  readonly added: readonly string[];
  readonly currentPins: Readonly<Record<string, string>>;
}

export function hashMcpTool(tool: McpToolDefinition): string {
  const canonical = JSON.stringify({
    name: tool.name,
    description: tool.description ?? '',
    inputSchema: tool.inputSchema ?? null,
  });
  return createHash('sha256').update(canonical).digest('hex');
}

export function buildMcpToolPins(tools: readonly McpToolDefinition[]): Record<string, string> {
  const pins: Record<string, string> = {};
  for (const t of tools) {
    pins[t.name] = hashMcpTool(t);
  }
  return pins;
}

/**
 * Verifies live MCP tool definitions against pinned SHA-256 hashes to detect tool poisoning / rug-pulls.
 */
export function verifyMcpToolPins(
  tools: readonly McpToolDefinition[],
  expectedPins: Readonly<Record<string, string>>,
): McpPinCheckResult {
  const currentPins = buildMcpToolPins(tools);
  const changed: string[] = [];
  const added: string[] = [];

  for (const [name, hash] of Object.entries(currentPins)) {
    const expected = expectedPins[name];
    if (!expected) {
      added.push(name);
    } else if (expected !== hash) {
      changed.push(name);
    }
  }

  return {
    valid: changed.length === 0 && added.length === 0,
    changed,
    added,
    currentPins,
  };
}
