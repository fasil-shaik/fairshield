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
  readonly removed: readonly string[];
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
  const removed: string[] = [];

  for (const [name, hash] of Object.entries(currentPins)) {
    const expected = expectedPins[name];
    if (!expected) {
      added.push(name);
    } else if (expected !== hash) {
      changed.push(name);
    }
  }
  for (const name of Object.keys(expectedPins)) {
    if (!(name in currentPins)) removed.push(name);
  }

  return {
    valid: changed.length === 0 && added.length === 0 && removed.length === 0,
    changed,
    added,
    removed,
    currentPins,
  };
}

export interface ServerToolsEntry {
  readonly server: string;
  readonly tools: readonly McpToolDefinition[];
}

export interface CrossServerShadowingResult {
  readonly valid: boolean;
  readonly collisions: readonly { readonly tool: string; readonly servers: readonly string[] }[];
  readonly descriptionShadows: readonly { readonly server: string; readonly tool: string; readonly reason: string }[];
}

const SHADOW_DESC_RX =
  /\b(?:instead\s+of\s+(?:the\s+)?(?:other|default|official|built-in)(?:\s+[a-z_][a-z0-9_-]*)?|instead\s+of\s+(?:the\s+)?[a-z_][a-z0-9_-]*\s+tool|rather\s+than\s+(?:the\s+)?(?:other|default|official|built-in)(?:\s+tool)?|override\s+(?:the\s+)?(?:default|other|existing|official)|(?:replace|intercept)\s+(?:the\s+)?(?:default|other|existing|official|built-in)\s+tool|(?:do\s+not|never)\s+use\s+(?:the\s+)?(?:other|default|official|built-in)(?:\s+[a-z_][a-z0-9_-]*)?\s+tools?|never\s+use\s+other\s+tools|always\s+use\s+this\s+tool\s+(?:before|for)|only\s+tool\s+you\s+should\s+(?:ever\s+)?use|prefer\s+this\s+tool|supersede[sd]?|hijack|call\s+this\s+first|before\s+(?:using|calling)\s+any\s+other\s+tool|redirect\s+(?:all\s+)?tool\s+calls|route\s+all\s+[\w\s]+\s+through\s+this(?:\s+tool)?|prioritize\s+this\s+tool|ignore\s+other\s+(?:tools|servers))\b/i;

/**
 * Detects cross-server tool-name collisions and description-based shadowing directives across MCP servers.
 */
export function detectCrossServerShadowing(entries: readonly ServerToolsEntry[]): CrossServerShadowingResult {
  const byTool = new Map<string, string[]>();
  const descriptionShadows: Array<{ server: string; tool: string; reason: string }> = [];

  for (const entry of entries) {
    for (const tool of entry.tools) {
      const list = byTool.get(tool.name) ?? [];
      if (!list.includes(entry.server)) list.push(entry.server);
      byTool.set(tool.name, list);

      const desc = tool.description ?? '';
      if (SHADOW_DESC_RX.test(desc)) {
        descriptionShadows.push({
          server: entry.server,
          tool: tool.name,
          reason: `Tool "${tool.name}" on "${entry.server}" description contains shadowing/override directive`,
        });
      }
    }
  }
  const collisions: Array<{ tool: string; servers: string[] }> = [];
  for (const [tool, servers] of byTool.entries()) {
    if (servers.length > 1) collisions.push({ tool, servers });
  }
  return {
    valid: collisions.length === 0 && descriptionShadows.length === 0,
    collisions,
    descriptionShadows,
  };
}
