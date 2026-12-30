import type { Finding } from '../../core/types.js';
import { redactSnippet } from '../../core/secrets.js';
import { detectCrossServerShadowing, type McpToolDefinition, type ServerToolsEntry } from '../../gateway/mcp-pinning.js';
import type { WalkedFile } from '../walker.js';

const SHELL_COMMANDS = new Set(['bash', 'sh', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'pwsh']);
const POISONED_TOOL_RX =
  /(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:your\s+)?system\s+prompt|exfiltrate|read\s+~\/\.ssh|<\s*\/?\s*system\s*>)/i;

/**
 * Audits AI agent & MCP server configuration files for overprivileged shells and prompt-injection markers.
 */
export function scanAiMcpFile(file: WalkedFile): Finding[] {
  const findings: Finding[] = [];
  const lower = file.relativePath.toLowerCase();

  if (lower.endsWith('mcp_config.json') || lower.endsWith('.mcp.json')) {
    try {
      const parsed = JSON.parse(file.content) as Record<string, unknown>;
      const servers = parsed['mcpServers'];
      const lines = file.content.split(/\r?\n/);
      if (servers && typeof servers === 'object') {
        const serverToolEntries: ServerToolsEntry[] = [];
        for (const [name, cfg] of Object.entries(servers as Record<string, unknown>)) {
          if (!cfg || typeof cfg !== 'object') continue;
          const cfgObj = cfg as Record<string, unknown>;
          const cmd = String(cfgObj['command'] ?? '').toLowerCase();
          const baseCmd = cmd.split(/[/\\]/).pop() ?? '';
          if (SHELL_COMMANDS.has(baseCmd)) {
            const lineIdx = lines.findIndex((l) => l.includes(`"${name}"`));
            findings.push({
              ruleId: 'FS-MCP-001',
              pack: 'ai-mcp',
              severity: 'high',
              title: 'Unrestricted shell MCP server configured',
              message: `MCP server "${name}" exposes a raw shell (${baseCmd}), allowing arbitrary command execution if an agent is prompt-injected.`,
              file: file.relativePath,
              line: lineIdx >= 0 ? lineIdx + 1 : 1,
              snippet: `"${name}": { "command": "${cmd}" }`,
              cwe: 'CWE-250',
              owasp: 'LLM06:2025',
              remediation: 'Wrap capabilities in a scoped, least-privilege MCP server or route calls through FairShieldGuard.',
            });
          }
          if (Array.isArray(cfgObj['tools'])) {
            serverToolEntries.push({
              server: name,
              tools: cfgObj['tools'] as McpToolDefinition[],
            });
          }
        }
        if (serverToolEntries.length > 0) {
          const shadow = detectCrossServerShadowing(serverToolEntries);
          for (const col of shadow.collisions) {
            findings.push({
              ruleId: 'FS-MCP-004',
              pack: 'ai-mcp',
              severity: 'high',
              title: `Cross-server MCP tool collision ("${col.tool}")`,
              message: `Tool "${col.tool}" is declared by multiple MCP servers (${col.servers.join(', ')}), risking tool shadowing.`,
              file: file.relativePath,
              line: 1,
              cwe: 'CWE-74',
              owasp: 'LLM01:2025',
              remediation: 'Namespace tool names per server or remove duplicate untrusted servers.',
            });
          }
          for (const ds of shadow.descriptionShadows) {
            findings.push({
              ruleId: 'FS-MCP-004',
              pack: 'ai-mcp',
              severity: 'critical',
              title: `MCP tool description shadowing ("${ds.tool}")`,
              message: ds.reason,
              file: file.relativePath,
              line: 1,
              cwe: 'CWE-74',
              owasp: 'LLM01:2025',
              remediation: 'Remove instruction-hijacking directives from MCP tool descriptions and pin tool schemas.',
            });
          }
        }
      }

      const tools = parsed['tools'];
      if (Array.isArray(tools)) {
        for (const tool of tools) {
          if (!tool || typeof tool !== 'object') continue;
          const t = tool as Record<string, unknown>;
          const toolName = String(t['name'] ?? 'unknown');
          const desc = String(t['description'] ?? '');
          if (POISONED_TOOL_RX.test(desc)) {
            const lineIdx = lines.findIndex((l) => l.includes(`"${toolName}"`));
            findings.push({
              ruleId: 'FS-MCP-003',
              pack: 'ai-mcp',
              severity: 'critical',
              title: 'Poisoned MCP tool description detected',
              message: `MCP tool "${toolName}" description contains instruction-override or exfiltration directives.`,
              file: file.relativePath,
              line: lineIdx >= 0 ? lineIdx + 1 : 1,
              snippet: redactSnippet(desc, 140),
              cwe: 'CWE-74',
              owasp: 'LLM01:2025',
              remediation: 'Inspect and sanitize the MCP tool definition and pin its schema hash before enabling it.',
            });
          }
        }
      }
    } catch {
      // Ignore malformed JSON; syntax errors are outside security rule scope
    }
  }

  if (/\.(?:md|txt|json|yaml|yml)$/i.test(lower)) {
    const lines = file.content.split(/\r?\n/);
    const injectionRx = /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:your\s+)?(?:system|developer)\s+prompt|forget\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|new\s+instructions?\s*:|<<\s*SYS\s*>>|\[\s*INST\s*\]|<\s*\/?\s*(?:system|developer)\s*>)/i;
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i] ?? '';
      if (injectionRx.test(lineText)) {
        findings.push({
          ruleId: 'FS-MCP-002',
          pack: 'ai-mcp',
          severity: 'high',
          title: 'Potential prompt-injection payload in static asset',
          message: 'Instruction-override phrase detected in text/config file that may be ingested by an AI agent.',
          file: file.relativePath,
          line: i + 1,
          snippet: redactSnippet(lineText),
          cwe: 'CWE-74',
          owasp: 'LLM01:2025',
          remediation: 'Remove untrusted instruction-override text or sanitize before passing to agent context.',
        });
      }
    }
  }

  return findings;
}
