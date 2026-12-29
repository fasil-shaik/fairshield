import type { Finding } from '../../core/types.js';
import type { WalkedFile } from '../walker.js';

const SHELL_COMMANDS = new Set(['bash', 'sh', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'pwsh']);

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
      if (servers && typeof servers === 'object') {
        const lines = file.content.split(/\r?\n/);
        for (const [name, cfg] of Object.entries(servers as Record<string, unknown>)) {
          if (!cfg || typeof cfg !== 'object') continue;
          const cmd = String((cfg as Record<string, unknown>)['command'] ?? '').toLowerCase();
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
        }
      }
    } catch {
      // Ignore malformed JSON; syntax errors are outside security rule scope
    }
  }

  if (/\.(?:md|txt|json|yaml|yml)$/i.test(lower)) {
    const lines = file.content.split(/\r?\n/);
    const injectionRx = /(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|<\s*\/?\s*system\s*>)/i;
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
          snippet: lineText.trim().slice(0, 160),
          cwe: 'CWE-74',
          owasp: 'LLM01:2025',
          remediation: 'Remove untrusted instruction-override text or sanitize before passing to agent context.',
        });
      }
    }
  }

  return findings;
}
