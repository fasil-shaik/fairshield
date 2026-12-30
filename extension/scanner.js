/**
 * Offline, zero-dependency page snapshot scanner for the FairShield Chrome Extension.
 * Mirrors FairShield's secret, injection, SSRF, and prompt-injection rules.
 */

const SECRET_RX = [
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /(?<=\b(?:api_key|apikey|secret_key|client_secret|db_password|password)\s*[:=]\s*['"])[^'"]{4,}(?=['"])/gi,
];
export function redactPageSnippet(line) {
  let out = String(line);
  for (const rx of SECRET_RX) { rx.lastIndex = 0; out = out.replace(rx, '[REDACTED_SECRET]'); }
  return out.trim().slice(0, 140);
}

const PAGE_RULES = [
  {
    ruleId: 'FS-SEC-001',
    severity: 'critical',
    title: 'AWS Access Key exposed in page',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    remediation: 'Remove exposed AWS credentials from client-side code and rotate the key.',
  },
  {
    ruleId: 'FS-SEC-002',
    severity: 'critical',
    title: 'GitHub token exposed in page',
    pattern: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/,
    remediation: 'Revoke the GitHub token and keep tokens server-side.',
  },
  {
    ruleId: 'FS-SEC-003',
    severity: 'critical',
    title: 'Private key block exposed in page',
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/,
    remediation: 'Remove private keys from client-accessible assets and rotate immediately.',
  },
  {
    ruleId: 'FS-SEC-005',
    severity: 'critical',
    title: 'JWT / Slack / AI-provider key exposed in page',
    pattern: /(?:\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b)/,
    remediation: 'Revoke the exposed credential and keep it server-side.',
  },
  {
    ruleId: 'FS-GW-PROMPT-INJECTION',
    severity: 'high',
    title: 'Prompt-injection marker in page content',
    pattern: /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:your\s+)?(?:system|developer)\s+prompt|forget\s+previous\s+instructions|reveal\s+(?:your\s+)?system\s+prompt|new\s+instructions?\s*:|<<\s*SYS\s*>>|\[\s*INST\s*\]|<\s*\/?\s*(?:system|developer)\s*>)/i,
    remediation: 'Treat page content as untrusted; do not pass raw text to agent system prompts.',
  },
  {
    ruleId: 'FS-INJ-002',
    severity: 'high',
    title: 'Dynamic eval() in inline script',
    pattern: /\beval\s*\([^)]+\)/,
    remediation: 'Replace eval() with JSON.parse() or a safe non-executing parser.',
  },
  {
    ruleId: 'FS-INJ-004',
    severity: 'medium',
    title: 'Direct innerHTML assignment in inline script',
    pattern: /\.innerHTML\s*=(?!=)/,
    remediation: 'Use textContent or sanitize HTML with DOMPurify.',
  },
  {
    ruleId: 'FS-GW-SSRF',
    severity: 'medium',
    title: 'Private or metadata IP link in page',
    pattern: /https?:\/\/(?:127(?:\.\d+){0,3}|2130706433|0x7f000001|169\.254\.169\.254|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|0\.0\.0\.0|\[::1\]|localhost|metadata\.google\.internal)/i,
    remediation: 'Verify whether internal/metadata URLs are intentionally referenced.',
  },
];

/**
 * Scans a serialized page snapshot ({ url, title, text, scripts, links }).
 * @param {{ url?: string, title?: string, text?: string, scripts?: string[], links?: string[] }} snapshot
 */
export function scanPageSnapshot(snapshot) {
  const findings = [];
  const sources = [
    { label: 'page-text', content: String(snapshot?.text ?? '') },
    ...(Array.isArray(snapshot?.scripts)
      ? snapshot.scripts.map((s, i) => ({ label: `inline-script#${i + 1}`, content: String(s) }))
      : []),
    ...(Array.isArray(snapshot?.links)
      ? [{ label: 'links', content: snapshot.links.join('\n') }]
      : []),
  ];

  for (const src of sources) {
    if (!src.content) continue;
    const lines = src.content.split(/\r?\n/);
    for (const rule of PAGE_RULES) {
      if (src.label === 'page-text' && (rule.ruleId === 'FS-INJ-002' || rule.ruleId === 'FS-INJ-004')) {
        continue;
      }
      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx];
        const match = rule.pattern.exec(line);
        if (match) {
          findings.push({
            ruleId: rule.ruleId,
            severity: rule.severity,
            title: rule.title,
            location: `${src.label}:${idx + 1}`,
            snippet: redactPageSnippet(line),
            remediation: rule.remediation,
          });
          break; // one finding per rule per source block to avoid noisy duplicates
        }
      }
    }
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }

  return {
    url: String(snapshot?.url ?? ''),
    title: String(snapshot?.title ?? ''),
    findings,
    counts,
  };
}
