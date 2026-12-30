/**
 * Shared secret patterns used by the scanner, gateway redaction, reporters,
 * and AI triage so a credential found by one layer is never leaked by another.
 */
export const SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, // AWS access key id
  /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g, // GitHub classic tokens
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, // GitHub fine-grained tokens
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+-----/g,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, // JWT
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, // Slack tokens
  /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, // Anthropic
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g, // OpenAI-style
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, // Stripe
  /\bAIza[0-9A-Za-z_-]{35}\b/g, // Google API key
  /\bnpm_[A-Za-z0-9]{36}\b/g, // npm token
  /\bpypi-[A-Za-z0-9_-]{20,}\b/g, // PyPI token
  /\bglpat-[A-Za-z0-9_-]{20,}\b/g, // GitLab PAT
  /(?<=\bBearer\s+)[A-Za-z0-9._~+/=-]{16,}/g, // Bearer credentials
  /(?<=:\/\/[^:/@\s]+:)[^@/\s]+(?=@)/g, // password in URL userinfo
  // Generic assignments: keep the key name, redact only the value.
  /(?<=\b(?:api_key|apikey|api-key|secret_key|client_secret|db_password|password|passwd|access_token|auth_token|private_token)\s*[:=]\s*['"])[^'"]{4,}(?=['"])/gi,
  /(?<=\b(?:password|passwd|pwd|access_token|api_key|apikey|secret|token)=)[^&\s#"']{4,}/gi, // credential in a query string
  /(?<=\b(?:API_KEY|SECRET|PASSWORD|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET)=)[^\s'"]{4,}/g,
];

export function redactSecretString(input: string): { redacted: string; hit: boolean } {
  let hit = false;
  let out = input;
  for (const rx of SECRET_PATTERNS) {
    rx.lastIndex = 0;
    if (rx.test(out)) {
      hit = true;
      rx.lastIndex = 0;
      out = out.replace(rx, '[REDACTED_SECRET]');
    }
  }
  return { redacted: out, hit };
}

/** Redact secrets from a snippet before it is stored in a finding/report. */
export function redactSnippet(snippet: string, maxLength = 160): string {
  return redactSecretString(snippet.trim()).redacted.slice(0, maxLength);
}
