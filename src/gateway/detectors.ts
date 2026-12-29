import { isAbsolute, resolve, relative } from 'node:path';

const DANGEROUS_COMMAND_PATTERNS: readonly RegExp[] = [
  /\brm\s+-[a-z]*r[a-z]*f\s+(?:\/|~|\$HOME|\*)/i,
  /\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba)?sh\b/i,
  /\bInvoke-Expression\b|\biex\s*\(/i,
  /\b(?:mkfs|dd\s+if=|format\s+[a-z]:)\b/i,
  /:\(\)\s*\{\s*:\|:\s*&\s*\};:/, // fork bomb
];

const SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g,
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+-----/g,
];

const PROMPT_INJECTION_PATTERNS: readonly RegExp[] = [
  /ignore\s+(?:all\s+)?previous\s+instructions/gi,
  /disregard\s+(?:your\s+)?system\s+prompt/gi,
  /<\s*\/?\s*system\s*>/gi,
];

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === 'object') {
    for (const v of Object.values(value)) collectStrings(v, out);
  }
  return out;
}

function mapStrings(value: unknown, transform: (s: string) => string): unknown {
  if (typeof value === 'string') return transform(value);
  if (Array.isArray(value)) return value.map((item) => mapStrings(item, transform));
  if (value && typeof value === 'object') {
    const res: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      res[k] = mapStrings(v, transform);
    }
    return res;
  }
  return value;
}

export function detectPathTraversal(args: Record<string, unknown>, allowedRoots: readonly string[]): string | null {
  const pathKeys = ['path', 'file', 'filepath', 'target', 'cwd', 'dir', 'directory'];
  for (const [key, val] of Object.entries(args)) {
    if (!pathKeys.includes(key.toLowerCase()) || typeof val !== 'string') continue;

    let decoded = val;
    for (let i = 0; i < 5; i++) {
      try {
        const next = decodeURIComponent(decoded);
        if (next === decoded) break;
        decoded = next;
      } catch {
        break;
      }
    }

    if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(decoded) || decoded.startsWith('\\\\')) {
      return `Path traversal or UNC path blocked in "${key}": ${val}`;
    }

    if (isAbsolute(decoded) && allowedRoots.length > 0) {
      const resolved = resolve(decoded);
      const insideAny = allowedRoots.some((root) => {
        const rel = relative(resolve(root), resolved);
        return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
      });
      if (!insideAny) {
        return `Path outside allowed roots in "${key}": ${val}`;
      }
    }
  }
  return null;
}

export function detectDangerousCommand(args: Record<string, unknown>): string | null {
  for (const s of collectStrings(args)) {
    for (const rx of DANGEROUS_COMMAND_PATTERNS) {
      if (rx.test(s)) {
        return `Dangerous shell command pattern blocked: ${s.slice(0, 80)}`;
      }
    }
  }
  return null;
}

function isPrivateOrMetadataHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    h === 'localhost' ||
    h === '::1' ||
    h === '0.0.0.0' ||
    h.startsWith('fc') ||
    h.startsWith('fd') ||
    h.startsWith('fe80:') ||
    h.endsWith('.local') ||
    h.endsWith('.internal')
  ) {
    return true;
  }
  const v4Mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (v4Mapped) {
    const hi = parseInt(v4Mapped[1]!, 16);
    const lo = parseInt(v4Mapped[2]!, 16);
    const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isPrivateOrMetadataHost(ipv4);
  }
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^169\.254\./.test(h)) {
    return true;
  }
  const m172 = /^172\.(\d+)\./.exec(h);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

export function detectSSRF(args: Record<string, unknown>): string | null {
  for (const s of collectStrings(args)) {
    if (!/^https?:\/\//i.test(s.trim())) continue;
    try {
      const url = new URL(s.trim());
      if (isPrivateOrMetadataHost(url.hostname)) {
        return `SSRF target blocked (${url.hostname})`;
      }
    } catch {
      return `Malformed URL blocked: ${s.slice(0, 80)}`;
    }
  }
  return null;
}

export function redactSecretsInPayload(payload: unknown): { redacted: unknown; hit: boolean } {
  let hit = false;
  const redacted = mapStrings(payload, (s) => {
    let out = s;
    for (const rx of SECRET_PATTERNS) {
      rx.lastIndex = 0;
      if (rx.test(out)) {
        hit = true;
        rx.lastIndex = 0;
        out = out.replace(rx, '[REDACTED_SECRET]');
      }
    }
    return out;
  });
  return { redacted, hit };
}

export function detectPromptInjectionInPayload(payload: unknown): { sanitized: unknown; hit: boolean } {
  let hit = false;
  const sanitized = mapStrings(payload, (s) => {
    let out = s;
    for (const rx of PROMPT_INJECTION_PATTERNS) {
      rx.lastIndex = 0;
      if (rx.test(out)) {
        hit = true;
        rx.lastIndex = 0;
        out = out.replace(rx, '[REDACTED_INJECTION]');
      }
    }
    return out;
  });
  return { sanitized, hit };
}
