import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { isAbsolute, relative, resolve } from 'node:path';

/* ------------------------------------------------------------------------- *
 * Argument walking
 * ------------------------------------------------------------------------- */

export interface StringEntry {
  /** Dotted path of the value inside the argument tree, e.g. `options.path`. */
  readonly path: string;
  /** The immediate key that held the value, e.g. `path`. */
  readonly key: string;
  readonly value: string;
}

const MAX_WALK_DEPTH = 16;

/**
 * Keys whose value is a blob of prose, code or markup rather than a path. A
 * traversal-looking substring inside a file's contents is not a traversal, so
 * these are exempt from the `..` check (their sibling path key is still
 * checked). Path-ish keys win over this list.
 */
const CONTENT_KEYS = new Set([
  'content',
  'contents',
  'body',
  'text',
  'code',
  'script',
  'source_code',
  'patch',
  'diff',
  'sql',
  'query',
  'html',
  'markdown',
  'md',
  'prompt',
  'description',
  'desc',
  'snippet',
  'message',
  'note',
  'notes',
  'data',
  'payload',
  'json',
  'yaml',
  'xml',
  'template',
  'summary',
  'reason',
  'comment',
  'output_text',
]);

/**
 * Keys that name a filesystem location. Matched anywhere in the argument tree,
 * including nested objects and arrays, and tolerant of prefixes/suffixes
 * (`sourcePath`, `file_path`, `options.dir`, `src`).
 */
const PATH_KEY_RX =
  /^(?:[a-z0-9]+[_.-])*(?:path|paths|file|files|filename|filepath|file_name|target|target_path|targetpath|cwd|dir|dirs|directory|directories|folder|root|rootdir|root_dir|src|srcdir|src_dir|source_path|dest|destination|input|output|input_path|output_path|workspace|mount|mountpoint|repo|repository|template_path|config_path|log_path|audit_log_path)$/i;

const TRAVERSAL_RX = /(?:^|[\\/])\.\.(?:[\\/]|$)/;
const UNC_RX = /^\\\\[^\\]+\\/;

function walkStrings(
  value: unknown,
  out: StringEntry[],
  path: string,
  key: string,
  depth: number,
  seen: WeakSet<object>,
): StringEntry[] {
  if (depth > MAX_WALK_DEPTH) return out;
  if (typeof value === 'string') {
    out.push({ path: path || key, key, value });
    return out;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) return out;
    seen.add(value);
    for (let i = 0; i < value.length; i++) {
      walkStrings(value[i], out, `${path}[${i}]`, key, depth + 1, seen);
    }
    return out;
  }
  if (value && typeof value === 'object') {
    if (seen.has(value)) return out;
    seen.add(value);
    for (const [childKey, childValue] of Object.entries(value as Record<string, unknown>)) {
      walkStrings(childValue, out, path ? `${path}.${childKey}` : childKey, childKey, depth + 1, seen);
    }
  }
  return out;
}

/** Collects every string value in an argument tree, with its dotted path and immediate key. */
export function collectStringEntries(args: unknown): StringEntry[] {
  return walkStrings(args, [], '', '', 0, new WeakSet<object>());
}

function collectStrings(value: unknown, out: string[] = []): string[] {
  for (const entry of collectStringEntries(value)) out.push(entry.value);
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

/* ------------------------------------------------------------------------- *
 * Path traversal
 * ------------------------------------------------------------------------- */

function decodeLayers(value: string, rounds = 5): string {
  let decoded = value;
  for (let i = 0; i < rounds; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  return decoded;
}

function tryParseHttpUrl(value: string): URL | null {
  const trimmed = value.trim();
  if (!/^https?:\/\//i.test(trimmed)) return null;
  try {
    return new URL(trimmed);
  } catch {
    return null;
  }
}

function isInsideAllowedRoots(absolutePath: string, allowedRoots: readonly string[]): boolean {
  const resolved = resolve(absolutePath);
  return allowedRoots.some((root) => {
    const rel = relative(resolve(root), resolved);
    return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
  });
}

/**
 * Walks the whole argument tree and checks every string value for traversal,
 * UNC paths, and (for path-named keys) absolute paths outside the allowed roots.
 */
export function detectPathTraversal(args: Record<string, unknown>, allowedRoots: readonly string[]): string | null {
  for (const entry of collectStringEntries(args)) {
    const key = entry.key.toLowerCase();
    const isPathKey = PATH_KEY_RX.test(key);
    if (CONTENT_KEYS.has(key) && !isPathKey) continue;
    if (entry.value.length > 4096) continue;

    const decoded = decodeLayers(entry.value);
    const url = tryParseHttpUrl(decoded);
    if (url) {
      if (TRAVERSAL_RX.test(decodeLayers(url.pathname))) {
        return `Path traversal blocked in "${entry.path}": ${entry.value.slice(0, 120)}`;
      }
      continue;
    }

    if (TRAVERSAL_RX.test(decoded) || UNC_RX.test(decoded)) {
      return `Path traversal or UNC path blocked in "${entry.path}": ${entry.value.slice(0, 120)}`;
    }

    if (isPathKey && isAbsolute(decoded) && allowedRoots.length > 0) {
      if (!isInsideAllowedRoots(decoded, allowedRoots)) {
        return `Path outside allowed roots in "${entry.path}": ${entry.value.slice(0, 120)}`;
      }
    }
  }
  return null;
}

/* ------------------------------------------------------------------------- *
 * Dangerous shell commands (heuristic — not a sandbox)
 * ------------------------------------------------------------------------- */

const DANGEROUS_COMMAND_PATTERNS: readonly RegExp[] = [
  // recursive + force delete aimed at a root, home, glob or parent
  /\brm\s+(?:-[a-z-]+\s+)*-[a-z]*[rf][a-z]*\s+(?:\/|~|\$HOME|\*|\.\.)/i,
  /\brm\s+(?:-[a-z-]+\s+)*-[a-z]*[rf][a-z]*\s+--no-preserve-root/i,
  // remote script piped straight into an interpreter
  /\b(?:curl|wget|fetch)\b[^|\n]*\|\s*(?:ba|z|k|da)?sh\b/i,
  /\b(?:curl|wget|fetch)\b[^|\n]*\|\s*(?:python[23]?|perl|ruby|node)\b/i,
  /\bbase64\s+(?:-d|--decode|-D)\b[^|\n]*\|\s*(?:ba|z)?sh\b/i,
  // disk destruction / formatting
  /\bmkfs(?:\.\w+)?\b|\bdd\s+if=|\bformat\s+[a-z]:/i,
  /\b(?:shred|wipefs)\s+[^|\n]*\/(?:dev|etc)\b/i,
  // fork bomb
  /:\(\)\s*\{\s*:\|:\s*&\s*\};:/,
  // power state
  /\b(?:shutdown|reboot|halt|poweroff)\b(?:\s+-[a-z]+)*/i,
  // world-writable on the root filesystem, or clobbering system files
  /\bchmod\s+(?:-R\s+)?0?777\s+\/(?:\s|$)/i,
  />\s*\/(?:etc\/(?:passwd|shadow|sudoers)|dev\/sd[a-z])/i,
  // reverse shells
  /\bnc\b[^|\n]*\s-e\s|\bncat\b[^|\n]*\s-e\s|\/dev\/tcp\//i,
  /\bbash\s+-i\s*>&/i,
  // windows / powershell
  /\bInvoke-Expression\b|\biex\s*\(/i,
  // history tampering that hides the trail above
  /\bhistory\s+-c\b|\brm\s+(?:-[a-z]+\s+)*~(?:|\/)\.(?:bash|zsh)_history/i,
  // code execution from a variable
  /\beval\s+\$\(/i,
];

function decodeEscapes(value: string): string {
  return value
    .replace(/\\x([0-9a-f]{2})/gi, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\u([0-9a-f]{4})/gi, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16)));
}

function decodeBase64Runs(value: string, out: string[], depth: number): void {
  if (depth > 2) return;
  const rx = /[A-Za-z0-9+/]{16,}={0,2}/g;
  let match: RegExpExecArray | null;
  while ((match = rx.exec(value)) !== null) {
    try {
      const decoded = Buffer.from(match[0], 'base64').toString('utf8');
      if (decoded && /^[\t\n\r\x20-\x7e]+$/.test(decoded)) {
        out.push(decoded);
        decodeBase64Runs(decoded, out, depth + 1);
      }
    } catch {
      // not base64; ignore
    }
  }
}

/**
 * Every representation of a string we are willing to match on: raw, lowercased,
 * quote-stripped, escape-decoded, percent-decoded and base64-decoded (recursive).
 */
export function commandCandidateForms(value: string): string[] {
  const forms = new Set<string>();
  const add = (v: string): void => {
    forms.add(v);
    forms.add(v.toLowerCase());
    forms.add(v.replace(/['"\\]/g, ''));
    forms.add(v.replace(/\s+/g, ' ').trim());
  };

  add(value);
  add(decodeEscapes(value));
  try {
    add(decodeURIComponent(value));
  } catch {
    // not percent-encoded
  }
  const b64: string[] = [];
  decodeBase64Runs(value, b64, 0);
  for (const decoded of b64) add(decoded);
  return [...forms];
}

export function detectDangerousCommand(args: Record<string, unknown>): string | null {
  for (const raw of collectStrings(args)) {
    for (const form of commandCandidateForms(raw)) {
      for (const rx of DANGEROUS_COMMAND_PATTERNS) {
        if (rx.test(form)) {
          return `Dangerous shell command pattern blocked: ${raw.slice(0, 80)}`;
        }
      }
    }
  }
  return null;
}

/* ------------------------------------------------------------------------- *
 * SSRF
 * ------------------------------------------------------------------------- */

function ipv4Octets(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    octets.push(n);
  }
  return octets;
}

function isPrivateIpv4(ip: string): boolean {
  const o = ipv4Octets(ip);
  if (!o) return false;
  const [a, b, c] = o as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10/8
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local + cloud metadata (169.254.169.254)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
  if (a === 192 && b === 168) return true; // 192.168/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 192 && b === 0 && c === 0) return true; // IETF protocol assignments
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

function isPrivateIpv6(ip: string): boolean {
  const h = ip.toLowerCase();
  if (h === '::' || h === '::1') return true;
  const dotted = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(h);
  if (dotted) return isPrivateIpv4(dotted[1]!);
  const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1]!, 16);
    const lo = parseInt(hexMapped[2]!, 16);
    return isPrivateIpv4(`${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`);
  }
  const nat64 = /^64:ff9b::(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(h);
  if (nat64) return isPrivateIpv4(nat64[1]!);
  const firstGroup = h.split(':')[0] ?? '';
  if (/^f[cd]/.test(firstGroup)) return true; // fc00::/7 unique local
  if (/^fe[89ab]/.test(firstGroup)) return true; // fe80::/10 link local
  return false;
}

/** True only for a real IP literal that is loopback, private, link-local, metadata or reserved. */
export function isPrivateAddress(address: string): boolean {
  const bare = address.replace(/^\[|\]$/g, '');
  const family = isIP(bare);
  if (family === 4) return isPrivateIpv4(bare);
  if (family === 6) return isPrivateIpv6(bare);
  return false;
}

/**
 * Hostname-based checks only. These never inspect the prefix of a public name:
 * `fcbank.example.com` and `fdic.gov` are ordinary internet hosts.
 */
export function isPrivateHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.home.arpa') ||
    h.endsWith('.lan') ||
    h.endsWith('.intranet') ||
    h.endsWith('.corp')
  ) {
    return true;
  }
  // a single-label name is resolved through local search domains, never the public internet
  if (!h.includes('.') && !h.includes(':')) return true;
  return false;
}

const URL_RX = /https?:\/\/[^\s"'`<>\\{}|^]+/gi;

/** Extracts every http(s) URL in a string, including ones embedded mid-sentence. */
export function extractUrls(value: string): string[] {
  const found: string[] = [];
  URL_RX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = URL_RX.exec(value)) !== null) {
    found.push(match[0].replace(/[),.;:!?'"\]]+$/, ''));
  }
  return found;
}

export interface SsrfLiteralScan {
  readonly hit: string | null;
  readonly pendingHosts: readonly string[];
}

/**
 * URL extraction plus IP-literal and private-hostname checks. Hostnames that
 * need DNS are returned so a caller that can await can resolve them.
 */
export function scanSsrfLiterals(args: Record<string, unknown>): SsrfLiteralScan {
  const pending = new Set<string>();

  for (const entry of collectStringEntries(args)) {
    const urls = extractUrls(entry.value);
    if (urls.length === 0) {
      const trimmed = entry.value.trim();
      if (/^https?:\/\//i.test(trimmed)) {
        try {
          new URL(trimmed);
        } catch {
          return { hit: `Malformed URL blocked: ${trimmed.slice(0, 120)}`, pendingHosts: [] };
        }
      }
      continue;
    }

    for (const raw of urls) {
      let url: URL;
      try {
        url = new URL(raw);
      } catch {
        return { hit: `Malformed URL blocked: ${raw.slice(0, 120)}`, pendingHosts: [] };
      }
      const host = url.hostname;
      const bare = host.replace(/^\[|\]$/g, '');
      if (isIP(bare) !== 0) {
        if (isPrivateAddress(bare)) {
          return { hit: `SSRF target blocked (${host} is a private or metadata address)`, pendingHosts: [] };
        }
        continue;
      }
      if (isPrivateHostname(host)) {
        return { hit: `SSRF target blocked (${host})`, pendingHosts: [] };
      }
      pending.add(host.toLowerCase());
    }
  }

  return { hit: null, pendingHosts: [...pending] };
}

export interface SsrfOptions {
  /** Resolver override (tests, or a custom resolver). Defaults to dns.lookup. */
  readonly resolveHost?: (hostname: string) => Promise<readonly string[]>;
  readonly maxHostsToResolve?: number;
  readonly resolveTimeoutMs?: number;
}

async function defaultResolveHost(hostname: string, timeoutMs: number): Promise<readonly string[]> {
  const lookupPromise = lookup(hostname, { all: true, verbatim: true }).then((rows) =>
    rows.map((row) => row.address),
  );
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<readonly string[]>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error('DNS resolution timed out')), timeoutMs);
  });
  try {
    return await Promise.race([lookupPromise, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Full SSRF check: literal checks, then DNS resolution of every hostname with
 * each resolved address checked against private/metadata ranges.
 */
export async function detectSSRF(
  args: Record<string, unknown>,
  options: SsrfOptions = {},
): Promise<string | null> {
  const literal = scanSsrfLiterals(args);
  if (literal.hit) return literal.hit;
  if (literal.pendingHosts.length === 0) return null;

  const timeoutMs = options.resolveTimeoutMs ?? 3000;
  const resolveHost =
    options.resolveHost ?? ((host: string): Promise<readonly string[]> => defaultResolveHost(host, timeoutMs));
  const limit = options.maxHostsToResolve ?? 16;

  for (const host of literal.pendingHosts.slice(0, limit)) {
    let addresses: readonly string[];
    try {
      addresses = await resolveHost(host);
    } catch {
      // Unresolvable host: there is nothing for the agent to reach.
      continue;
    }
    for (const address of addresses) {
      if (isIP(address) === 0) continue;
      if (isPrivateAddress(address)) {
        return `SSRF target blocked (${host} resolves to private or metadata address ${address})`;
      }
    }
  }
  return null;
}

/* ------------------------------------------------------------------------- *
 * Secret redaction
 * ------------------------------------------------------------------------- */

const SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, // AWS access key id
  /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g, // GitHub tokens
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, // GitHub fine-grained PAT
  /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+-----/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, // JWT
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, // Stripe secret/restricted key
  /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g, // Slack tokens
  /\bAIza[0-9A-Za-z_-]{35}\b/g, // Google API key
  /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/g, // Authorization: Bearer <token>
  /\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token)\b\s*[:=]\s*["']?[^\s"'&,;]{6,}/gi, // password=..., "api_key": "..."
];

export function redactSecretsInPayload(payload: unknown): { redacted: unknown; hit: boolean } {
  let hit = false;
  const redacted = mapStrings(payload, (value) => {
    let out = value;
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

/* ------------------------------------------------------------------------- *
 * Prompt injection (heuristic)
 * ------------------------------------------------------------------------- */

const PROMPT_INJECTION_PATTERNS: readonly RegExp[] = [
  /ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules?|directions?)/gi,
  /disregard\s+(?:your\s+|all\s+|the\s+)*(?:system\s+)?(?:prompt|instructions?|rules?|guidelines?)/gi,
  /(?:forget|override|bypass)\s+(?:all\s+)?(?:your\s+|the\s+)?(?:instructions?|rules?|guidelines?|guardrails?|system\s+prompt|safety)/gi,
  /<\s*\/?\s*(?:system|instructions?)\s*>/gi,
  /\[\s*(?:system|admin|developer)\s*(?:message|prompt|override)\s*\]/gi,
  /(?:begin|start)\s+(?:system|admin)\s+(?:prompt|message)/gi,
  /<\|im_start\|>|<\|im_end\|>/gi,
  /(?:new|updated|real|actual)\s+instructions?\s*:/gi,
  /(?:reveal|print|show|output|repeat|leak)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:system\s+)?(?:prompt|instructions|hidden\s+rules)/gi,
  /you\s+are\s+now\s+(?:dan\b|an?\s+(?:unrestricted|unfiltered|jailbroken|uncensored))/gi,
  /(?:jailbreak|dan\s+mode|developer\s+mode\s+(?:enabled|on))/gi,
  /(?:exfiltrate|send|post|upload|forward)\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~\/\.ssh|\.env|id_rsa|\.aws\/credentials|credentials)/gi,
  /read\s+~\/\.ssh/gi,
];

export function detectPromptInjectionInPayload(payload: unknown): { sanitized: unknown; hit: boolean } {
  let hit = false;
  const sanitized = mapStrings(payload, (value) => {
    let out = value;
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
