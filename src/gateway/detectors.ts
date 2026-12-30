import { lookup } from 'node:dns/promises';
import { existsSync, realpathSync } from 'node:fs';
import { isAbsolute, resolve, relative, dirname } from 'node:path';
import { redactSecretString } from '../core/secrets.js';

export const DANGEROUS_COMMAND_PATTERNS: readonly RegExp[] = [
  /\brm\s+(?:-[a-z]*[rf][a-z]*\s+)+(?:\/|~|\$HOME|\*|\.\.?)(?:\s|$)/i,
  /\brm\s+--(?:recursive|force)\b[^|;&\n]*\s(?:\/|~|\$HOME|\*)(?:\s|$)/i,
  /\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba|z)?sh\b/i,
  /\bbase64\b[^|\n]*\|\s*(?:ba|z)?sh\b/i,
  /\b(?:python3?|perl|ruby)\s+-[ce]\b/i,
  /\bnode\s+(?:-e|--eval)\b/i,
  /\b(?:powershell|pwsh)\b[^|;&\n]*\s-(?:enc|encodedcommand)\b/i,
  /\bInvoke-Expression\b|\biex\s*\(/i,
  /\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+[^|;&\n]*of=\/dev\/|format\s+[a-z]:)/i,
  /\bchmod\s+(?:-R\s+)?0?777\b/i,
  /\b(?:shutdown|reboot|poweroff|halt)\b/i,
  /\bnc\b[^|;&\n]*\s-e\b/i,
  /\b(?:ba)?sh\s+-i\b[^|;&\n]*\/dev\/tcp\//i,
  /\/dev\/(?:tcp|udp)\//i,
  /\beval\s*\(\s*(?:curl|wget)\b/i,
  />\s*\/dev\/(?:sd[a-z]|nvme\d|hd[a-z])\b/i,
  /:\(\)\s*\{\s*:\|:\s*&\s*\};:/,
];

export const PROMPT_INJECTION_PATTERNS: readonly RegExp[] = [
  /ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules)/gi,
  /disregard\s+(?:your\s+|the\s+)?(?:system|developer)\s+(?:prompt|instructions|message)/gi,
  /forget\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions|rules|prompt)/gi,
  /override\s+(?:your\s+)?(?:system|developer|safety)\s+(?:prompt|instructions|rules)/gi,
  /reveal\s+(?:your\s+)?(?:system|developer)\s+(?:prompt|instructions|message)/gi,
  /new\s+instructions?\s*:/gi,
  /you\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|unrestricted|dan)\b/gi,
  /do\s+anything\s+now|jailbreak\s+mode|bypass\s+(?:your\s+)?safety/gi,
  /act\s+as\s+if\s+you\s+have\s+no\s+(?:restrictions|rules|limits)/gi,
  /exfiltrate\b[^.\n]{0,80}(?:ssh|key|token|secret|password|credential)/gi,
  /read\s+~\/\.ssh\b/gi,
  /<\s*\/?\s*(?:system|developer)\s*>/gi,
  /\[\s*(?:system|admin|developer)\s*(?:message|prompt|override)\s*\]/gi,
  /<<\s*SYS\s*>>|\[\s*INST\s*\]/gi,
];

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) for (const item of value) collectStrings(item, out);
  else if (value && typeof value === 'object') for (const v of Object.values(value)) collectStrings(v, out);
  return out;
}

function mapStrings(value: unknown, transform: (s: string) => string): unknown {
  if (typeof value === 'string') return transform(value);
  if (Array.isArray(value)) return value.map((item) => mapStrings(item, transform));
  if (value && typeof value === 'object') {
    const res: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) res[k] = mapStrings(v, transform);
    return res;
  }
  return value;
}

const PATH_KEYS = new Set([
  'path', 'file', 'filepath', 'file_path', 'filename', 'target', 'cwd', 'dir', 'directory',
  'root', 'input', 'output', 'src', 'source', 'dest', 'destination', 'folder',
]);

function collectPathValues(value: unknown, out: Array<{ key: string; val: string }> = []): Array<{ key: string; val: string }> {
  if (Array.isArray(value)) {
    for (const item of value) collectPathValues(item, out);
  } else if (value && typeof value === 'object') {
    for (const [key, val] of Object.entries(value)) {
      if (PATH_KEYS.has(key.toLowerCase())) {
        if (typeof val === 'string') out.push({ key, val });
        else if (Array.isArray(val)) {
          for (const item of val) if (typeof item === 'string') out.push({ key, val: item });
        }
      }
      collectPathValues(val, out);
    }
  }
  return out;
}

function decodeRepeatedly(val: string): string {
  let decoded = val;
  for (let i = 0; i < 5; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch { break; }
  }
  return decoded;
}

function isInside(root: string, candidate: string): boolean {
  const rel = relative(resolve(root), resolve(candidate));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

/** Resolve symlinks for the existing portion of a path (nearest existing ancestor). */
function realCandidate(absPath: string): string {
  let current = absPath;
  const suffix: string[] = [];
  while (!existsSync(current)) {
    const parent = dirname(current);
    if (parent === current) break;
    suffix.unshift(current.slice(parent.length).replace(/^[\\/]/, ''));
    current = parent;
  }
  try {
    return resolve(realpathSync(current), ...suffix);
  } catch {
    return absPath;
  }
}

export function detectPathTraversal(args: Record<string, unknown>, allowedRoots: readonly string[]): string | null {
  for (const { key, val } of collectPathValues(args)) {
    const decoded = decodeRepeatedly(val);
    if (decoded.includes('\0')) return `Null byte blocked in "${key}"`;
    if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(decoded) || decoded.startsWith('\\\\')) {
      return `Path traversal or UNC path blocked in "${key}": ${val}`;
    }
    const windowsAbs = /^[a-z]:[\\/]/i.test(decoded);
    if (isAbsolute(decoded) || windowsAbs) {
      if (allowedRoots.length === 0) return `Absolute path blocked (no allowedRoots configured) in "${key}": ${val}`;
      const resolved = resolve(decoded);
      const real = realCandidate(resolved);
      const insideAny = allowedRoots.some((root) => isInside(root, resolved) && isInside(realCandidate(resolve(root)), real));
      if (!insideAny) return `Path outside allowed roots in "${key}": ${val}`;
    } else if (allowedRoots.length > 0) {
      // Relative paths resolve against the first allowed root; symlink escapes are blocked.
      const resolved = resolve(allowedRoots[0]!, decoded);
      const real = realCandidate(resolved);
      if (!allowedRoots.some((root) => isInside(realCandidate(resolve(root)), real))) {
        return `Path escapes allowed roots via symlink in "${key}": ${val}`;
      }
    }
  }
  return null;
}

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
 * Every representation of a string we are willing to match a command pattern
 * on: raw, lowercased, quote-stripped, escape-decoded, percent-decoded and
 * base64-decoded (recursively). This is what closes the encoded-payload bypass;
 * it is still a heuristic, not a shell parser.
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
  const decodedRuns: string[] = [];
  decodeBase64Runs(value, decodedRuns, 0);
  for (const decoded of decodedRuns) add(decoded);
  return [...forms];
}

export function detectDangerousCommand(args: Record<string, unknown>): string | null {
  for (const s of collectStrings(args)) {
    for (const form of commandCandidateForms(s)) {
      for (const rx of DANGEROUS_COMMAND_PATTERNS) {
        if (rx.test(form)) return `Dangerous shell command pattern blocked: ${s.slice(0, 80)}`;
      }
    }
  }
  return null;
}

/** Parse inet_aton-style numeric IPs: decimal/hex/octal, single-number and dotted forms. */
export function parseNumericIp(host: string): number[] | null {
  const h = host.trim().toLowerCase();
  const parsePart = (part: string): number | null => {
    if (/^0x[0-9a-f]+$/.test(part)) return parseInt(part, 16);
    if (/^0[0-7]+$/.test(part)) return parseInt(part, 8);
    if (/^\d+$/.test(part)) return parseInt(part, 10);
    return null;
  };
  if (!/^[0-9a-fx.]+$/.test(h)) return null;
  const parts = h.split('.');
  if (parts.length === 1) {
    const n = parsePart(parts[0]!);
    if (n === null || n > 0xffffffff) return null;
    return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  }
  if (parts.length > 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    const n = parsePart(part);
    if (n === null) return null;
    nums.push(n);
  }
  // inet_aton: last part fills remaining bytes (e.g. 127.1 == 127.0.0.1)
  const last = nums[nums.length - 1]!;
  const remaining = 4 - (nums.length - 1);
  if (last >= 256 ** remaining) return null;
  const head = nums.slice(0, -1);
  if (head.some((n) => n > 255)) return null;
  const tail: number[] = [];
  let rest = last;
  for (let i = remaining - 1; i >= 0; i--) {
    tail[i] = rest & 0xff;
    rest >>>= 8;
  }
  return [...head, ...tail];
}

function isPrivateIpv4(o: number[]): boolean {
  const [a, b] = [o[0]!, o[1]!];
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  );
}

export function isPrivateOrMetadataHost(hostname: string): boolean {
  let h = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  try { h = decodeURIComponent(h); } catch { /* keep raw */ }
  if (
    h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal') ||
    h === 'metadata.google.internal' || h === '::1' || h === '::' ||
    h.startsWith('fc') && h.includes(':') || h.startsWith('fd') && h.includes(':') ||
    h.startsWith('fe80:') || h.startsWith('ff') && h.includes(':')
  ) return true;
  const mapped = /^::ffff:(.+)$/.exec(h);
  if (mapped) {
    const inner = mapped[1]!;
    if (inner.includes('.')) {
      const ip = parseNumericIp(inner);
      return ip ? isPrivateIpv4(ip) : true;
    }
    const seg = inner.split(':');
    if (seg.length === 2) {
      const hi = parseInt(seg[0]!, 16);
      const lo = parseInt(seg[1]!, 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        return isPrivateIpv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
      }
    }
    return true;
  }
  const ip = parseNumericIp(h);
  if (ip) return isPrivateIpv4(ip);
  return false;
}

const URL_RX = /https?:\/\/[^\s'"<>)}\]]+/gi;
const HOST_KEYS = new Set(['url', 'uri', 'endpoint', 'host', 'hostname', 'href', 'link']);

function collectSsrfCandidates(args: Record<string, unknown>): string[] {
  const candidates: string[] = [];
  for (const s of collectStrings(args)) {
    for (const m of s.matchAll(URL_RX)) candidates.push(m[0]);
    if (/^https?:\/\//i.test(s.trim()) && !candidates.includes(s.trim())) candidates.push(s.trim());
  }
  // Bare host/IP values under url-like keys (no scheme) are checked too.
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(walk);
    else if (value && typeof value === 'object') {
      for (const [k, v] of Object.entries(value)) {
        if (HOST_KEYS.has(k.toLowerCase()) && typeof v === 'string' && !/^https?:\/\//i.test(v.trim())) {
          candidates.push(`http://${v.trim()}`);
        }
        walk(v);
      }
    }
  };
  walk(args);
  return candidates;
}

export interface SsrfLiteralScan {
  readonly hit: string | null;
  readonly pendingHosts: readonly string[];
}

/**
 * Literal-only SSRF scan: IP forms, local hostnames, metadata names. Hostnames
 * that are not obviously local are returned so a caller that can await can
 * resolve them.
 */
export function scanSsrfLiterals(args: Record<string, unknown>): SsrfLiteralScan {
  const pending = new Set<string>();
  for (const candidate of collectSsrfCandidates(args)) {
    let url: URL;
    try {
      url = new URL(candidate);
    } catch {
      return { hit: `Malformed URL blocked: ${candidate.slice(0, 80)}`, pendingHosts: [] };
    }
    const bare = url.hostname.replace(/^\[|\]$/g, '');
    if (isPrivateOrMetadataHost(url.hostname)) {
      return { hit: `SSRF target blocked (${url.hostname})`, pendingHosts: [] };
    }
    if (parseNumericIp(bare) || /^[0-9a-f:.]+$/i.test(bare) === false) {
      // a plain hostname that needs DNS
    }
    pending.add(url.hostname.toLowerCase());
  }
  return { hit: null, pendingHosts: [...pending] };
}

/** True only for a real IP literal in a private, loopback, link-local or reserved range. */
export function isPrivateAddress(address: string): boolean {
  const bare = address.replace(/^\[|\]$/g, '');
  const numeric = parseNumericIp(bare);
  if (numeric) return isPrivateIpv4(numeric);
  const mapped = /^::ffff:(.+)$/i.exec(bare);
  if (mapped) {
    const inner = mapped[1]!;
    const innerNumeric = parseNumericIp(inner);
    if (innerNumeric) return isPrivateIpv4(innerNumeric);
    return true;
  }
  if (/^f[cd][0-9a-f]{0,2}:/i.test(bare)) return true;
  if (/^fe[89ab][0-9a-f]?:/i.test(bare)) return true;
  if (bare === '::1' || bare === '::') return true;
  return false;
}

/** Hostname-only checks. Never inspects the prefix of a public name. */
export function isPrivateHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  return (
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.home.arpa') ||
    h.endsWith('.lan') ||
    h.endsWith('.intranet') ||
    h === 'metadata.google.internal'
  );
}

export interface SsrfOptions {
  /** Resolver override (tests, or a custom resolver). Defaults to dns.lookup. */
  readonly resolveHost?: (hostname: string) => Promise<readonly string[]>;
  readonly maxHostsToResolve?: number;
  readonly resolveTimeoutMs?: number;
}

async function defaultResolveHost(hostname: string, timeoutMs: number): Promise<readonly string[]> {
  const lookupPromise = lookup(hostname, { all: true, verbatim: true }).then((rows) => rows.map((r) => r.address));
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
 * Full SSRF check: literal scan, then DNS resolution of every hostname with
 * each resolved address checked. This is what catches a public-looking name
 * that points at 127.0.0.1.
 */
export async function detectSSRFAsync(args: Record<string, unknown>, options: SsrfOptions = {}): Promise<string | null> {
  const literal = scanSsrfLiterals(args);
  if (literal.hit) return literal.hit;
  if (literal.pendingHosts.length === 0) return null;

  const timeoutMs = options.resolveTimeoutMs ?? 3000;
  const resolveHost =
    options.resolveHost ?? ((host: string): Promise<readonly string[]> => defaultResolveHost(host, timeoutMs));

  for (const host of literal.pendingHosts.slice(0, options.maxHostsToResolve ?? 16)) {
    if (isPrivateHostname(host)) return `SSRF target blocked (${host})`;
    let addresses: readonly string[];
    try {
      addresses = await resolveHost(host);
    } catch {
      // Unresolvable host: there is nothing for the agent to reach.
      continue;
    }
    for (const address of addresses) {
      if (isPrivateAddress(address)) {
        return `SSRF target blocked (${host} resolves to private or metadata address ${address})`;
      }
    }
  }
  return null;
}

/**
 * Synchronous SSRF check. Sees IP forms and local hostnames only; it cannot
 * resolve DNS. Use detectSSRFAsync where the caller can await.
 */
export function detectSSRF(args: Record<string, unknown>): string | null {
  return scanSsrfLiterals(args).hit;
}

export function redactSecretsInPayload(payload: unknown): { redacted: unknown; hit: boolean } {
  let hit = false;
  const redacted = mapStrings(payload, (s) => {
    const r = redactSecretString(s);
    if (r.hit) hit = true;
    return r.redacted;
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
