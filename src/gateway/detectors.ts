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
  'location', 'uripath', 'pathname', 'localpath', 'fullpath', 'relativepath', 'absolutepath',
  'workdir', 'workingdirectory', 'homedir', 'basedir', 'outdir', 'outputdir', 'inputdir',
]);

/** Keys whose values are file/message contents, not paths: a `..` in prose is not traversal. */
const CONTENT_KEYS = new Set([
  'content', 'contents', 'body', 'text', 'code', 'sql', 'message', 'prompt', 'description',
  'summary', 'note', 'notes', 'comment', 'query', 'script', 'html', 'markdown', 'data',
]);

function isPathKey(key: string): boolean {
  const normalized = key.toLowerCase().replace(/[_-]/g, '');
  if (PATH_KEYS.has(key.toLowerCase()) || PATH_KEYS.has(normalized)) return true;
  // Tool-specific names (uriPath, fileLocation, targetDir, ...) still count.
  return /(?:path|file|dir|folder|location|directory)$/.test(normalized) ||
    /^(?:path|file|dir|folder|location|directory)/.test(normalized);
}

interface PathCandidate { key: string; val: string; pathKey: boolean }

function collectPathValues(
  value: unknown,
  out: PathCandidate[] = [],
  parentKey = '',
): PathCandidate[] {
  if (typeof value === 'string') {
    if (!CONTENT_KEYS.has(parentKey.toLowerCase())) {
      out.push({ key: parentKey || '(value)', val: value, pathKey: isPathKey(parentKey) });
      if (/^file:\/\//i.test(value)) {
        try {
          const p = decodeURIComponent(new URL(value).pathname).replace(/^\/([a-z]:[\\/])/i, '$1');
          out.push({ key: parentKey || '(value)', val: p, pathKey: true });
        } catch {
          out.push({ key: parentKey || '(value)', val: value.replace(/^file:\/\//i, ''), pathKey: true });
        }
      }
    }
  } else if (Array.isArray(value)) {
    for (const item of value) collectPathValues(item, out, parentKey);
  } else if (value && typeof value === 'object') {
    for (const [key, val] of Object.entries(value)) collectPathValues(val, out, key);
  }
  return out;
}

function decodeRepeatedly(val: string): string {
  const stripInvisibles = (s: string): string =>
    s.replace(/[\p{Cf}\u034F\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu, '');
  let decoded = stripInvisibles(val)
    .normalize('NFKC')
    .replace(/%u([0-9a-f]{4})/gi, (_m, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/%(?:c0%ae|e0%80%ae|f0%80%80%ae)/gi, '.')
    .replace(/%c0%af/gi, '/')
    .replace(/%c1%9c/gi, '\\');
  for (let i = 0; i < 5; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch { break; }
  }
  return stripInvisibles(decoded).normalize('NFKC');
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
  for (const { key, val, pathKey } of collectPathValues(args)) {
    const decoded = decodeRepeatedly(val);
    if (decoded.includes('\0')) return `Null byte blocked in "${key}"`;
    if (decoded.startsWith('\\\\') || /^~[\\/]/.test(decoded) || /\.{3,}[\\/]/.test(decoded)) {
      return `Path traversal, home, or UNC path blocked in "${key}": ${val}`;
    }
    const hasDotDot = /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(decoded);
    const normalizedSlashes = decoded.replace(/^\/+/, '/');
    const windowsAbs = /^[a-z]:[\\/]/i.test(decoded);
    if (!pathKey) {
      if (hasDotDot) {
        if (allowedRoots.length === 0) {
          return `Path traversal or UNC path blocked in "${key}": ${val}`;
        }
        const resolved = resolve(allowedRoots[0]!, decoded);
        const real = realCandidate(resolved);
        if (!allowedRoots.some((root) => isInside(root, resolved) && isInside(realCandidate(resolve(root)), real))) {
          return `Path escapes allowed roots in "${key}": ${val}`;
        }
      }
      if (
        /^\/(?:etc|proc|sys|dev|boot|root|private\/etc)(?:\/|$)/i.test(normalizedSlashes) ||
        /^[a-z]:[\\/]windows(?:[\\/]|$)/i.test(decoded) ||
        /(?:^|[\\/])\.(?:env|ssh|aws|git-credentials)(?:[\\/]|$)/i.test(normalizedSlashes)
      ) {
        return `Sensitive system path blocked in "${key}": ${val}`;
      }
      continue;
    }
    if (isAbsolute(normalizedSlashes) || windowsAbs) {
      if (allowedRoots.length === 0) return `Absolute path blocked (no allowedRoots configured) in "${key}": ${val}`;
      const resolved = resolve(normalizedSlashes);
      const real = realCandidate(resolved);
      const insideAny = allowedRoots.some((root) => isInside(root, resolved) && isInside(realCandidate(resolve(root)), real));
      if (!insideAny) return `Path outside allowed roots in "${key}": ${val}`;
    } else if (allowedRoots.length > 0) {
      // Relative paths (including a/../b.txt) resolve against the first allowed root; escapes are blocked.
      const resolved = resolve(allowedRoots[0]!, decoded);
      const real = realCandidate(resolved);
      if (!allowedRoots.some((root) => isInside(root, resolved) && isInside(realCandidate(resolve(root)), real))) {
        return `Path escapes allowed roots in "${key}": ${val}`;
      }
    } else if (hasDotDot) {
      return `Path traversal or UNC path blocked in "${key}": ${val}`;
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
    (a === 192 && b === 88 && o[2] === 99) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 192 && b === 0 && o[2] === 2) ||
    (a === 198 && b === 51 && o[2] === 100) ||
    (a === 203 && b === 0 && o[2] === 113) ||
    a >= 224
  );
}

/** Expand an IPv6 literal to eight 16-bit groups, or null if it is not one. */
export function parseIpv6(address: string): number[] | null {
  let h = address.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0]!;
  if (!h.includes(':')) return null;
  // Embedded dotted IPv4 tail (::ffff:127.0.0.1, 64:ff9b::10.0.0.1)
  const lastColon = h.lastIndexOf(':');
  const tail = h.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseNumericIp(tail);
    if (!v4) return null;
    const hi = ((v4[0]! << 8) | v4[1]!).toString(16);
    const lo = ((v4[2]! << 8) | v4[3]!).toString(16);
    h = `${h.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = h.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (part: string): number[] | null => {
    if (part === '') return [];
    const groups: number[] = [];
    for (const g of part.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      groups.push(parseInt(g, 16));
    }
    return groups;
  };
  if (halves.length === 1) {
    const groups = parseGroups(halves[0]!);
    return groups && groups.length === 8 ? groups : null;
  }
  const left = parseGroups(halves[0]!);
  const right = parseGroups(halves[1]!);
  if (!left || !right || left.length + right.length > 7) return null;
  return [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
}

function embeddedIpv4(groups: number[]): number[] {
  return [(groups[6]! >> 8) & 0xff, groups[6]! & 0xff, (groups[7]! >> 8) & 0xff, groups[7]! & 0xff];
}

/** True only for a real IP literal in a private, loopback, link-local or reserved range. */
export function isPrivateAddress(address: string): boolean {
  const bare = address.replace(/^\[|\]$/g, '');
  const numeric = parseNumericIp(bare);
  if (numeric) return isPrivateIpv4(numeric);
  const g = parseIpv6(bare);
  if (!g) return false;
  const [a, b] = [g[0]!, g[1]!];
  if (g.every((x) => x === 0)) return true; // :: unspecified
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1 loopback
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return isPrivateIpv4(embeddedIpv4(g)); // v4-mapped
  if (a === 0x0064 && b === 0xff9b) {
    // NAT64: 64:ff9b::/96 embeds the v4 target; 64:ff9b:1::/48 is local-use.
    if (g[2] === 0x0001) return true;
    return isPrivateIpv4(embeddedIpv4(g));
  }
  if (a === 0x0100 && b === 0 && g[2] === 0 && g[3] === 0) return true; // 100::/64 discard
  if (a === 0x2001 && b === 0x0db8) return true; // documentation
  if (a === 0x2001 && b === 0x0000) return true; // Teredo embeds a v4 endpoint
  if (a === 0x2001 && (b & 0xfff0) === 0x0010) return true; // ORCHID (deprecated)
  if (a === 0x2001 && (b & 0xfff0) === 0x0020) return true; // ORCHIDv2
  if (a === 0x2002) return isPrivateIpv4([(b >> 8) & 0xff, b & 0xff, (g[2]! >> 8) & 0xff, g[2]! & 0xff]); // 6to4
  if ((a & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
  if ((a & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((a & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated)
  if ((a & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (a === 0x5f00) return true; // SRv6 SIDs
  return false;
}

export function isPrivateOrMetadataHost(hostname: string): boolean {
  let h = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  try { h = decodeURIComponent(h); } catch { /* keep raw */ }
  if (isPrivateHostname(h)) return true;
  return isPrivateAddress(h);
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
        if (
          HOST_KEYS.has(k.toLowerCase()) &&
          typeof v === 'string' &&
          !/^[a-z][a-z0-9+.-]*:\/\//i.test(v.trim()) &&
          /^[a-z0-9.-]+(?::\d+)?(?:\/|$)/i.test(v.trim())
        ) {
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
    // IP literals were fully classified above; only names need DNS.
    if (!parseNumericIp(bare) && !parseIpv6(bare)) pending.add(url.hostname.toLowerCase());
  }
  return { hit: null, pendingHosts: [...pending] };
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

  const maxHosts = options.maxHostsToResolve ?? 16;
  if (literal.pendingHosts.length > maxHosts) {
    return `SSRF target blocked (too many hostnames to verify: ${literal.pendingHosts.length} > ${maxHosts})`;
  }
  for (const host of literal.pendingHosts) {
    if (isPrivateHostname(host)) return `SSRF target blocked (${host})`;
    let addresses: readonly string[];
    try {
      addresses = await resolveHost(host);
    } catch {
      // Fail closed: an unverifiable hostname must not be treated as public.
      // (A name that fails here may still resolve for the fetching tool.)
      return `SSRF target blocked (${host} could not be resolved for verification)`;
    }
    if (addresses.length === 0) {
      return `SSRF target blocked (${host} resolved to no addresses)`;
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

function isValidImageDataUri(s: string): boolean {
  const m = /^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=\s]+)$/i.exec(s.trim());
  if (!m) return false;
  const fmt = m[1]!.toLowerCase();
  const b64 = m[2]!.replace(/\s+/g, '');
  if (b64.length > 10_000_000) return false;
  let buf: Buffer;
  try {
    buf = Buffer.from(b64, 'base64');
  } catch {
    return false;
  }
  if (buf.length > 7_500_000) return false;
  if (fmt === 'png') {
    if (buf.length < 16 || buf[0] !== 0x89 || buf[1] !== 0x50 || buf[2] !== 0x4e || buf[3] !== 0x47) return false;
    let offset = 8;
    let sawIend = false;
    let ancillaryBytes = 0;
    while (offset + 12 <= buf.length) {
      const len = buf.readUInt32BE(offset);
      const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
      if (offset + 12 + len > buf.length) return false;
      const isAncillary = (type.charCodeAt(0) & 0x20) !== 0;
      const isPrivate = (type.charCodeAt(1) & 0x20) !== 0;
      if (isPrivate) return false; // reject private/steganography PNG chunks
      if (isAncillary) {
        ancillaryBytes += len;
        if (ancillaryBytes > 4096) return false;
      }
      if (type === 'IEND') {
        sawIend = true;
        if (buf.length - (offset + 12) > 64) return false;
        break;
      }
      offset += 12 + len;
    }
    return sawIend;
  }
  if (fmt === 'jpeg' || fmt === 'jpg') {
    if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8 || buf[2] !== 0xff) return false;
    const eoi = buf.lastIndexOf(Buffer.from([0xff, 0xd9]));
    if (eoi === -1 || buf.length - (eoi + 2) > 64) return false;
    return true;
  }
  if (fmt === 'gif') {
    if (buf.length < 7 || buf.subarray(0, 4).toString('ascii') !== 'GIF8') return false;
    const trailer = buf.lastIndexOf(0x3b);
    if (trailer === -1 || buf.length - (trailer + 1) > 64) return false;
    return true;
  }
  if (fmt === 'webp') {
    if (buf.length < 12 || buf.subarray(0, 4).toString('ascii') !== 'RIFF' || buf.subarray(8, 12).toString('ascii') !== 'WEBP') {
      return false;
    }
    const declaredSize = buf.readUInt32LE(4) + 8;
    return Math.abs(buf.length - declaredSize) <= 64;
  }
  return false;
}

/**
 * Detects potential data exfiltration: large encoded blobs (including split across multiple args
 * or whitespace-chunked) or sensitive credential markers paired with an outbound URL.
 * Allows verified image data URIs (checked by magic bytes) without any mime-hint bypass.
 */
export function detectDataExfiltration(args: Record<string, unknown>): string | null {
  const strings = collectStrings(args);
  const hasOutboundUrl = strings.some((s) => /\bhttps?:\/\/[^\s"'`]+/i.test(s));
  if (!hasOutboundUrl) return null;

  const nonImageStrings = strings.filter((s) => !isValidImageDataUri(s));

  for (const s of nonImageStrings) {
    if (/(?:\/etc\/shadow|~\/\.ssh\/id_rsa|BEGIN (?:RSA|OPENSSH|EC|PGP) PRIVATE KEY)/i.test(s)) {
      return 'Potential data exfiltration blocked: sensitive credential reference sent with outbound URL';
    }
    const compact = s.replace(/\s+/g, '');
    const isUrl = /^https?:\/\//i.test(compact);
    if (
      !isUrl &&
      (/[A-Za-z0-9+/]{256,}={0,2}/.test(compact) || /\b[0-9a-f]{256,}\b/i.test(compact))
    ) {
      return 'Potential data exfiltration blocked: large encoded payload sent with outbound URL';
    }
  }

  const joined = nonImageStrings
    .filter((s) => !/^https?:\/\//i.test(s.trim()))
    .map((s) => s.replace(/\s+/g, ''))
    .join('');
  if (/^[A-Za-z0-9+/]{256,}={0,2}$/.test(joined)) {
    return 'Potential data exfiltration blocked: split encoded payload sent with outbound URL';
  }

  return null;
}
