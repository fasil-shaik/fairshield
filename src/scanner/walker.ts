import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { DEFAULT_IGNORE_PATTERNS } from '../core/config.js';

export interface WalkedFile {
  readonly absolutePath: string;
  readonly relativePath: string;
  readonly content: string;
}

export interface WalkResult {
  readonly files: readonly WalkedFile[];
  readonly skippedCount: number;
}

function loadGitignorePatterns(rootDir: string): string[] {
  const giPath = join(rootDir, '.gitignore');
  if (!existsSync(giPath)) return [];
  try {
    return readFileSync(giPath, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#'));
  } catch {
    return [];
  }
}

const regexCache = new Map<string, RegExp>();

/**
 * Compiles one ignore pattern into a regex over a root-relative POSIX path.
 *
 * Supported: `name` (any depth), `dir/name`, `*`, `**`, `?`, and a trailing `/`
 * for directories. A pattern with no slash matches at any depth, the way
 * `.gitignore` does.
 */
export function compileIgnoreGlob(pattern: string): RegExp {
  const cached = regexCache.get(pattern);
  if (cached) return cached;

  let p = pattern.replace(/\\/g, '/').trim();
  if (p.startsWith('./')) p = p.slice(2);
  p = p.replace(/^\/+/, '');
  const anchored = p.includes('/');
  p = p.replace(/\/+$/, '');

  let body = '';
  for (let i = 0; i < p.length; i++) {
    const ch = p[i]!;
    if (ch === '*') {
      if (p[i + 1] === '*') {
        // `**/` matches zero or more directories; a bare `**` matches anything
        if (p[i + 2] === '/') {
          body += '(?:[^/]+/)*';
          i += 2;
        } else {
          body += '.*';
          i += 1;
        }
      } else {
        body += '[^/]*';
      }
    } else if (ch === '?') {
      body += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      body += `\\${ch}`;
    } else {
      body += ch;
    }
  }

  const source = anchored ? `^${body}(?:/.*)?$` : `(?:^|/)${body}(?:/.*)?$`;
  const rx = new RegExp(source);
  regexCache.set(pattern, rx);
  return rx;
}

export interface EffectiveIgnorePatterns {
  readonly patterns: readonly string[];
}

/**
 * Merges the built-in defaults with the caller's patterns. A caller pattern
 * that starts with `!` removes a default (e.g. `!tests` re-enables scanning
 * test directories); everything else is additive, so a user config can never
 * silently drop `.git` from the ignore list.
 */
export function resolveIgnorePatterns(configured: readonly string[]): string[] {
  const negated = new Set(
    configured.filter((p) => p.startsWith('!')).map((p) => p.slice(1).trim().replace(/^\/+|\/+$/g, '')),
  );
  const merged: string[] = [];
  const seen = new Set<string>();
  const add = (raw: string): void => {
    const p = raw.trim();
    if (!p || p.startsWith('#') || p.startsWith('!')) return;
    const key = p.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (seen.has(key)) return;
    seen.add(key);
    merged.push(p);
  };

  for (const def of DEFAULT_IGNORE_PATTERNS) {
    if (negated.has(def.replace(/^\/+|\/+$/g, ''))) continue;
    add(def);
  }
  for (const pattern of configured) add(pattern);
  return merged;
}

export function matchesIgnore(relPath: string, patterns: readonly string[]): boolean {
  const normalized = relPath.replace(/\\/g, '/');
  for (const pattern of patterns) {
    if (compileIgnoreGlob(pattern).test(normalized)) return true;
  }
  return false;
}

function isBinaryBuffer(buf: Buffer): boolean {
  const checkLen = Math.min(buf.length, 8192);
  for (let i = 0; i < checkLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Recursively collects non-binary, non-ignored text files under `rootDir`.
 */
export function walkFiles(
  rootDir: string,
  ignorePatterns: readonly string[],
  maxFileSizeBytes: number,
): WalkResult {
  const allIgnores = resolveIgnorePatterns([...ignorePatterns, ...loadGitignorePatterns(rootDir)]);
  const files: WalkedFile[] = [];
  let skippedCount = 0;

  function visit(currentDir: string): void {
    const entries = readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const abs = join(currentDir, entry.name);
      const rel = relative(rootDir, abs).replace(/\\/g, '/');

      if (matchesIgnore(rel, allIgnores)) {
        skippedCount++;
        continue;
      }

      if (entry.isDirectory()) {
        visit(abs);
        continue;
      }

      if (!entry.isFile()) {
        skippedCount++;
        continue;
      }

      try {
        const st = statSync(abs);
        if (st.size > maxFileSizeBytes) {
          skippedCount++;
          continue;
        }
        const buf = readFileSync(abs);
        if (isBinaryBuffer(buf)) {
          skippedCount++;
          continue;
        }
        files.push({
          absolutePath: abs,
          relativePath: rel,
          content: buf.toString('utf8'),
        });
      } catch {
        skippedCount++;
      }
    }
  }

  visit(rootDir);
  return { files, skippedCount };
}
