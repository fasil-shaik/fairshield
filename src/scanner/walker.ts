import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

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

function matchesIgnore(relPath: string, patterns: readonly string[]): boolean {
  const normalized = relPath.replace(/\\/g, '/');
  const segments = normalized.split('/');
  for (const raw of patterns) {
    const p = raw.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
    if (!p) continue;
    if (normalized === p || segments.includes(p)) return true;
    if (p.startsWith('*.') && normalized.endsWith(p.slice(1))) return true;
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
  const allIgnores = [...ignorePatterns, ...loadGitignorePatterns(rootDir)];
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
