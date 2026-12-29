import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import type { Finding } from '../core/types.js';

export interface BaselineFile {
  readonly version: 1;
  readonly fingerprints: readonly string[];
}

export function computeFindingFingerprint(f: Finding): string {
  const normalizedFile = f.file.replace(/\\/g, '/');
  const raw = `${f.ruleId}|${normalizedFile}|${(f.snippet ?? '').trim() || String(f.line)}`;
  return createHash('sha256').update(raw).digest('hex');
}

function isLineSuppressed(lineText: string, ruleId: string): boolean {
  const m = /fairshield-ignore(?::\s*([A-Za-z0-9_,-]+))?/i.exec(lineText);
  if (!m) return false;
  if (!m[1]) return true;
  const allowedIds = m[1].split(',').map((s) => s.trim().toUpperCase());
  return allowedIds.includes(ruleId.toUpperCase());
}

/**
 * Filters out findings suppressed via inline `fairshield-ignore` comments on the same or preceding line.
 */
export function filterInlineSuppressions(rootDir: string, findings: readonly Finding[]): Finding[] {
  const fileCache = new Map<string, string[]>();
  return findings.filter((f) => {
    const abs = resolve(rootDir, f.file);
    let lines = fileCache.get(abs);
    if (!lines) {
      if (!existsSync(abs)) return true;
      lines = readFileSync(abs, 'utf8').split(/\r?\n/);
      fileCache.set(abs, lines);
    }
    const curr = lines[f.line - 1] ?? '';
    const prev = f.line >= 2 ? (lines[f.line - 2] ?? '') : '';
    return !isLineSuppressed(curr, f.ruleId) && !isLineSuppressed(prev, f.ruleId);
  });
}

export function writeBaselineFile(filePath: string, findings: readonly Finding[]): void {
  const fingerprints = Array.from(new Set(findings.map(computeFindingFingerprint))).sort();
  const payload: BaselineFile = { version: 1, fingerprints };
  mkdirSync(dirname(resolve(filePath)), { recursive: true });
  writeFileSync(filePath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
}

export function filterBaselinedFindings(filePath: string, findings: readonly Finding[]): Finding[] {
  if (!existsSync(filePath)) return [...findings];
  const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as BaselineFile;
  const known = new Set(parsed.fingerprints ?? []);
  return findings.filter((f) => !known.has(computeFindingFingerprint(f)));
}
