import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { redactSecretsInPayload } from '../gateway/detectors.js';
import type { Finding } from '../core/types.js';
import { isTestPath } from './rules/code-injection.js';
import { SECRETS_RULES } from './rules/secrets.js';
import { matchesIgnore, resolveIgnorePatterns } from './walker.js';

export type GitLogExecFn = (targetDir: string, maxCommits: number) => string;

const defaultGitLog: GitLogExecFn = (targetDir, maxCommits) =>
  execFileSync('git', ['log', '--all', '-p', '-n', String(maxCommits), '--no-color'], {
    cwd: targetDir,
    encoding: 'utf8',
    maxBuffer: 50 * 1024 * 1024,
  });

/**
 * Scans commit diffs and commit messages across all branches for leaked secrets.
 */
export function scanGitHistory(
  targetDir: string,
  maxCommits = 200,
  gitExec: GitLogExecFn = defaultGitLog,
  ignorePatterns: readonly string[] = [],
): Finding[] {
  const allIgnores = resolveIgnorePatterns(ignorePatterns);
  let diff = '';
  try {
    diff = gitExec(targetDir, maxCommits);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/not a git repository/i.test(msg)) return [];
    throw new Error(`Git history scan failed: ${msg}`);
  }

  const findings: Finding[] = [];
  const seen = new Set<string>();
  let currentCommit = 'HEAD';
  let currentFile = 'commit-message';
  let inDiff = false;

  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith('commit ')) {
      currentCommit = line.slice(7, 15).trim();
      currentFile = 'commit-message';
      inDiff = false;
      continue;
    }
    if (line.startsWith('diff --git ')) {
      inDiff = true;
      continue;
    }
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      continue;
    }

    let content = '';
    if (!inDiff && line.startsWith('    ')) {
      content = line.trim();
    } else if (inDiff && line.startsWith('+') && !line.startsWith('+++')) {
      if (isTestPath(currentFile) || matchesIgnore(currentFile, allIgnores)) continue;
      content = line.slice(1);
    } else {
      continue;
    }

    for (const rule of SECRETS_RULES) {
      rule.pattern.lastIndex = 0;
      if (rule.pattern.test(content)) {
        const contentHash = createHash('sha256').update(content.trim()).digest('hex').slice(0, 12);
        const key = `${rule.ruleId}|${currentFile}|${contentHash}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const { redacted } = redactSecretsInPayload(content.trim().slice(0, 140));
        findings.push({
          ruleId: `${rule.ruleId}-HIST`,
          pack: 'secrets',
          severity: rule.severity,
          title: `${rule.title} (git history ${currentCommit})`,
          message: `Secret found in commit ${currentCommit} (${currentFile}).`,
          file: currentFile,
          line: 1,
          snippet: String(redacted),
          ...(rule.cwe ? { cwe: rule.cwe } : {}),
          ...(rule.owasp ? { owasp: rule.owasp } : {}),
          remediation: `${rule.remediation} Also rewrite git history or rotate immediately.`,
        });
      }
    }
  }

  return findings;
}
