import type { Finding, RulePackId, Severity } from '../../core/types.js';
import { redactSnippet } from '../../core/secrets.js';
import type { WalkedFile } from '../walker.js';

export interface RegexRuleSpec {
  readonly ruleId: string;
  readonly pack: RulePackId | 'custom';
  readonly severity: Severity;
  readonly title: string;
  readonly message: string;
  readonly pattern: RegExp;
  readonly fileFilter?: (relativePath: string) => boolean;
  readonly cwe?: string;
  readonly owasp?: string;
  readonly remediation: string;
}

export interface RuleAdapter {
  readonly id: string;
  scanFile(file: WalkedFile): Finding[];
}

/**
 * Shared helper that evaluates line-oriented regex rules across a file without duplicating loop logic.
 */
export function runRegexRules(file: WalkedFile, specs: readonly RegexRuleSpec[]): Finding[] {
  const findings: Finding[] = [];
  const lines = file.content.split(/\r?\n/);

  for (const spec of specs) {
    if (spec.fileFilter && !spec.fileFilter(file.relativePath)) {
      continue;
    }
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i] ?? '';
      spec.pattern.lastIndex = 0;
      const match = spec.pattern.exec(lineText);
      if (match) {
        findings.push({
          ruleId: spec.ruleId,
          pack: spec.pack,
          severity: spec.severity,
          title: spec.title,
          message: spec.message,
          file: file.relativePath,
          line: i + 1,
          column: match.index + 1,
          snippet: redactSnippet(lineText),
          ...(spec.cwe ? { cwe: spec.cwe } : {}),
          ...(spec.owasp ? { owasp: spec.owasp } : {}),
          remediation: spec.remediation,
        });
      }
    }
  }
  return findings;
}
