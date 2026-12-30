import { readFileSync } from 'node:fs';
import type { Severity } from '../../core/types.js';
import { runRegexRules, type RegexRuleSpec, type RuleAdapter } from './types.js';

interface CustomRuleJson {
  readonly ruleId: string;
  readonly severity?: Severity;
  readonly title: string;
  readonly message?: string;
  readonly pattern: string;
  readonly flags?: string;
  readonly fileExt?: string;
  readonly remediation?: string;
}

/**
 * Loads Policy-as-Code custom regex rules from a JSON file into a FairShield RuleAdapter.
 */
export function loadCustomRuleAdapter(filePath: string): RuleAdapter {
  const raw = JSON.parse(readFileSync(filePath, 'utf8')) as { rules?: CustomRuleJson[] } | CustomRuleJson[];
  const list = Array.isArray(raw) ? raw : (raw.rules ?? []);
  const specs: RegexRuleSpec[] = list.map((r) => {
    const ext = r.fileExt;
    return {
      ruleId: r.ruleId,
      pack: 'custom',
      severity: r.severity ?? 'medium',
      title: r.title,
      message: r.message ?? r.title,
      pattern: new RegExp(r.pattern, r.flags ?? ''),
      ...(ext ? { fileFilter: (p: string) => p.endsWith(ext) } : {}),
      remediation: r.remediation ?? 'Review and remediate custom policy finding.',
    };
  });

  return {
    id: `custom:${filePath}`,
    scanFile: (file) => runRegexRules(file, specs),
  };
}
