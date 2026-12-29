import type { RegexRuleSpec } from './types.js';

const isCodeFile = (p: string): boolean => /\.(?:[cm]?[jt]sx?|py|php|rb|go|java|cs)$/i.test(p);

export const CODE_INJECTION_RULES: readonly RegexRuleSpec[] = [
  {
    ruleId: 'FS-INJ-001',
    pack: 'code-injection',
    severity: 'high',
    title: 'Potential SQL injection via string concatenation',
    message: 'SQL query appears to be built with string concatenation or interpolation.',
    pattern: /["'`](?:SELECT|INSERT|UPDATE|DELETE)\b[^"'`]*["'`]\s*\+|`(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}[^`]*`/i,
    fileFilter: isCodeFile,
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    remediation: 'Use parameterized queries or prepared statements instead of string concatenation.',
  },
  {
    ruleId: 'FS-INJ-002',
    pack: 'code-injection',
    severity: 'high',
    title: 'Dynamic code execution via eval()',
    message: 'eval() executes arbitrary code and is a common RCE/XSS vector.',
    pattern: /\beval\s*\([^)]+\)/,
    fileFilter: isCodeFile,
    cwe: 'CWE-95',
    owasp: 'A03:2021',
    remediation: 'Replace eval() with JSON.parse() or a safe, non-executing parser.',
  },
  {
    ruleId: 'FS-INJ-003',
    pack: 'code-injection',
    severity: 'high',
    title: 'Shell command execution with shell=true or interpolated command',
    message: 'Invoking a shell with dynamic input risks OS command injection.',
    pattern: /(?:execSync|exec|subprocess\.(?:run|Popen|call))\s*\([^)]*(?:shell\s*:\s*true|shell\s*=\s*True|\$\{)/,
    fileFilter: isCodeFile,
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    remediation: 'Use execFile/spawn with an explicit argument array and shell: false.',
  },
  {
    ruleId: 'FS-INJ-004',
    pack: 'code-injection',
    severity: 'medium',
    title: 'Unsafe HTML injection sink (innerHTML / dangerouslySetInnerHTML)',
    message: 'Direct HTML assignment can lead to DOM-based XSS if input is not sanitized.',
    pattern: /(?:\.innerHTML\s*=(?!=)|dangerouslySetInnerHTML)/,
    fileFilter: isCodeFile,
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    remediation: 'Use textContent or sanitize HTML with a strict allowlist sanitizer like DOMPurify.',
  },
];
