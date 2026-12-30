import type { RegexRuleSpec } from './types.js';

const isCodeFile = (p: string): boolean => /\.(?:[cm]?[jt]sx?|py|php|rb|go|java|cs)$/i.test(p);

/**
 * Test and fixture paths are still scanned for secrets (a leaked key in a test
 * is still leaked), but not for injection patterns: every test that exercises a
 * rule has to contain the pattern it tests.
 */
export const isTestPath = (p: string): boolean =>
  /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures|testdata|specs?)\//i.test(p) ||
  /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(p);

export const CODE_INJECTION_RULES: readonly RegexRuleSpec[] = [
  {
    ruleId: 'FS-INJ-001',
    pack: 'code-injection',
    severity: 'high',
    title: 'Potential SQL injection via string concatenation',
    message: 'SQL query appears to be built with string concatenation or interpolation.',
    pattern: /"(?:SELECT\s+[^"\n]+\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)[^"\n]*"\s*\+|'(?:SELECT\s+[^'\n]+\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)[^'\n]*'\s*\+|`(?:SELECT\s+[^`\n]+\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)[^`]*\$\{[^}]+\}[^`]*`/i,
    fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p),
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
    fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p),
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
    pattern: /(?:(?<!\.)\b(?:execSync|exec)|child_process\.exec(?:Sync)?|subprocess\.(?:run|Popen|call))\s*\([^)]*(?:shell\s*:\s*true|shell\s*=\s*True|\$\{)/,
    fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p),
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
    fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p),
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    remediation: 'Use textContent or sanitize HTML with a strict allowlist sanitizer like DOMPurify.',
  },

  { ruleId: 'FS-INJ-005', pack: 'code-injection', severity: 'high', title: 'Dynamic code execution via new Function()', message: 'new Function() executes arbitrary code like eval().', pattern: /\bnew\s+Function\s*\(/, fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p), cwe: 'CWE-95', owasp: 'A03:2021', remediation: 'Replace dynamic code generation with a safe parser or dispatch table.' }, // fairshield-ignore: FS-INJ-005
  { ruleId: 'FS-INJ-006', pack: 'code-injection', severity: 'high', title: 'Unsafe deserialization (pickle / yaml.load)', message: 'pickle.loads or yaml.load without SafeLoader can execute arbitrary code.', pattern: /\b(?:pickle\.loads?|yaml\.load\s*\((?![^)]*SafeLoader)|marshal\.loads?)\b/, fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p), cwe: 'CWE-502', owasp: 'A08:2021', remediation: 'Use JSON or yaml.safe_load; never unpickle untrusted data.' }, // fairshield-ignore: FS-INJ-006
  { ruleId: 'FS-INJ-007', pack: 'code-injection', severity: 'medium', title: 'document.write() XSS sink', message: 'document.write with dynamic content enables DOM XSS.', pattern: /\bdocument\.write\s*\(/, fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p), cwe: 'CWE-79', owasp: 'A03:2021', remediation: 'Use textContent or safe DOM APIs instead of document.write.' },
  { ruleId: 'FS-INJ-008', pack: 'code-injection', severity: 'medium', title: 'Weak hash algorithm (MD5/SHA1)', message: 'MD5/SHA1 are broken for security purposes.', pattern: /\b(?:createHash\s*\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\s*\()/, fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p), cwe: 'CWE-327', owasp: 'A02:2021', remediation: 'Use SHA-256+ for integrity and bcrypt/argon2 for passwords.' },
  { ruleId: 'FS-INJ-009', pack: 'code-injection', severity: 'high', title: 'Python f-string SQL query', message: 'SQL built with an f-string risks SQL injection.', pattern: /\bf["'](?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{[^}]+\}/i, fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p), cwe: 'CWE-89', owasp: 'A03:2021', remediation: 'Use parameterized queries with placeholders.' },
  { ruleId: 'FS-INJ-010', pack: 'code-injection', severity: 'high', title: 'NoSQL $where operator', message: '$where evaluates JavaScript inside the database.', pattern: /\$where\s*:/, fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p), cwe: 'CWE-943', owasp: 'A03:2021', remediation: 'Replace $where with structured query operators and validate input types.' },
  { ruleId: 'FS-INJ-011', pack: 'code-injection', severity: 'medium', title: 'Insecure randomness for security values', message: 'Math.random is not cryptographically secure.', pattern: /\bMath\.random\s*\(\s*\)[^;\n]*(?:token|secret|password|otp|session|key)/i, fileFilter: (p: string) => isCodeFile(p) && !isTestPath(p), cwe: 'CWE-338', owasp: 'A02:2021', remediation: 'Use crypto.randomBytes / crypto.getRandomValues for security values.' },
];
