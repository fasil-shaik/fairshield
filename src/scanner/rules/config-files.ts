import type { RegexRuleSpec } from './types.js';

const isPhpIni = (p: string): boolean => /(?:^|\/)php\.ini$/i.test(p);
const isCargoToml = (p: string): boolean => /(?:^|\/)Cargo\.toml$/i.test(p);
const isWebXml = (p: string): boolean => /(?:^|\/)web\.xml$/i.test(p);

export const CONFIG_FILE_RULES: readonly RegexRuleSpec[] = [
  // --- php.ini ---
  {
    ruleId: 'FS-CFG-001',
    pack: 'infra-manifests',
    severity: 'critical',
    title: 'php.ini allow_url_include enabled',
    message: 'allow_url_include = On enables Remote File Inclusion (RFI) attacks.',
    pattern: /^\s*allow_url_include\s*=\s*(?:On|1|true)\b/i,
    fileFilter: isPhpIni,
    cwe: 'CWE-98',
    owasp: 'A05:2021',
    remediation: 'Set allow_url_include = Off in php.ini.',
  },
  {
    ruleId: 'FS-CFG-002',
    pack: 'infra-manifests',
    severity: 'medium',
    title: 'php.ini display_errors enabled',
    message: 'display_errors = On leaks stack traces and paths to clients.',
    pattern: /^\s*display_errors\s*=\s*(?:On|1|true)\b/i,
    fileFilter: isPhpIni,
    cwe: 'CWE-209',
    owasp: 'A05:2021',
    remediation: 'Set display_errors = Off and log_errors = On in production.',
  },
  {
    ruleId: 'FS-CFG-003',
    pack: 'infra-manifests',
    severity: 'low',
    title: 'php.ini expose_php enabled',
    message: 'expose_php = On advertises exact PHP version in X-Powered-By header.',
    pattern: /^\s*expose_php\s*=\s*(?:On|1|true)\b/i,
    fileFilter: isPhpIni,
    cwe: 'CWE-200',
    remediation: 'Set expose_php = Off in php.ini.',
  },
  {
    ruleId: 'FS-CFG-007',
    pack: 'infra-manifests',
    severity: 'medium',
    title: 'php.ini session.upload_progress.enabled enabled',
    message: 'session.upload_progress.enabled = On can be abused with LFI to achieve RCE via upload progress files.',
    pattern: /^\s*session\.upload_progress\.enabled\s*=\s*(?:On|1|true)\b/i,
    fileFilter: isPhpIni,
    cwe: 'CWE-98',
    owasp: 'A05:2021',
    remediation: 'Set session.upload_progress.enabled = Off unless explicitly required.',
  },

  // --- Cargo.toml ---
  {
    ruleId: 'FS-CFG-004',
    pack: 'infra-manifests',
    severity: 'medium',
    title: 'Cargo.toml unpinned git dependency',
    message: 'Git dependency without rev or tag allows unreviewed upstream changes.',
    pattern: /=\s*\{[^}]*\bgit\s*=\s*["'][^"']+["'](?![^}]*\b(?:rev|tag)\s*=)/,
    fileFilter: isCargoToml,
    cwe: 'CWE-1104',
    remediation: 'Pin Cargo git dependencies with rev = "..." or tag = "...".',
  },

  // --- web.xml ---
  {
    ruleId: 'FS-CFG-005',
    pack: 'infra-manifests',
    severity: 'high',
    title: 'web.xml session cookie missing HttpOnly or Secure flag',
    message: 'Setting <http-only>false</http-only> or <secure>false</secure> exposes session cookies.',
    pattern: /<(?:http-only|secure)>\s*false\s*<\/(?:http-only|secure)>/i,
    fileFilter: isWebXml,
    cwe: 'CWE-1004',
    owasp: 'A05:2021',
    remediation: 'Set <http-only>true</http-only> and <secure>true</secure> in <cookie-config>.',
  },
  {
    ruleId: 'FS-CFG-006',
    pack: 'infra-manifests',
    severity: 'medium',
    title: 'web.xml wildcard CORS origin',
    message: 'Allowing * origin in web.xml CORS filter permits any website to read responses.',
    pattern: /<param-value>\s*\*\s*<\/param-value>/,
    fileFilter: isWebXml,
    cwe: 'CWE-942',
    owasp: 'A05:2021',
    remediation: 'Restrict CORS allowed origins to trusted domains.',
  },
];
