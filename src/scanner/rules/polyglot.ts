import type { Finding } from '../../core/types.js';
import type { WalkedFile } from '../walker.js';
import { isTestPath } from './code-injection.js';
import { runRegexRules, type RegexRuleSpec } from './types.js';

const isPhp = (p: string): boolean => /\.php$/i.test(p) && !isTestPath(p);
const isJava = (p: string): boolean => /\.java$/i.test(p) && !isTestPath(p);
const isShell = (p: string): boolean => /\.(?:sh|bash|zsh)$/i.test(p) && !isTestPath(p);
const isRuby = (p: string): boolean => /\.rb$/i.test(p) && !isTestPath(p);
const isGo = (p: string): boolean => /\.go$/i.test(p) && !/_test\.go$/i.test(p) && !isTestPath(p);
const isRust = (p: string): boolean => /\.rs$/i.test(p) && !isTestPath(p);
const isCpp = (p: string): boolean => /\.(?:c|cc|cpp|cxx|h|hpp)$/i.test(p) && !isTestPath(p);

export const POLYGLOT_RULES: readonly RegexRuleSpec[] = [
  // --- PHP ---
  {
    ruleId: 'FS-PHP-001',
    pack: 'code-injection',
    severity: 'critical',
    title: 'PHP unsafe unserialize()',
    message: 'unserialize() on untrusted input leads to PHP object injection / RCE.',
    pattern: /(?:\bunserialize\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|[A-Za-z_]\w*))/,
    fileFilter: isPhp,
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    remediation: 'Use json_decode() instead of unserialize(), or pass ["allowed_classes" => false].',
  },
  {
    ruleId: 'FS-PHP-002',
    pack: 'code-injection',
    severity: 'critical',
    title: 'PHP file inclusion (LFI/RFI) from user input',
    message: 'include/require with $_GET/$_POST/$_REQUEST enables arbitrary file inclusion.',
    pattern: /\b(?:include|include_once|require|require_once)\b[^;\n]*\$[A-Za-z_]\w*/,
    fileFilter: isPhp,
    cwe: 'CWE-98',
    owasp: 'A03:2021',
    remediation: 'Map input against a strict allowlist of static file paths.',
  },
  {
    ruleId: 'FS-PHP-003',
    pack: 'code-injection',
    severity: 'high',
    title: 'PHP OS command execution sink',
    message: 'system/exec/shell_exec/passthru with dynamic arguments risks OS command injection.',
    pattern: /\b(?:system|exec|shell_exec|passthru|proc_open)\s*\([^)]*\$[A-Za-z_]\w*/,
    fileFilter: isPhp,
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    remediation: 'Avoid shell execution or sanitize arguments with escapeshellarg().',
  },
  {
    ruleId: 'FS-PHP-004',
    pack: 'code-injection',
    severity: 'high',
    title: 'PHP move_uploaded_file() without explicit validation',
    message: 'move_uploaded_file() stores uploaded files; ensure extension, MIME, and path are strictly validated.',
    pattern: /\bmove_uploaded_file\s*\(/,
    fileFilter: isPhp,
    cwe: 'CWE-434',
    owasp: 'A04:2021',
    remediation: 'Validate MIME via finfo_file(), enforce an extension allowlist, and store outside webroot.',
  },
  {
    ruleId: 'FS-PHP-005',
    pack: 'code-injection',
    severity: 'high',
    title: 'PHP XML External Entity (XXE) risk',
    message: 'LIBXML_NOENT or libxml_disable_entity_loader(false) enables XXE attacks.',
    pattern: /(?:\bLIBXML_NOENT\b|libxml_disable_entity_loader\s*\(\s*false\s*\))/,
    fileFilter: isPhp,
    cwe: 'CWE-611',
    owasp: 'A05:2021',
    remediation: 'Remove LIBXML_NOENT and disable external entity loading.',
  },
  {
    ruleId: 'FS-PHP-006',
    pack: 'code-injection',
    severity: 'medium',
    title: 'PHP loose comparison (==) type juggling',
    message: 'Loose == comparison on user/password variables risks PHP type-juggling bypasses.',
    pattern: /(?:\$_(?:GET|POST|REQUEST|COOKIE)\b[^;\n]*==(?!=)|\bpassword\b[^;\n]*==(?!=)|==(?!=)[^;\n]*\bpassword\b)/i,
    fileFilter: isPhp,
    cwe: 'CWE-697',
    owasp: 'A07:2021',
    remediation: 'Use strict === comparison or hash_equals() for secret comparisons.',
  },
  {
    ruleId: 'FS-PHP-007',
    pack: 'code-injection',
    severity: 'high',
    title: 'PHP reflected XSS via echo $_GET/$_POST',
    message: 'Echoing superglobals directly without htmlspecialchars() enables XSS.',
    pattern: /\becho\b(?!.*\b(?:htmlspecialchars|htmlentities|intval)\s*\()[^;\n]*\$(?!_SERVER\b)[A-Za-z_]\w*/,
    fileFilter: isPhp,
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    remediation: 'Escape output with htmlspecialchars($val, ENT_QUOTES, "UTF-8").',
  },
  {
    ruleId: 'FS-PHP-008',
    pack: 'code-injection',
    severity: 'high',
    title: 'PHP SQL injection via concatenation/interpolation',
    message: 'SQL query built with PHP variable concatenation or interpolation.',
    pattern: /["'](?:SELECT\s+[^"']+\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)[^"']*["']\s*\.\s*\$|"(?:SELECT\s+[^"]+\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)[^"]*\$[A-Za-z_]\w*/i,
    fileFilter: isPhp,
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    remediation: 'Use PDO prepared statements with bound parameters.',
  },

  // --- Java ---
  {
    ruleId: 'FS-JAVA-001',
    pack: 'code-injection',
    severity: 'high',
    title: 'Java XML External Entity (XXE) DocumentBuilderFactory',
    message: 'DocumentBuilderFactory.newInstance() without disallow-doctype-decl risks XXE.',
    pattern: /\bDocumentBuilderFactory\.newInstance\s*\(/,
    fileFilter: isJava,
    cwe: 'CWE-611',
    owasp: 'A05:2021',
    remediation: 'Set feature "http://apache.org/xml/features/disallow-doctype-decl" to true.',
  },
  {
    ruleId: 'FS-JAVA-002',
    pack: 'code-injection',
    severity: 'critical',
    title: 'Java unsafe ObjectInputStream deserialization',
    message: 'ObjectInputStream.readObject() on untrusted streams can lead to RCE.',
    pattern: /\bnew\s+ObjectInputStream\s*\(|\.readObject\s*\(\s*\)/,
    fileFilter: isJava,
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    remediation: 'Use JSON/Protobuf or configure an ObjectInputFilter allowlist.',
  },
  {
    ruleId: 'FS-JAVA-003',
    pack: 'code-injection',
    severity: 'high',
    title: 'Java Runtime.exec() / ProcessBuilder command execution',
    message: 'Executing OS commands via Runtime.exec or ProcessBuilder risks command injection.',
    pattern: /(?:\bRuntime\.getRuntime\(\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(\s*(?!(?:"[^"]*"\s*(?:,\s*"[^"]*"\s*)*)\)))/,
    fileFilter: isJava,
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    remediation: 'Pass an explicit argument array without shell invocation and validate all inputs.',
  },
  {
    ruleId: 'FS-JAVA-004',
    pack: 'code-injection',
    severity: 'critical',
    title: 'Java Spring SpEL injection sink',
    message: 'SpelExpressionParser.parseExpression() on dynamic input allows arbitrary code execution.',
    pattern: /\bparseExpression\s*\(\s*(?!["'])[^)]+\)/,
    fileFilter: isJava,
    cwe: 'CWE-917',
    owasp: 'A03:2021',
    remediation: 'Use SimpleEvaluationContext or avoid evaluating user-controlled SpEL strings.',
  },
  {
    ruleId: 'FS-JAVA-005',
    pack: 'code-injection',
    severity: 'medium',
    title: 'Java weak cipher (DES/ECB)',
    message: 'Deprecated or insecure block cipher mode (DES/ECB) detected.',
    pattern: /\bCipher\.getInstance\s*\(\s*["'](?:DES|AES\/ECB)/i,
    fileFilter: isJava,
    cwe: 'CWE-327',
    owasp: 'A02:2021',
    remediation: 'Use AES/GCM/NoPadding for symmetric encryption.',
  },
  {
    ruleId: 'FS-JAVA-006',
    pack: 'code-injection',
    severity: 'medium',
    title: 'Java weak hash algorithm (MD5/SHA-1)',
    message: 'Deprecated hash algorithm (MD5/SHA-1) detected.',
    pattern: /\bMessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']/i,
    fileFilter: isJava,
    cwe: 'CWE-328',
    owasp: 'A02:2021',
    remediation: 'Use SHA-256+ for hashing.',
  },

  // --- Shell ---
  {
    ruleId: 'FS-SH-001',
    pack: 'code-injection',
    severity: 'high',
    title: 'Shell recursive delete with variable (rm -rf $VAR)',
    message: 'Unquoted or empty variable in rm -rf can wipe unintended directories.',
    pattern: /\brm\s+-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\s+["']?\$(?!\{[A-Za-z_]\w*:\?)[A-Za-z_{]/i,
    fileFilter: isShell,
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    remediation: 'Validate the variable is non-empty (${VAR:?}) and quote paths.',
  },
  {
    ruleId: 'FS-SH-002',
    pack: 'code-injection',
    severity: 'high',
    title: 'Shell eval with variable expansion',
    message: 'eval with dynamic variable expansion risks arbitrary command injection.',
    pattern: /\beval\s+["']?\$[A-Za-z_{]/,
    fileFilter: isShell,
    cwe: 'CWE-95',
    owasp: 'A03:2021',
    remediation: 'Avoid eval; use arrays or explicit command dispatch.',
  },
  {
    ruleId: 'FS-SH-003',
    pack: 'code-injection',
    severity: 'low',
    title: 'Shell unquoted variable in command or test',
    message: 'Unquoted $VAR undergoes word splitting and glob expansion.',
    pattern: /\[\s+\$[A-Za-z_]\w*\s+(?:=|!=|-eq\b|-ne\b)/,
    fileFilter: isShell,
    cwe: 'CWE-78',
    remediation: 'Quote variable expansions ("$VAR") or use [[ ... ]].',
  },

  // --- Ruby ---
  {
    ruleId: 'FS-RB-001',
    pack: 'code-injection',
    severity: 'critical',
    title: 'Ruby unsafe Marshal.load() / YAML.load()',
    message: 'Marshal.load or YAML.load on untrusted data enables arbitrary object deserialization / RCE.',
    pattern: /\b(?:Marshal\.load|YAML\.(?:load|load_file))\s*\(/,
    fileFilter: isRuby,
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    remediation: 'Use JSON.parse() or YAML.safe_load().',
  },
  {
    ruleId: 'FS-RB-002',
    pack: 'code-injection',
    severity: 'high',
    title: 'Ruby SQL string interpolation',
    message: 'SQL query uses Ruby #{} string interpolation.',
    pattern: /\.(?:where|execute|find_by_sql)\s*\(\s*"[^"]*#\{[^}]+\}/,
    fileFilter: isRuby,
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    remediation: 'Use ActiveRecord parameterized placeholders (where("col = ?", val)).',
  },
  {
    ruleId: 'FS-RB-003',
    pack: 'code-injection',
    severity: 'high',
    title: 'Ruby system() / backtick command execution',
    message: 'Dynamic system() or backtick execution risks OS command injection.',
    pattern: /(?:\bsystem\s*\(\s*(?:["'][^"']*#\{|[a-z_]\w*)|`[^`]*#\{[^}]+\}[^`]*`)/i,
    fileFilter: isRuby,
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    remediation: 'Pass separate arguments to system(cmd, arg1, arg2) instead of a single shell string.',
  },

  // --- Go ---
  {
    ruleId: 'FS-GO-001',
    pack: 'code-injection',
    severity: 'high',
    title: 'Go exec.Command invoking shell (-c)',
    message: 'exec.Command("sh"|"bash", "-c", ...) risks OS command injection.',
    pattern: /(?:\bexec\.Command\s*\(\s*["'](?:\/bin\/)?(?:ba)?sh["']\s*,\s*["']-c["']|\bexec\.Command\s*\(\s*(?!["'])[A-Za-z_]\w*)/,
    fileFilter: isGo,
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    remediation: 'Invoke the target binary directly with exec.Command(bin, args...) without a shell.',
  },
  {
    ruleId: 'FS-GO-002',
    pack: 'code-injection',
    severity: 'medium',
    title: 'Go unsafe.Pointer usage',
    message: 'unsafe.Pointer bypasses Go memory safety guarantees.',
    pattern: /\bunsafe\.Pointer\b/,
    fileFilter: isGo,
    cwe: 'CWE-119',
    remediation: 'Avoid package unsafe unless strictly required and bounds-checked.',
  },
  {
    ruleId: 'FS-GO-003',
    pack: 'code-injection',
    severity: 'high',
    title: 'Go SQL injection via fmt.Sprintf',
    message: 'Building SQL queries with fmt.Sprintf risks SQL injection.',
    pattern: /\bfmt\.Sprintf\s*\(\s*["'`](?:SELECT\s+[^"'`]+\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)/i,
    fileFilter: isGo,
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    remediation: 'Use database/sql parameterized queries ($1, ?).',
  },
  {
    ruleId: 'FS-GO-004',
    pack: 'code-injection',
    severity: 'medium',
    title: 'Go weak cryptography import (md5/sha1/des/rc4)',
    message: 'Cryptographically weak algorithm package imported.',
    pattern: /"crypto\/(?:md5|sha1|des|rc4)"/,
    fileFilter: isGo,
    cwe: 'CWE-327',
    owasp: 'A02:2021',
    remediation: 'Use crypto/sha256, crypto/sha512, or crypto/aes with GCM.',
  },

  // --- Rust ---
  {
    ruleId: 'FS-RS-001',
    pack: 'code-injection',
    severity: 'medium',
    title: 'Rust unsafe block or function',
    message: 'unsafe bypasses Rust borrow/memory safety checks.',
    pattern: /\bunsafe\s+(?:\{|fn\b)/,
    fileFilter: isRust,
    cwe: 'CWE-119',
    remediation: 'Minimize unsafe blocks and document memory-safety invariants.',
  },
  {
    ruleId: 'FS-RS-002',
    pack: 'code-injection',
    severity: 'high',
    title: 'Rust Command::new invoking shell',
    message: 'Command::new("sh"|"bash"|"cmd") risks OS command injection.',
    pattern: /\bCommand::new\s*\(\s*["'](?:(?:\/bin\/)?(?:ba)?sh|cmd(?:\.exe)?)["']/,
    fileFilter: isRust,
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    remediation: 'Spawn the target executable directly with Command::new(bin).args([...]).',
  },
  {
    ruleId: 'FS-RS-003',
    pack: 'code-injection',
    severity: 'low',
    title: 'Rust .unwrap() / .expect() in production code',
    message: 'Unchecked unwrap/expect panics and can cause denial of service.',
    pattern: /\.(?:unwrap|expect)\s*\(/,
    fileFilter: isRust,
    cwe: 'CWE-248',
    remediation: 'Propagate errors with ? or handle None/Err explicitly.',
  },
  {
    ruleId: 'FS-RS-004',
    pack: 'code-injection',
    severity: 'high',
    title: 'Rust std::mem::transmute usage',
    message: 'mem::transmute reinterprets raw bits without type safety.',
    pattern: /\b(?:std::mem::)?transmute\b/,
    fileFilter: isRust,
    cwe: 'CWE-704',
    remediation: 'Use safe From/TryFrom conversions instead of transmute.',
  },

  // --- C / C++ ---
  {
    ruleId: 'FS-CPP-001',
    pack: 'code-injection',
    severity: 'high',
    title: 'C/C++ unsafe buffer function (strcpy/strcat/sprintf/gets)',
    message: 'Unbounded string/buffer function risks stack or heap buffer overflow.',
    pattern: /\b(?:strcpy|strcat|sprintf|gets)\s*\(/,
    fileFilter: isCpp,
    cwe: 'CWE-120',
    owasp: 'A06:2021',
    remediation: 'Use bounded alternatives (snprintf, strlcpy, strncat, fgets, or std::string).',
  },
  {
    ruleId: 'FS-CPP-002',
    pack: 'code-injection',
    severity: 'high',
    title: 'C/C++ format string vulnerability',
    message: 'Passing a non-literal variable as the format string to printf/fprintf/snprintf risks format string injection.',
    pattern: /\b(?:printf|fprintf)\s*\(\s*(?!["'])[^,)]+\s*\)/,
    fileFilter: isCpp,
    cwe: 'CWE-134',
    remediation: 'Always pass a constant format literal: printf("%s", userStr).',
  },
  {
    ruleId: 'FS-CPP-003',
    pack: 'code-injection',
    severity: 'high',
    title: 'C/C++ system() command execution',
    message: 'system() with dynamic input risks OS command injection.',
    pattern: /\bsystem\s*\(\s*(?!["'])[^)]+\)/,
    fileFilter: isCpp,
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    remediation: 'Use execve/posix_spawn with an explicit argument array instead of system().',
  },
];

/**
 * Runs polyglot rules while skipping comment-only lines, string-literal mentions,
 * and hardened DocumentBuilderFactory files that configure disallow-doctype-decl.
 */
export function runPolyglotRules(file: WalkedFile): Finding[] {
  const hasDisallowDoctype = file.content.includes('disallow-doctype-decl');
  const raw = runRegexRules(file, POLYGLOT_RULES);
  const lines = file.content.split(/\r?\n/);

  const filtered = raw.filter((f) => {
    if (f.ruleId === 'FS-JAVA-001' && hasDisallowDoctype) return false;
    const lineText = lines[f.line - 1] ?? '';
    if (f.ruleId === 'FS-PHP-001' && /(?:=|echo|return|\()\s*["'][^"']*unserialize\s*\(/i.test(lineText)) return false;
    return true;
  });

  if (isJava(file.relativePath)) {
    const runtimeVars = new Set<string>();
    for (const m of file.content.matchAll(/\b(?:java\.lang\.)?Runtime\s+([A-Za-z_]\w*)\s*=/g)) {
      if (m[1]) runtimeVars.add(m[1]);
    }
    if (runtimeVars.size > 0) {
      const flaggedLines = new Set(filtered.filter((f) => f.ruleId === 'FS-JAVA-003').map((f) => f.line));
      for (let i = 0; i < lines.length; i++) {
        if (flaggedLines.has(i + 1)) continue;
        const lineText = lines[i] ?? '';
        const execM = /\b([A-Za-z_]\w*)\.exec\s*\(/.exec(lineText);
        if (execM?.[1] && runtimeVars.has(execM[1])) {
          filtered.push({
            ruleId: 'FS-JAVA-003',
            pack: 'code-injection',
            severity: 'high',
            title: 'Java Runtime.exec() / ProcessBuilder command execution',
            message: 'Executing OS commands via Runtime.exec or ProcessBuilder risks command injection.',
            file: file.relativePath,
            line: i + 1,
            column: execM.index + 1,
            snippet: lineText.trim().slice(0, 140),
            cwe: 'CWE-78',
            owasp: 'A03:2021',
            remediation: 'Pass an explicit argument array without shell invocation and validate all inputs.',
          });
        }
      }
    }
  }

  return filtered;
}
