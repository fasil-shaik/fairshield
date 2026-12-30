import type { Finding } from '../../core/types.js';
import { redactSnippet } from '../../core/secrets.js';
import type { WalkedFile } from '../walker.js';
import type { RegexRuleSpec } from './types.js';
import { isTestPath } from './code-injection.js';

/**
 * Files where a `curl ... | bash` line is actually executed: shell scripts,
 * Dockerfiles, CI/IaC manifests and Makefiles. Prose and source code that merely
 * mention the pattern (docs, tests, this rule file) are not flagged.
 */
const isExecutableInfraFile = (p: string): boolean =>
  /(?:^|\/)(?:Dockerfile(?:\.[^/]+)?|Containerfile|Makefile|(?:[^/]+\.)?ya?ml|.*\.(?:sh|bash|zsh|ksh|ps1|tf|hcl|mk))$/i.test(p);

export const INFRA_REGEX_RULES: readonly RegexRuleSpec[] = [
  {
    ruleId: 'FS-INF-001',
    pack: 'infra-manifests',
    severity: 'medium',
    title: 'Container runs as root user',
    message: 'Dockerfile explicitly switches to or runs as USER root.',
    pattern: /^\s*USER\s+root\b/i,
    fileFilter: (p) => /(?:^|\/)Dockerfile(?:\.[^/]+)?$/i.test(p),
    cwe: 'CWE-250',
    owasp: 'A05:2021',
    remediation: 'Create and switch to a non-root user (e.g., USER node or USER 1001).',
  },
  {
    ruleId: 'FS-INF-002',
    pack: 'infra-manifests',
    severity: 'critical',
    title: 'Remote script piped directly into shell',
    message: 'Piping curl/wget output into sh/bash executes unverified remote code.',
    pattern: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/i,
    fileFilter: (p) => isExecutableInfraFile(p) && !isTestPath(p),
    cwe: 'CWE-829',
    owasp: 'A08:2021',
    remediation: 'Download the artifact, verify its SHA-256 checksum/signature, and then execute it.',
  },
  {
    ruleId: 'FS-INF-005',
    pack: 'infra-manifests',
    severity: 'medium',
    title: 'Insecure HTTP registry or download URL',
    message: 'Unencrypted http:// registry or package URL detected in manifest.',
    pattern: /http:\/\/(?:registry\.npmjs\.org|pypi\.org|repo\.maven\.apache\.org)/i,
    cwe: 'CWE-319',
    owasp: 'A02:2021',
    remediation: 'Use https:// for all package registries and artifact downloads.',
  },

  { ruleId: 'FS-INF-006', pack: 'infra-manifests', severity: 'high', title: 'Privileged container / host network', message: 'privileged: true or hostNetwork: true removes container isolation.', pattern: /^\s*(?:privileged|hostNetwork)\s*:\s*true\b/i, cwe: 'CWE-250', owasp: 'A05:2021', remediation: 'Drop privileged/hostNetwork; grant only specific capabilities.' },
  { ruleId: 'FS-INF-007', pack: 'infra-manifests', severity: 'medium', title: 'Container runs as UID 0', message: 'runAsUser: 0 runs the workload as root.', pattern: /^\s*runAsUser\s*:\s*0\b/, cwe: 'CWE-250', owasp: 'A05:2021', remediation: 'Set runAsUser to a non-zero UID and runAsNonRoot: true.' },
  { ruleId: 'FS-INF-008', pack: 'infra-manifests', severity: 'medium', title: 'TLS verification disabled in download', message: 'curl -k / wget --no-check-certificate disables TLS verification.', pattern: /\b(?:curl\b[^|;&\n]*\s-k\b|wget\b[^|;&\n]*--no-check-certificate)/i, cwe: 'CWE-295', owasp: 'A02:2021', remediation: 'Keep TLS verification on and pin checksums.' },
  { ruleId: 'FS-INF-009', pack: 'infra-manifests', severity: 'medium', title: 'World-writable permissions (chmod 777)', message: 'chmod 777 makes files world-writable.', pattern: /\b(?:chmod\s+(?:(?:-[a-zA-Z]+|--(?!mode\b)[a-z-]+(?:=\S+)?)\s+)*(?:--mode(?:=|\s+))?(?:0?777|(?:[ugo]+|a)[+=](?:rwx|rw|w))|install\s+(?:(?:-(?!m\d)[a-zA-Z0-9]+|--(?!mode\b)[a-z-]+(?:=\S+)?)\s+)*(?:-m\s*|-\w*m|--mode(?:=|\s+))0?777)\b/, fileFilter: (p) => !/\.(?:md|mdx|markdown|txt|rst|adoc|json)$/i.test(p) && !/(?:^|\/)(?:README|CHANGELOG|LICENSE|NOTICE)$/i.test(p), cwe: 'CWE-732', owasp: 'A05:2021', remediation: 'Use least-privilege permissions (e.g. 750/640).' },
  { ruleId: 'FS-INF-010', pack: 'infra-manifests', severity: 'medium', title: 'Unpinned base image (latest)', message: 'Base image uses the mutable latest tag or no tag.', pattern: /^\s*FROM\s+[a-z0-9._/-]+(?::latest)?\s*$/i, fileFilter: (p) => /(?:^|\/)Dockerfile(?:\.[^/]+)?$/i.test(p), cwe: 'CWE-1104', owasp: 'A06:2021', remediation: 'Pin base images by version tag and digest.' },
  { ruleId: 'FS-INF-011', pack: 'infra-manifests', severity: 'high', title: 'GitHub Actions write-all permissions', message: 'permissions: write-all grants excessive workflow token access.', pattern: /^\s*permissions\s*:\s*write-all\b/i, cwe: 'CWE-250', owasp: 'A05:2021', remediation: 'Grant least-privilege permissions per job.' },
  { ruleId: 'FS-INF-012', pack: 'infra-manifests', severity: 'medium', title: 'Unpinned GitHub Action reference', message: 'Action pinned to a branch (main/master) instead of a SHA/version.', pattern: /^\s*-?\s*uses\s*:\s*[\w.-]+\/[\w.-]+@(?:main|master)\b/i, cwe: 'CWE-829', owasp: 'A08:2021', remediation: 'Pin actions to a full commit SHA.' },
  { ruleId: 'FS-IAC-002', pack: 'infra-manifests', severity: 'high', title: 'Terraform public S3 bucket ACL', message: 'S3 bucket ACL grants public-read or public-read-write access.', pattern: /\bacl\s*=\s*["']public-read(?:-write)?["']/i, fileFilter: (p) => /\.tf$/i.test(p), cwe: 'CWE-284', owasp: 'A01:2021', remediation: 'Set acl = "private" and enable aws_s3_bucket_public_access_block.' },
  { ruleId: 'FS-IAC-003', pack: 'infra-manifests', severity: 'medium', title: 'Terraform unencrypted storage resource', message: 'Storage encryption is explicitly disabled (encrypted = false).', pattern: /\b(?:encrypted|storage_encrypted)\s*=\s*false\b/i, fileFilter: (p) => /\.tf$/i.test(p), cwe: 'CWE-311', owasp: 'A02:2021', remediation: 'Set encrypted = true and use KMS-managed keys.' },
  { ruleId: 'FS-IAC-005', pack: 'infra-manifests', severity: 'high', title: 'Helm/Kubernetes privilege escalation or host namespace', message: 'allowPrivilegeEscalation: true, hostPID: true, or hostIPC: true weakens pod isolation.', pattern: /^\s*(?:allowPrivilegeEscalation|hostPID|hostIPC)\s*:\s*true\b/i, fileFilter: (p) => /\.ya?ml$/i.test(p), cwe: 'CWE-250', owasp: 'A05:2021', remediation: 'Set allowPrivilegeEscalation: false and disable hostPID/hostIPC.' },
];

/**
 * Offline static hygiene checks for package.json manifests (unpinned versions, risky lifecycle scripts).
 */
export function scanPackageJson(file: WalkedFile): Finding[] {
  if (!/(?:^|\/)package\.json$/i.test(file.relativePath)) return [];

  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(file.content) as Record<string, unknown>;
  } catch {
    return [];
  }

  const findings: Finding[] = [];
  const lines = file.content.split(/\r?\n/);

  const findLine = (needle: string): number => {
    const idx = lines.findIndex((l) => l.includes(needle));
    return idx >= 0 ? idx + 1 : 1;
  };

  for (const depField of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
    const deps = pkg[depField];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, ver] of Object.entries(deps as Record<string, unknown>)) {
      if (typeof ver === 'string' && (ver.trim() === '*' || ver.trim() === 'latest')) {
        findings.push({
          ruleId: 'FS-INF-003',
          pack: 'infra-manifests',
          severity: 'medium',
          title: 'Unpinned wildcard/latest dependency version',
          message: `Dependency "${name}" uses "${ver}", which allows unreviewed breaking or malicious updates.`,
          file: file.relativePath,
          line: findLine(`"${name}"`),
          snippet: `"${name}": "${ver}"`,
          cwe: 'CWE-1104',
          owasp: 'A06:2021',
          remediation: 'Pin an explicit semver range or exact version and commit a lockfile.',
        });
      }
    }
  }

  const scripts = pkg['scripts'];
  if (scripts && typeof scripts === 'object') {
    for (const hook of ['preinstall', 'install', 'postinstall'] as const) {
      const cmd = (scripts as Record<string, unknown>)[hook];
      if (typeof cmd === 'string' && /\b(?:curl|wget|powershell|iex|Invoke-Expression|nc\s|bash\s+-c)\b/i.test(cmd)) {
        findings.push({
          ruleId: 'FS-INF-004',
          pack: 'infra-manifests',
          severity: 'high',
          title: `Suspicious ${hook} lifecycle script`,
          message: `Lifecycle script "${hook}" invokes network or shell execution commands.`,
          file: file.relativePath,
          line: findLine(`"${hook}"`),
          snippet: redactSnippet(`"${hook}": "${cmd}"`, 120),
          cwe: 'CWE-506',
          owasp: 'A08:2021',
          remediation: 'Audit the lifecycle script and avoid running remote downloads during npm install.',
        });
      }
    }
  }

  return findings;
}

function extractHclBlock(src: string, openBraceIdx: number): { block: string; endIdx: number } {
  let depth = 0;
  for (let i = openBraceIdx; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') {
      depth--;
      if (depth === 0) return { block: src.slice(openBraceIdx, i + 1), endIdx: i + 1 };
    }
  }
  return { block: src.slice(openBraceIdx), endIdx: src.length };
}

/**
 * Scans Terraform (.tf) files for multiline open ingress blocks and standalone ingress rules
 * (0.0.0.0/0 or ::/0), stripping comments, supporting nested validation blocks and cross-file vars.
 */
export function scanTerraformFile(
  file: WalkedFile,
  sharedVars?: { ipv4: Set<string>; ipv6: Set<string> },
): Finding[] {
  if (!/\.tf$/i.test(file.relativePath)) return [];
  const findings: Finding[] = [];

  // Strip /* ... */ and # / // comments while preserving line numbers
  const stripped = file.content
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\r\n]/g, ' '))
    .replace(/(^|\s)(?:#|\/\/).*$/gm, '$1');

  // 1. Variable defaults (any variable name, supporting nested validation {} blocks)
  const openIpv4Vars = sharedVars?.ipv4 ?? new Set<string>();
  const openIpv6Vars = sharedVars?.ipv6 ?? new Set<string>();
  const varRx = /\bvariable\s+"([^"]+)"\s*\{/gi;
  let match: RegExpExecArray | null;
  while ((match = varRx.exec(stripped)) !== null) {
    const varName = match[1]!;
    const { block } = extractHclBlock(stripped, match.index + match[0].length - 1);
    const startLine = stripped.slice(0, match.index).split(/\r?\n/).length;
    if (/\bdefault\s*=\s*(?:\[[\s\S]*?)?["']0\.0\.0\.0\/0["']/i.test(block)) {
      openIpv4Vars.add(varName);
      findings.push({
        ruleId: 'FS-IAC-001',
        pack: 'infra-manifests',
        severity: 'medium',
        title: `Terraform variable "${varName}" defaults to 0.0.0.0/0`,
        message: 'Variable default permits unrestricted 0.0.0.0/0 access.',
        file: file.relativePath,
        line: startLine,
        cwe: 'CWE-284',
        owasp: 'A01:2021',
        remediation: 'Remove 0.0.0.0/0 from the default or require callers to pass explicit CIDRs.',
      });
    }
    if (/\bdefault\s*=\s*(?:\[[\s\S]*?)?["']::\/0["']/i.test(block)) {
      openIpv6Vars.add(varName);
      findings.push({
        ruleId: 'FS-IAC-004',
        pack: 'infra-manifests',
        severity: 'medium',
        title: `Terraform variable "${varName}" defaults to ::/0`,
        message: 'Variable default permits unrestricted IPv6 ::/0 access.',
        file: file.relativePath,
        line: startLine,
        cwe: 'CWE-284',
        owasp: 'A01:2021',
        remediation: 'Remove ::/0 from the default or require callers to pass explicit IPv6 CIDRs.',
      });
    }
  }

  // 1b. Locals blocks (multiline-aware): record local.<name> containing 0.0.0.0/0 or ::/0
  const localsRx = /\blocals\s*\{/gi;
  while ((match = localsRx.exec(stripped)) !== null) {
    const { block } = extractHclBlock(stripped, match.index + match[0].length - 1);
    const inner = block.slice(1, -1);
    let currName = '';
    let currBuf = '';
    let bracketDepth = 0;
    let braceDepth = 0;
    const flushLocal = () => {
      if (!currName) return;
      if (/["']0\.0\.0\.0\/0["']/.test(currBuf)) openIpv4Vars.add(`local.${currName}`);
      if (/["']::\/0["']/.test(currBuf)) openIpv6Vars.add(`local.${currName}`);
      currName = '';
      currBuf = '';
    };
    for (const line of inner.split(/\r?\n/)) {
      if (bracketDepth === 0 && braceDepth === 0) {
        const assign = /^\s*([A-Za-z0-9_-]+)\s*=\s*(.*)$/.exec(line);
        if (assign) {
          flushLocal();
          currName = assign[1]!;
          currBuf = assign[2]!;
        } else if (currName) {
          currBuf += '\n' + line;
        }
      } else if (currName) {
        currBuf += '\n' + line;
      }
      for (const ch of line) {
        if (ch === '[') bracketDepth++;
        else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
        else if (ch === '{') braceDepth++;
        else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
      }
      if (bracketDepth === 0 && braceDepth === 0) flushLocal();
    }
    flushLocal();
  }

  const checkBlock = (block: string, startLine: number) => {
    const v4Ref = /\b(?:var|local)\.([A-Za-z0-9_-]+)/g;
    let usesOpenV4Var = false;
    let usesOpenV6Var = false;
    let vm: RegExpExecArray | null;
    while ((vm = v4Ref.exec(block)) !== null) {
      const key = vm[0].startsWith('local.') ? `local.${vm[1]!}` : vm[1]!;
      if (openIpv4Vars.has(key)) usesOpenV4Var = true;
      if (openIpv6Vars.has(key)) usesOpenV6Var = true;
    }

    if (
      usesOpenV4Var ||
      /cidr_blocks\s*=\s*\[[\s\S]*?["']0\.0\.0\.0\/0["']/i.test(block) ||
      /cidr_ipv4\s*=\s*["']0\.0\.0\.0\/0["']/i.test(block)
    ) {
      findings.push({
        ruleId: 'FS-IAC-001',
        pack: 'infra-manifests',
        severity: 'high',
        title: 'Terraform open CIDR ingress (0.0.0.0/0)',
        message: 'Ingress rule allows unrestricted 0.0.0.0/0 access.',
        file: file.relativePath,
        line: startLine,
        cwe: 'CWE-284',
        owasp: 'A01:2021',
        remediation: 'Restrict cidr_blocks / cidr_ipv4 to specific trusted IP ranges.',
      });
    }
    if (
      usesOpenV6Var ||
      /ipv6_cidr_blocks\s*=\s*\[[\s\S]*?["']::\/0["']/i.test(block) ||
      /cidr_ipv6\s*=\s*["']::\/0["']/i.test(block)
    ) {
      findings.push({
        ruleId: 'FS-IAC-004',
        pack: 'infra-manifests',
        severity: 'high',
        title: 'Terraform open IPv6 CIDR ingress (::/0)',
        message: 'Ingress rule allows unrestricted IPv6 ::/0 access.',
        file: file.relativePath,
        line: startLine,
        cwe: 'CWE-284',
        owasp: 'A01:2021',
        remediation: 'Restrict ipv6_cidr_blocks / cidr_ipv6 to specific trusted IPv6 ranges.',
      });
    }
  };

  // 2. Inline ingress { ... } blocks
  const ingressRx = /\bingress\s*\{[\s\S]*?\}/g;
  while ((match = ingressRx.exec(stripped)) !== null) {
    const startLine = stripped.slice(0, match.index).split(/\r?\n/).length;
    checkBlock(match[0], startLine);
  }

  // 3. Standalone resource "aws_security_group_rule" / "aws_vpc_security_group_ingress_rule"
  const standaloneRx = /\bresource\s+"(aws_security_group_rule|aws_vpc_security_group_ingress_rule)"\s+"[^"]+"\s*\{/g;
  while ((match = standaloneRx.exec(stripped)) !== null) {
    const { block } = extractHclBlock(stripped, match.index + match[0].length - 1);
    const kind = match[1];
    if (kind === 'aws_security_group_rule' && !/\btype\s*=\s*["']ingress["']/i.test(block)) {
      continue;
    }
    const startLine = stripped.slice(0, match.index).split(/\r?\n/).length;
    checkBlock(block, startLine);
  }

  return findings;
}
