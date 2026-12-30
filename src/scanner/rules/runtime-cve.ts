import type { Finding, Severity } from '../../core/types.js';
import type { WalkedFile } from '../walker.js';

function parseSemver(raw: string): { parts: [number, number, number]; isExact: boolean } | null {
  const cleaned = raw.trim();
  const isRange = /^[~^><=*]/.test(cleaned);
  const full = /(\d+)\.(\d+)\.(\d+)/.exec(cleaned);
  if (full) {
    return { parts: [Number(full[1]), Number(full[2]), Number(full[3])], isExact: !isRange };
  }
  const twoPart = /(\d+)\.(\d+)/.exec(cleaned);
  if (twoPart) {
    return { parts: [Number(twoPart[1]), Number(twoPart[2]), 0], isExact: false };
  }
  const onePart = /(\d+)/.exec(cleaned);
  if (onePart) {
    return { parts: [Number(onePart[1]), 0, 0], isExact: false };
  }
  return null;
}

function ltSemver(a: [number, number, number], b: [number, number, number]): boolean {
  if (a[0] !== b[0]) return a[0] < b[0];
  if (a[1] !== b[1]) return a[1] < b[1];
  return a[2] < b[2];
}

function checkPhpVersion(verStr: string, file: string, line: number, forceFloating = false): Finding | null {
  const parsed = parseSemver(verStr);
  if (!parsed) return null;
  const v = parsed.parts;
  const exact = parsed.isExact && !forceFloating;
  const [maj, min] = v;
  let minSafe: [number, number, number] | null = null;
  if (maj < 8 || (maj === 8 && min < 2)) minSafe = [8, 2, 35];
  else if (maj === 8 && min === 2) minSafe = [8, 2, 35];
  else if (maj === 8 && min === 3) minSafe = [8, 3, 36];
  else if (maj === 8 && min === 4) minSafe = [8, 4, 27];
  else if (maj === 8 && min === 5) minSafe = [8, 5, 12];

  if (minSafe && ltSemver(v, minSafe)) {
    const severity: Severity = exact ? 'critical' : 'medium';
    return {
      ruleId: 'FS-CVE-PHP-001',
      pack: 'infra-manifests',
      severity,
      title: exact
        ? `Vulnerable PHP runtime ${v.join('.')} (PHP2Shell CVE-2026-109618 / CVE-2026-109619)`
        : `Floating/range PHP constraint "${verStr}" may resolve below ${minSafe.join('.')}`,
      message: exact
        ? `PHP ${v.join('.')} is below the patched ${minSafe.join('.')} release.`
        : `PHP constraint "${verStr}" is not pinned to a patched ${minSafe.join('.')}+ release.`,
      file,
      line,
      cwe: 'CWE-78',
      owasp: 'A06:2021',
      remediation: `Pin PHP to >= ${minSafe.join('.')} (8.2.35+, 8.3.36+, 8.4.27+, or 8.5.12+).`,
    };
  }
  return null;
}

/**
 * Checks runtime versions declared in Dockerfile, composer.json, package.json, Cargo.toml, pom.xml, and requirements.txt.
 */
export function scanRuntimeCves(file: WalkedFile): Finding[] {
  const findings: Finding[] = [];
  const p = file.relativePath.replace(/\\/g, '/');

  if (/(?:^|\/)Dockerfile(?:\.[^/]+)?$/i.test(p)) {
    const lines = file.content.split(/\r?\n/);
    const dockerVars = new Map<string, string>();
    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i] ?? '';
      const argM = /^\s*(?:ARG|ENV)\s+([A-Za-z_]\w*)\s*=\s*["']?([^\s"']+)["']?/i.exec(rawLine);
      if (argM?.[1] && argM[2]) {
        dockerVars.set(argM[1], argM[2]);
      }
      const line = rawLine.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)/g, (m, k1: string | undefined, k2: string | undefined) => {
        const key = k1 ?? k2 ?? '';
        return dockerVars.get(key) ?? m;
      });
      const phpM = /^\s*FROM\s+(?:[\w./-]+\/)?php:(\d+\.\d+(?:\.\d+)?)/i.exec(line);
      if (phpM?.[1]) {
        const isFloating = !/^\d+\.\d+\.\d+$/.test(phpM[1]);
        const f = checkPhpVersion(phpM[1], p, i + 1, isFloating);
        if (f) findings.push(f);
      }
      const nodeM = /^\s*FROM\s+(?:[\w./-]+\/)?node:(\d+)(?:\.\d+)?/i.exec(line);
      if (nodeM?.[1] && Number(nodeM[1]) < 20) {
        findings.push({
          ruleId: 'FS-CVE-NODE-001',
          pack: 'infra-manifests',
          severity: 'high',
          title: `End-of-life Node.js runtime (${nodeM[1]}) in Dockerfile`,
          message: `Node.js ${nodeM[1]} is EOL and no longer receives security patches.`,
          file: p,
          line: i + 1,
          cwe: 'CWE-1104',
          remediation: 'Upgrade base image to Node.js 22 or 24 LTS.',
        });
      }
      const javaM = /^\s*FROM\s+(?:[\w./-]+\/)?(?:eclipse-temurin|openjdk|amazoncorretto):(\d+)/i.exec(line);
      if (javaM?.[1] && Number(javaM[1]) < 17) {
        findings.push({
          ruleId: 'FS-CVE-JAVA-001',
          pack: 'infra-manifests',
          severity: 'medium',
          title: `Legacy Java base image (${javaM[1]}) in Dockerfile`,
          message: `Java ${javaM[1]} is legacy/EOL without commercial LTS.`,
          file: p,
          line: i + 1,
          cwe: 'CWE-1104',
          remediation: 'Upgrade base image to eclipse-temurin:17 or 21.',
        });
      }
      const pyM = /^\s*FROM\s+(?:--\S+\s+)*(?:[\w./-]+\/)?python:(\d+)\.(\d+)(?:\.\d+)?/i.exec(line);
      if (pyM?.[1] && pyM[2] && (Number(pyM[1]) < 3 || (Number(pyM[1]) === 3 && Number(pyM[2]) < 11))) {
        findings.push({
          ruleId: 'FS-CVE-PY-001',
          pack: 'infra-manifests',
          severity: 'medium',
          title: `End-of-life Python runtime (${pyM[1]}.${pyM[2]}) in Dockerfile`,
          message: `Python ${pyM[1]}.${pyM[2]} is EOL and no longer receives security patches.`,
          file: p,
          line: i + 1,
          cwe: 'CWE-1104',
          remediation: 'Upgrade base image to Python 3.11 or 3.12+.',
        });
      }
    }
  }

  if (/(?:^|\/)composer\.json$/i.test(p)) {
    try {
      const composer = JSON.parse(file.content) as { require?: Record<string, string> };
      const phpReq = composer.require?.['php'];
      if (typeof phpReq === 'string') {
        const f = checkPhpVersion(phpReq, p, 1);
        if (f) findings.push(f);
      }
    } catch {
      // ignore malformed JSON
    }
  }

  if (/(?:^|\/)package\.json$/i.test(p)) {
    try {
      const pkg = JSON.parse(file.content) as { engines?: { node?: string } };
      const nodeReq = pkg.engines?.node;
      if (typeof nodeReq === 'string') {
        const parsed = parseSemver(nodeReq);
        if (parsed && parsed.parts[0] < 20) {
          findings.push({
            ruleId: 'FS-CVE-NODE-001',
            pack: 'infra-manifests',
            severity: parsed.isExact ? 'high' : 'medium',
            title: `End-of-life Node.js engine constraint (${nodeReq})`,
            message: `package.json engines.node "${nodeReq}" allows an EOL Node.js version.`,
            file: p,
            line: 1,
            cwe: 'CWE-1104',
            remediation: 'Update engines.node to >=20.0.0 (recommended >=24.0.0).',
          });
        }
      }
    } catch {
      // ignore
    }
  }

  if (/(?:^|\/)requirements\.txt$/i.test(p)) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const pyM = /(?:python_version\s*(<|<=|==)\s*["']?(\d+\.\d+)|#\s*python\s+(\d+\.\d+(?:\.\d+)?))/i.exec(lines[i] ?? '');
      const op = pyM?.[1];
      const ver = pyM?.[2] ?? pyM?.[3];
      if (ver) {
        const parsed = parseSemver(ver);
        const isEol =
          parsed &&
          (parsed.parts[0] < 3 ||
            (parsed.parts[0] === 3 && (op === '<' ? parsed.parts[1] <= 11 : parsed.parts[1] < 11)));
        if (isEol) {
          findings.push({
            ruleId: 'FS-CVE-PY-001',
            pack: 'infra-manifests',
            severity: 'medium',
            title: `End-of-life Python version (${ver}) in requirements.txt`,
            message: `Python ${ver} is EOL and no longer receives security fixes.`,
            file: p,
            line: i + 1,
            cwe: 'CWE-1104',
            remediation: 'Upgrade to Python 3.11+ or 3.12+.',
          });
        }
      }
    }
  }

  if (/(?:^|\/)\.python-version$/i.test(p)) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const trimmed = (lines[i] ?? '').trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const m = /^(\d+)\.(\d+)(?:\.\d+)?/.exec(trimmed);
      if (m?.[1] && m[2] && (Number(m[1]) < 3 || (Number(m[1]) === 3 && Number(m[2]) < 11))) {
        findings.push({
          ruleId: 'FS-CVE-PY-001',
          pack: 'infra-manifests',
          severity: 'medium',
          title: `End-of-life Python version (${trimmed}) in .python-version`,
          message: `Python ${trimmed} is EOL and no longer receives security fixes.`,
          file: p,
          line: i + 1,
          cwe: 'CWE-1104',
          remediation: 'Upgrade to Python 3.11+ or 3.12+.',
        });
      }
      break;
    }
  }

  if (/(?:^|\/)pyproject\.toml$/i.test(p)) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const reqM = /^\s*requires-python\s*=\s*["']([^"']+)["']/i.exec(lines[i] ?? '');
      if (!reqM?.[1]) continue;
      const spec = reqM[1];
      let hasPinnedOrUpperEol = false;
      let hasLowerRangeEol = false;
      for (const opM of spec.matchAll(/(<=|==|~=|>=|<)\s*(\d+)\.(\d+)/g)) {
        const op = opM[1];
        const maj = Number(opM[2]);
        const min = Number(opM[3]);
        if (!op) continue;
        if (op === '>=' && (maj < 3 || (maj === 3 && min < 11))) {
          hasLowerRangeEol = true;
        } else if (maj < 3 || (maj === 3 && (op === '<' ? min <= 11 : min < 11))) {
          hasPinnedOrUpperEol = true;
        }
      }
      if (hasPinnedOrUpperEol || hasLowerRangeEol) {
        findings.push({
          ruleId: 'FS-CVE-PY-001',
          pack: 'infra-manifests',
          severity: hasPinnedOrUpperEol ? 'medium' : 'low',
          title: `End-of-life Python requirement (${spec}) in pyproject.toml`,
          message: `requires-python "${spec}" ${hasPinnedOrUpperEol ? 'targets' : 'permits'} EOL Python (< 3.11).`,
          file: p,
          line: i + 1,
          cwe: 'CWE-1104',
          remediation: 'Update requires-python to ">=3.11" or ">=3.12".',
        });
      }
    }
  }

  if (/(?:^|\/)pom\.xml$/i.test(p)) {
    const m = /<(?:java\.version|maven\.compiler\.(?:source|target))>\s*([\d.]+)\s*<\//.exec(file.content);
    if (m?.[1]) {
      const major = m[1].startsWith('1.') ? Number(m[1].split('.')[1]) : Number(m[1].split('.')[0]);
      if (major > 0 && major < 17) {
        findings.push({
          ruleId: 'FS-CVE-JAVA-001',
          pack: 'infra-manifests',
          severity: 'medium',
          title: `Legacy Java runtime (${m[1]}) in pom.xml`,
          message: `Java ${m[1]} is legacy/EOL without commercial LTS.`,
          file: p,
          line: 1,
          cwe: 'CWE-1104',
          remediation: 'Upgrade to Java 17 or 21 LTS.',
        });
      }
    }
  }

  if (/(?:^|\/)Cargo\.toml$/i.test(p)) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const m = /^\s*rust-version\s*=\s*["'](\d+\.\d+(?:\.\d+)?)["']/.exec(lines[i] ?? '');
      if (m?.[1]) {
        const parsed = parseSemver(m[1]);
        if (parsed && ltSemver(parsed.parts, [1, 70, 0])) {
          findings.push({
            ruleId: 'FS-CVE-RUST-001',
            pack: 'infra-manifests',
            severity: 'low',
            title: `Outdated rust-version (${m[1]}) in Cargo.toml`,
            message: `MSRV ${m[1]} misses newer compiler security hardening.`,
            file: p,
            line: i + 1,
            remediation: 'Consider updating rust-version to a recent stable Rust release.',
          });
        }
      }
    }
  }

  return findings;
}
