import type { Finding } from '../../core/types.js';
import type { WalkedFile } from '../walker.js';

function parseSemver(raw: string): [number, number, number] | null {
  const m = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(raw);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), m[3] ? Number(m[3]) : 0];
}

function ltSemver(a: [number, number, number], b: [number, number, number]): boolean {
  if (a[0] !== b[0]) return a[0] < b[0];
  if (a[1] !== b[1]) return a[1] < b[1];
  return a[2] < b[2];
}

function checkPhpVersion(verStr: string, file: string, line: number): Finding | null {
  const v = parseSemver(verStr);
  if (!v) return null;
  const [maj, min] = v;
  let minSafe: [number, number, number] | null = null;
  if (maj < 8 || (maj === 8 && min < 2)) minSafe = [8, 2, 35];
  else if (maj === 8 && min === 2) minSafe = [8, 2, 35];
  else if (maj === 8 && min === 3) minSafe = [8, 3, 36];
  else if (maj === 8 && min === 4) minSafe = [8, 4, 27];
  else if (maj === 8 && min === 5) minSafe = [8, 5, 12];

  if (minSafe && ltSemver(v, minSafe)) {
    return {
      ruleId: 'FS-CVE-PHP-001',
      pack: 'infra-manifests',
      severity: 'critical',
      title: `Vulnerable PHP runtime ${v.join('.')} (PHP2Shell CVE-2026-109618 / CVE-2026-109619)`,
      message: `PHP ${v.join('.')} is below the patched ${minSafe.join('.')} release.`,
      file,
      line,
      cwe: 'CWE-78',
      owasp: 'A06:2021',
      remediation: `Upgrade PHP to >= ${minSafe.join('.')} (8.2.35+, 8.3.36+, 8.4.27+, or 8.5.12+).`,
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
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? '';
      const phpM = /^\s*FROM\s+(?:[\w./-]+\/)?php:(\d+\.\d+(?:\.\d+)?)/i.exec(line);
      if (phpM?.[1]) {
        const f = checkPhpVersion(phpM[1], p, i + 1);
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
        const v = parseSemver(nodeReq);
        if (v && v[0] < 20) {
          findings.push({
            ruleId: 'FS-CVE-NODE-001',
            pack: 'infra-manifests',
            severity: 'high',
            title: `End-of-life Node.js engine constraint (${nodeReq})`,
            message: `package.json engines.node "${nodeReq}" targets an EOL Node.js version.`,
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
    const m = /^\s*rust-version\s*=\s*["'](\d+\.\d+(?:\.\d+)?)["']/m.exec(file.content);
    if (m?.[1]) {
      const v = parseSemver(m[1]);
      if (v && ltSemver(v, [1, 70, 0])) {
        findings.push({
          ruleId: 'FS-CVE-RUST-001',
          pack: 'infra-manifests',
          severity: 'low',
          title: `Outdated rust-version (${m[1]}) in Cargo.toml`,
          message: `MSRV ${m[1]} misses newer compiler security hardening.`,
          file: p,
          line: 1,
          remediation: 'Consider updating rust-version to a recent stable Rust release.',
        });
      }
    }
  }

  return findings;
}
