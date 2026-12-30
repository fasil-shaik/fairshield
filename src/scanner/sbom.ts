import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Finding } from '../core/types.js';

export interface SbomComponent {
  readonly type: 'library';
  readonly name: string;
  readonly version: string;
  readonly purl: string;
  readonly scope: 'required' | 'optional';
  readonly sourceFile?: string;
  readonly externalReferences?: readonly { readonly type: 'distribution'; readonly url: string }[];
  readonly licenses?: readonly { readonly license: { readonly id: string } }[];
}

export interface CycloneDxSbom {
  readonly bomFormat: 'CycloneDX';
  readonly specVersion: '1.5';
  readonly version: 1;
  readonly metadata: {
    readonly timestamp: string;
    readonly component: {
      readonly type: 'application';
      readonly name: string;
      readonly version: string;
    };
  };
  readonly components: readonly SbomComponent[];
}

/**
 * Generates a CycloneDX 1.5 JSON SBOM from package-lock.json (preferred) or package.json.
 */
export function generateCycloneDxSbom(targetDir: string): CycloneDxSbom {
  const pkgPath = join(targetDir, 'package.json');
  const lockPath = join(targetDir, 'package-lock.json');

  let appName = 'unknown-app';
  let appVersion = '0.0.0';
  const components: SbomComponent[] = [];
  const seen = new Set<string>();

  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as Record<string, unknown>;
      if (typeof pkg['name'] === 'string') appName = pkg['name'];
      if (typeof pkg['version'] === 'string') appVersion = pkg['version'];
    } catch {
      // ignore malformed package.json
    }
  }

  if (existsSync(lockPath)) {
    try {
      const lock = JSON.parse(readFileSync(lockPath, 'utf8')) as {
        packages?: Record<string, { version?: string; license?: string; dev?: boolean }>;
      };
      for (const [pkgKey, meta] of Object.entries(lock.packages ?? {})) {
        if (!pkgKey || !pkgKey.includes('node_modules/')) continue;
        const name = pkgKey.split('node_modules/').pop() ?? '';
        const version = meta.version ?? '0.0.0';
        if (!name || seen.has(`${name}@${version}`)) continue;
        seen.add(`${name}@${version}`);
        components.push({
          type: 'library',
          name,
          version,
          purl: `pkg:npm/${name.replace(/^@/, '%40')}@${version}`,
          scope: meta.dev ? 'optional' : 'required',
          sourceFile: 'package-lock.json',
          ...(meta.license ? { licenses: [{ license: { id: meta.license } }] } : {}),
        });
      }
    } catch {
      // fallback to package.json below
    }
  }

  if (components.length === 0 && existsSync(join(targetDir, 'pnpm-lock.yaml'))) {
    try {
      const pnpm = readFileSync(join(targetDir, 'pnpm-lock.yaml'), 'utf8');
      for (const line of pnpm.split(/\r?\n/)) {
        const m = /^\s+['"]?\/?(@?[^@\s:'"]+)@(\d+\.\d+\.\d+[^'":\s]*)/.exec(line);
        if (m) {
          const [, name, version] = m;
          if (name && version && !seen.has(`npm:${name}@${version}`)) {
            seen.add(`npm:${name}@${version}`);
            components.push({
              type: 'library',
              name,
              version,
              purl: `pkg:npm/${name.replace(/^@/, '%40')}@${version}`,
              scope: 'required',
              sourceFile: 'pnpm-lock.yaml',
            });
          }
        }
      }
    } catch {
      // ignore
    }
  }

  if (components.length === 0 && existsSync(join(targetDir, 'yarn.lock'))) {
    try {
      const yarn = readFileSync(join(targetDir, 'yarn.lock'), 'utf8');
      let currName = '';
      for (const line of yarn.split(/\r?\n/)) {
        const header = /^"?(@?[^@\s",]+)@[^":]+/.exec(line);
        if (header && !line.startsWith(' ')) {
          currName = header[1] ?? '';
          continue;
        }
        const verMatch = /^\s+version(?::\s*|\s+)"?([^"\s]+)"?/.exec(line);
        if (verMatch && currName) {
          const version = verMatch[1] ?? '';
          if (version && !seen.has(`npm:${currName}@${version}`)) {
            seen.add(`npm:${currName}@${version}`);
            components.push({
              type: 'library',
              name: currName,
              version,
              purl: `pkg:npm/${currName.replace(/^@/, '%40')}@${version}`,
              scope: 'required',
              sourceFile: 'yarn.lock',
            });
          }
          currName = '';
        }
      }
    } catch {
      // ignore
    }
  }

  if (components.length === 0 && existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      for (const [scope, deps] of [
        ['required', pkg.dependencies],
        ['optional', pkg.devDependencies],
      ] as const) {
        for (const [name, rawVer] of Object.entries(deps ?? {})) {
          const version = rawVer.replace(/^[\^~>=<\s]+/, '') || '0.0.0';
          if (seen.has(`${name}@${version}`)) continue;
          seen.add(`${name}@${version}`);
          components.push({
            type: 'library',
            name,
            version,
            purl: `pkg:npm/${name.replace(/^@/, '%40')}@${version}`,
            scope,
          });
        }
      }
    } catch {
      // ignore
    }
  }

  // Python requirements.txt (handles extras [std], PEP 508 markers ; ..., direct URLs @ https://..., and -e ...#egg=)
  const reqPath = join(targetDir, 'requirements.txt');
  if (existsSync(reqPath)) {
    try {
      for (const rawLine of readFileSync(reqPath, 'utf8').split(/\r?\n/)) {
        const noComment = rawLine.split('#')[0]?.trim() ?? '';
        const noMarker = noComment.split(';')[0]?.trim() ?? '';
        if (!noMarker) continue;

        if (/^-e\s+/i.test(noMarker)) {
          const editableTarget = noMarker.replace(/^-e\s+/i, '').trim();
          const eggMatch = /#egg=([A-Za-z0-9_.-]+)/i.exec(rawLine);
          const name =
            eggMatch?.[1] ??
            (editableTarget.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || 'local-editable').replace(/^\.$/, 'local-editable');
          if (!seen.has(`pypi:${name}@editable`)) {
            seen.add(`pypi:${name}@editable`);
            components.push({
              type: 'library',
              name,
              version: '0.0.0',
              purl: `pkg:pypi/${name.toLowerCase()}`,
              scope: 'required',
              sourceFile: 'requirements.txt',
              externalReferences: [{ type: 'distribution', url: editableTarget }],
            });
          }
          continue;
        }
        if (noMarker.startsWith('-')) continue;

        const directUrl = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*@\s*(https?:\/\/\S+)/i.exec(noMarker);
        if (directUrl?.[1] && directUrl[2]) {
          const name = directUrl[1];
          const url = directUrl[2];
          if (!seen.has(`pypi:${name}@url`)) {
            seen.add(`pypi:${name}@url`);
            components.push({
              type: 'library',
              name,
              version: '0.0.0',
              purl: `pkg:pypi/${name.toLowerCase()}`,
              scope: 'required',
              sourceFile: 'requirements.txt',
              externalReferences: [{ type: 'distribution', url }],
            });
          }
          continue;
        }

        const m = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(?:\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9_.-]*))?$/.exec(noMarker);
        if (m) {
          const name = m[1];
          const version = m[2] ?? '0.0.0';
          if (name && !seen.has(`pypi:${name}@${version}`)) {
            seen.add(`pypi:${name}@${version}`);
            components.push({
              type: 'library',
              name,
              version,
              purl: m[2] ? `pkg:pypi/${name.toLowerCase()}@${version}` : `pkg:pypi/${name.toLowerCase()}`,
              scope: 'required',
              sourceFile: 'requirements.txt',
            });
          }
        }
      }
    } catch {
      // ignore
    }
  }

  // Go go.mod
  const goModPath = join(targetDir, 'go.mod');
  if (existsSync(goModPath)) {
    try {
      for (const rawLine of readFileSync(goModPath, 'utf8').split(/\r?\n/)) {
        const m = /^\s*(?:require\s+)?([a-zA-Z0-9.-]+\/[^\s]+)\s+(v\d+\.\d+\.\d+[^\s]*)/.exec(rawLine);
        if (m) {
          const [, name, version] = m;
          if (name && version && !seen.has(`golang:${name}@${version}`)) {
            seen.add(`golang:${name}@${version}`);
            components.push({
              type: 'library',
              name,
              version,
              purl: `pkg:golang/${name}@${version}`,
              scope: 'required',
              sourceFile: 'go.mod',
            });
          }
        }
      }
    } catch {
      // ignore
    }
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: { type: 'application', name: appName, version: appVersion },
    },
    components,
  };
}

const RESTRICTED_LICENSES = /\b(?:AGPL|GPL|LGPL|SSPL|BSL)(?:-[0-9.]+(?:-only|-or-later)?)?\b/i;

/**
 * Audits SBOM components (and root package.json license when lockfile is absent) for copyleft/restricted SPDX licenses.
 */
export function scanLicenses(targetDir: string): Finding[] {
  const sbom = generateCycloneDxSbom(targetDir);
  const findings: Finding[] = [];

  const missingByFile = new Map<string, number>();
  for (const comp of sbom.components) {
    const lic = comp.licenses?.[0]?.license.id;
    const srcFile = comp.sourceFile ?? 'package-lock.json';
    if (!lic) {
      missingByFile.set(srcFile, (missingByFile.get(srcFile) ?? 0) + 1);
    } else if (RESTRICTED_LICENSES.test(lic)) {
      const isLgpl = /\bLGPL\b/i.test(lic) && !/\b(?:A?GPL)\b/i.test(lic.replace(/\bLGPL[^\s]*/gi, ''));
      findings.push({
        ruleId: 'FS-LIC-001',
        pack: 'infra-manifests',
        severity: isLgpl ? 'low' : 'medium',
        title: `Restricted copyleft license (${lic}) in ${comp.name}`,
        message: `Dependency ${comp.name}@${comp.version} uses ${lic}, which may impose copyleft obligations.`,
        file: srcFile,
        line: 1,
        cwe: 'CWE-1104',
        remediation: 'Review license compatibility with legal/compliance or replace with a permissive dependency (MIT/Apache-2.0).',
      });
    } else if (/^SEE LICENSE IN\b/i.test(lic)) {
      findings.push({
        ruleId: 'FS-LIC-002',
        pack: 'infra-manifests',
        severity: 'low',
        title: `Custom license reference (${lic}) in ${comp.name}`,
        message: `Dependency ${comp.name}@${comp.version} uses a non-standard license reference.`,
        file: srcFile,
        line: 1,
        remediation: 'Inspect the referenced LICENSE file manually.',
      });
    }
  }

  for (const [file, count] of missingByFile.entries()) {
    findings.push({
      ruleId: 'FS-LIC-003',
      pack: 'infra-manifests',
      severity: 'info',
      title: `${count} dependencies lack a declared SPDX license`,
      message: `${count} SBOM component(s) in ${file} do not declare a license field.`,
      file,
      line: 1,
      remediation: 'Verify license terms for dependencies missing SPDX metadata.',
    });
  }

  const pkgPath = join(targetDir, 'package.json');
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as Record<string, unknown>;
      const rootLic = typeof pkg['license'] === 'string' ? pkg['license'] : '';
      if (rootLic && RESTRICTED_LICENSES.test(rootLic)) {
        findings.push({
          ruleId: 'FS-LIC-001',
          pack: 'infra-manifests',
          severity: 'medium',
          title: `Restricted copyleft license (${rootLic}) in package.json`,
          message: `Project declares license "${rootLic}".`,
          file: 'package.json',
          line: 1,
          cwe: 'CWE-1104',
          remediation: 'Confirm license choice aligns with distribution policy.',
        });
      }
    } catch {
      // ignore
    }
  }

  return findings;
}
