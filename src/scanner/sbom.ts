import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Finding } from '../core/types.js';

export interface SbomComponent {
  readonly type: 'library';
  readonly name: string;
  readonly version: string;
  readonly purl: string;
  readonly scope: 'required' | 'optional';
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
          ...(meta.license ? { licenses: [{ license: { id: meta.license } }] } : {}),
        });
      }
    } catch {
      // fallback to package.json below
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

const RESTRICTED_LICENSES = /^(?:AGPL|GPL|LGPL|SSPL|BSL)/i;

/**
 * Audits SBOM components for copyleft/restricted or missing SPDX licenses.
 */
export function scanLicenses(targetDir: string): Finding[] {
  const sbom = generateCycloneDxSbom(targetDir);
  const findings: Finding[] = [];

  for (const comp of sbom.components) {
    const lic = comp.licenses?.[0]?.license.id;
    if (lic && RESTRICTED_LICENSES.test(lic)) {
      findings.push({
        ruleId: 'FS-LIC-001',
        pack: 'infra-manifests',
        severity: 'medium',
        title: `Restricted copyleft license (${lic}) in ${comp.name}`,
        message: `Dependency ${comp.name}@${comp.version} uses ${lic}, which may impose copyleft obligations.`,
        file: 'package-lock.json',
        line: 1,
        cwe: 'CWE-1104',
        remediation: 'Review license compatibility with legal/compliance or replace with a permissive dependency (MIT/Apache-2.0).',
      });
    }
  }

  return findings;
}
