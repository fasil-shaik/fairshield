import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Finding, Severity } from '../core/types.js';

export type FetchFn = (input: string | URL, init?: RequestInit) => Promise<Response>;

interface OsvQueryItem {
  readonly ecosystem: 'npm' | 'PyPI';
  readonly name: string;
  readonly version: string;
  readonly file: string;
}

function cleanVersion(raw: string): string | null {
  const trimmed = raw.trim().replace(/^[\^~>=<=\s]+/, '');
  if (!trimmed || trimmed === '*' || trimmed.toLowerCase() === 'latest' || trimmed.includes(':')) {
    return null;
  }
  const m = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?/.exec(trimmed);
  return m ? m[0] : null;
}

function collectDependencies(targetDir: string): OsvQueryItem[] {
  const items: OsvQueryItem[] = [];
  const pkgPath = join(targetDir, 'package.json');
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      for (const deps of [pkg.dependencies, pkg.devDependencies]) {
        if (!deps) continue;
        for (const [name, rawVer] of Object.entries(deps)) {
          const ver = cleanVersion(rawVer);
          if (ver) items.push({ ecosystem: 'npm', name, version: ver, file: 'package.json' });
        }
      }
    } catch {
      // Ignore malformed package.json
    }
  }
  return items;
}

function inferSeverity(vuln: Record<string, unknown>): Severity {
  const sevArr = Array.isArray(vuln['severity']) ? (vuln['severity'] as Array<Record<string, unknown>>) : [];
  if (sevArr.length > 0) return 'high';
  return 'medium';
}

/**
 * Queries the OSV.dev batch API for known advisories in pinned project dependencies.
 */
export async function queryOsvDependencies(
  targetDir: string,
  fetchFn: FetchFn = fetch,
): Promise<Finding[]> {
  const items = collectDependencies(targetDir);
  if (items.length === 0) return [];

  const body = {
    queries: items.map((i) => ({
      version: i.version,
      package: { name: i.name, ecosystem: i.ecosystem },
    })),
  };

  const res = await fetchFn('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`OSV API returned HTTP ${res.status}`);
  }

  const data = (await res.json()) as { results?: Array<{ vulns?: Array<Record<string, unknown>> }> };
  const findings: Finding[] = [];
  const results = data.results ?? [];

  for (let idx = 0; idx < items.length; idx++) {
    const dep = items[idx]!;
    const vulns = results[idx]?.vulns ?? [];
    for (const v of vulns) {
      const id = String(v['id'] ?? 'OSV-ADVISORY');
      const summary = typeof v['summary'] === 'string' ? v['summary'] : `Known advisory ${id}`;
      findings.push({
        ruleId: `OSV:${id}`,
        pack: 'infra-manifests',
        severity: inferSeverity(v),
        title: `${id} in ${dep.name}@${dep.version}`,
        message: summary,
        file: dep.file,
        line: 1,
        remediation: `Upgrade ${dep.name} to a patched version (see https://osv.dev/vulnerability/${id}).`,
      });
    }
  }

  return findings;
}
