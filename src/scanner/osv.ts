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

/** Maps a CVSS base score to a FairShield severity. */
export function severityFromCvssScore(score: number): Severity {
  if (!Number.isFinite(score) || score <= 0) return 'info';
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  return 'low';
}

const CVSS_WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  PR_UNCHANGED: { N: 0.85, L: 0.62, H: 0.27 },
  PR_CHANGED: { N: 0.85, L: 0.68, H: 0.5 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

function roundUp(value: number): number {
  const rounded = Math.round(value * 100000) / 100000;
  return Math.ceil(rounded * 10) / 10;
}

/**
 * Computes a CVSS v3.0/v3.1 base score from a vector string.
 * Returns null for v4.0 or malformed vectors, which this tool does not score.
 */
export function cvssV3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//i.test(vector.trim())) return null;
  const metrics = new Map<string, string>();
  for (const part of vector.trim().split('/').slice(1)) {
    const [key, value] = part.split(':');
    if (key && value) metrics.set(key.toUpperCase(), value.toUpperCase());
  }

  const scopeChanged = metrics.get('S') === 'C';
  const av = CVSS_WEIGHTS.AV[metrics.get('AV') as keyof typeof CVSS_WEIGHTS.AV];
  const ac = CVSS_WEIGHTS.AC[metrics.get('AC') as keyof typeof CVSS_WEIGHTS.AC];
  const ui = CVSS_WEIGHTS.UI[metrics.get('UI') as keyof typeof CVSS_WEIGHTS.UI];
  const prTable = scopeChanged ? CVSS_WEIGHTS.PR_CHANGED : CVSS_WEIGHTS.PR_UNCHANGED;
  const pr = prTable[metrics.get('PR') as keyof typeof prTable];
  const c = CVSS_WEIGHTS.CIA[metrics.get('C') as keyof typeof CVSS_WEIGHTS.CIA];
  const i = CVSS_WEIGHTS.CIA[metrics.get('I') as keyof typeof CVSS_WEIGHTS.CIA];
  const a = CVSS_WEIGHTS.CIA[metrics.get('A') as keyof typeof CVSS_WEIGHTS.CIA];

  if ([av, ac, ui, pr, c, i, a].some((v) => v === undefined)) return null;

  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * av! * ac! * pr! * ui!;
  if (impact <= 0) return 0;
  const base = scopeChanged
    ? roundUp(Math.min(1.08 * (impact + exploitability), 10))
    : roundUp(Math.min(impact + exploitability, 10));
  return base;
}

function severityFromLabel(label: string): Severity | null {
  switch (label.trim().toUpperCase()) {
    case 'CRITICAL':
      return 'critical';
    case 'HIGH':
      return 'high';
    case 'MODERATE':
    case 'MEDIUM':
      return 'medium';
    case 'LOW':
      return 'low';
    case 'NONE':
    case 'INFO':
      return 'info';
    default:
      return null;
  }
}

/**
 * Best-available severity for an OSV advisory: CVSS v3 base score first, then
 * an explicit severity label from database_specific/ecosystem_specific, then a
 * conservative medium. A bare `severity` array no longer implies "high".
 */
export function inferSeverity(vuln: Record<string, unknown>): Severity {
  const severityArray = Array.isArray(vuln['severity'])
    ? (vuln['severity'] as Array<Record<string, unknown>>)
    : [];
  let best: Severity | null = null;
  const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const consider = (candidate: Severity | null): void => {
    if (candidate && (!best || rank[candidate] > rank[best])) best = candidate;
  };

  for (const entry of severityArray) {
    const type = String(entry['type'] ?? '');
    const score = entry['score'];
    if (typeof score === 'string') {
      if (/^CVSS:[34]/i.test(score)) {
        const numeric = cvssV3BaseScore(score);
        if (numeric !== null) consider(severityFromCvssScore(numeric));
      } else if (/^\d+(?:\.\d+)?$/.test(score)) {
        consider(severityFromCvssScore(Number(score)));
      }
    } else if (typeof score === 'number') {
      consider(severityFromCvssScore(score));
    } else if (type.toUpperCase() === 'MODERATE' || type.toUpperCase() === 'HIGH') {
      consider(severityFromLabel(type));
    }
  }

  for (const holder of ['database_specific', 'ecosystem_specific']) {
    const block = vuln[holder];
    if (block && typeof block === 'object') {
      const label = (block as Record<string, unknown>)['severity'];
      if (typeof label === 'string') consider(severityFromLabel(label));
    }
  }

  return best ?? 'medium';
}

/**
 * Queries the OSV.dev batch API for known advisories in pinned project dependencies.
 * This is the one scanner path that makes a network call; `scan` only reaches it with `--osv`.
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
