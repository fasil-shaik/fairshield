import type { Finding, RulePackId, ScanResult, Severity } from '../core/types.js';

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function fromSarifLevel(level?: string): Severity {
  if (level === 'error') return 'high';
  if (level === 'warning') return 'medium';
  if (level === 'note') return 'low';
  return 'info';
}

export function parseSarifToScanResult(sarif: Record<string, unknown>, sourceLabel = 'sarif-import'): ScanResult {
  const runs = Array.isArray(sarif['runs']) ? (sarif['runs'] as Array<Record<string, unknown>>) : [];
  const firstRun = runs[0] ?? {};
  const tool = (firstRun['tool'] as Record<string, unknown> | undefined) ?? {};
  const driver = (tool['driver'] as Record<string, unknown> | undefined) ?? {};
  const rulesArr = Array.isArray(driver['rules']) ? (driver['rules'] as Array<Record<string, unknown>>) : [];

  const ruleMap = new Map<string, { name: string; help: string; tags: string[] }>();
  for (const r of rulesArr) {
    const id = typeof r['id'] === 'string' ? r['id'] : 'UNKNOWN';
    const shortDesc = r['shortDescription'] as Record<string, unknown> | undefined;
    const helpObj = r['help'] as Record<string, unknown> | undefined;
    const props = r['properties'] as Record<string, unknown> | undefined;
    ruleMap.set(id, {
      name: (typeof shortDesc?.['text'] === 'string' ? shortDesc['text'] : undefined) ?? (typeof r['name'] === 'string' ? r['name'] : id),
      help: typeof helpObj?.['text'] === 'string' ? helpObj['text'] : 'Review and remediate finding.',
      tags: Array.isArray(props?.['tags']) ? (props['tags'] as string[]) : [],
    });
  }

  const resultsArr = Array.isArray(firstRun['results']) ? (firstRun['results'] as Array<Record<string, unknown>>) : [];
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const files = new Set<string>();
  const findings: Finding[] = [];

  for (const item of resultsArr) {
    const ruleId = typeof item['ruleId'] === 'string' ? item['ruleId'] : 'SARIF-RULE';
    const itemProps = item['properties'] as Record<string, unknown> | undefined;
    const rawSev = itemProps?.['severity'];
    const severity: Severity =
      rawSev === 'critical' || rawSev === 'high' || rawSev === 'medium' || rawSev === 'low' || rawSev === 'info'
        ? rawSev
        : fromSarifLevel(typeof item['level'] === 'string' ? item['level'] : undefined);
    counts[severity]++;
    const msgObj = item['message'] as Record<string, unknown> | undefined;
    const message = typeof msgObj?.['text'] === 'string' ? msgObj['text'] : '';
    const locs = Array.isArray(item['locations']) ? (item['locations'] as Array<Record<string, unknown>>) : [];
    const phys = (locs[0]?.['physicalLocation'] as Record<string, unknown> | undefined) ?? {};
    const art = (phys['artifactLocation'] as Record<string, unknown> | undefined) ?? {};
    const region = (phys['region'] as Record<string, unknown> | undefined) ?? {};
    const file = typeof art['uri'] === 'string' ? art['uri'] : 'unknown';
    const line = typeof region['startLine'] === 'number' ? region['startLine'] : 1;
    files.add(file);

    const meta = ruleMap.get(ruleId);
    const packTag = meta?.tags.find((t): t is RulePackId =>
      t === 'secrets' || t === 'code-injection' || t === 'infra-manifests' || t === 'ai-mcp',
    );
    findings.push({
      ruleId,
      pack: packTag ?? 'custom',
      severity,
      title: meta?.name ?? ruleId,
      message,
      file,
      line,
      remediation: meta?.help ?? 'Review and remediate finding.',
    });
  }

  return {
    rootDir: sourceLabel,
    timestamp: new Date().toISOString(),
    findings,
    summary: {
      totalFilesScanned: files.size,
      skippedFiles: 0,
      durationMs: 0,
      countsBySeverity: counts,
    },
  };
}

export function formatSarif(result: ScanResult): string {
  const rulesMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      help: { text: string };
      properties: { tags: string[] };
    }
  >();

  for (const f of result.findings) {
    if (!rulesMap.has(f.ruleId)) {
      const tags = [f.pack, f.cwe, f.owasp].filter((t): t is string => Boolean(t));
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        help: { text: f.remediation },
        properties: { tags },
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'FairShield',
            version: '0.1.0',
            informationUri: 'https://github.com/fasil-shaik/fairshield',
            rules: Array.from(rulesMap.values()),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          properties: { severity: f.severity },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.file.replace(/\\/g, '/'),
                },
                region: {
                  startLine: f.line,
                  ...(f.column ? { startColumn: f.column } : {}),
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
