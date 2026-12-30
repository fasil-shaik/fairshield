import { resolve } from 'node:path';
import { createDefaultConfig } from '../core/config.js';
import type { FairShieldConfig, Finding, ScanResult, Severity } from '../core/types.js';
import { scanAiMcpFile } from './rules/ai-mcp.js';
import { CODE_INJECTION_RULES } from './rules/code-injection.js';
import { CONFIG_FILE_RULES } from './rules/config-files.js';
import { maskCodeComments } from './rules/comments.js';
import { INFRA_REGEX_RULES, scanPackageJson, scanTerraformFile } from './rules/infra-manifests.js';
import { runPolyglotRules } from './rules/polyglot.js';
import { scanRuntimeCves } from './rules/runtime-cve.js';
import { SECRETS_RULES } from './rules/secrets.js';
import { runRegexRules, type RuleAdapter } from './rules/types.js';
import { walkFiles } from './walker.js';

export type { RuleAdapter } from './rules/types.js';

export interface ScanOptions {
  readonly config?: FairShieldConfig;
  readonly adapters?: readonly RuleAdapter[];
}

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

/**
 * Scans a directory using FairShield's tech-agnostic rule packs and optional custom adapters.
 */
export async function scanPath(targetDir: string, options: ScanOptions = {}): Promise<ScanResult> {
  const start = Date.now();
  const rootDir = resolve(targetDir);
  const config = options.config ?? createDefaultConfig(rootDir);
  const enabled = new Set(config.scanner.enabledPacks);

  const { files, skippedCount } = walkFiles(
    rootDir,
    config.scanner.ignorePatterns,
    config.scanner.maxFileSizeBytes,
  );

  const findings: Finding[] = [];
  const tfSharedVars = { ipv4: new Set<string>(), ipv6: new Set<string>() };

  // Pre-collect Terraform variables across all .tf files for cross-file var.<name> resolution
  if (enabled.has('infra-manifests')) {
    for (const file of files) {
      if (/\.tf$/i.test(file.relativePath)) {
        scanTerraformFile(file, tfSharedVars);
      }
    }
  }

  for (const file of files) {
    if (enabled.has('secrets')) {
      findings.push(...runRegexRules(file, SECRETS_RULES));
    }
    if (enabled.has('code-injection')) {
      const commentMasked = maskCodeComments(file.content, file.relativePath);
      const maskedFile = commentMasked === file.content ? file : { ...file, content: commentMasked };
      findings.push(...runRegexRules(maskedFile, CODE_INJECTION_RULES));
      findings.push(...runPolyglotRules(maskedFile));
    }
    if (enabled.has('infra-manifests')) {
      const infraMasked = maskCodeComments(file.content, file.relativePath, { maskHeredocs: true });
      const infraFile = infraMasked === file.content ? file : { ...file, content: infraMasked };
      const infraLines = infraFile.content.split(/\r?\n/);
      findings.push(
        ...runRegexRules(infraFile, INFRA_REGEX_RULES).filter((f) => {
          if (f.ruleId !== 'FS-INF-009') return true;
          const lineText = infraLines[f.line - 1] ?? '';
          if (/^\s*(?:echo|printf)\s+(?:"[^$`"]*"|'[^']*')\s*(?:;.*)?$/i.test(lineText)) return false;
          if (/\.py$/i.test(file.relativePath) && /(["'])[^\n]*?\b(?:chmod|install)\b[^\n]*?\1/.test(lineText)) {
            return false;
          }
          return true;
        }),
      );
      findings.push(...runRegexRules(file, CONFIG_FILE_RULES));
      findings.push(...scanPackageJson(file));
      findings.push(...scanTerraformFile(file, tfSharedVars));
      findings.push(...scanRuntimeCves(file));
    }
    if (enabled.has('ai-mcp')) {
      findings.push(...scanAiMcpFile(file));
    }
    if (options.adapters) {
      for (const adapter of options.adapters) {
        findings.push(...adapter.scanFile(file));
      }
    }
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    return fileDiff !== 0 ? fileDiff : a.line - b.line;
  });

  const countsBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    countsBySeverity[f.severity]++;
  }

  return {
    rootDir,
    timestamp: new Date().toISOString(),
    findings,
    summary: {
      totalFilesScanned: files.length,
      skippedFiles: skippedCount,
      durationMs: Date.now() - start,
      countsBySeverity,
    },
  };
}
