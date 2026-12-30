export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type RulePackId = 'secrets' | 'code-injection' | 'infra-manifests' | 'ai-mcp';

export type TriageVerdict = 'true_positive' | 'likely_false_positive' | 'needs_review';

export interface FindingTriage {
  readonly verdict: TriageVerdict;
  readonly confidence: number;
  readonly reason: string;
  readonly suggestedPatch?: string;
}

export interface Finding {
  readonly ruleId: string;
  readonly pack: RulePackId | 'custom';
  readonly severity: Severity;
  readonly title: string;
  readonly message: string;
  readonly file: string;
  readonly line: number;
  readonly column?: number;
  readonly snippet?: string;
  readonly cwe?: string;
  readonly owasp?: string;
  readonly remediation: string;
  readonly triage?: FindingTriage;
}

export interface ScanSummary {
  readonly totalFilesScanned: number;
  readonly skippedFiles: number;
  readonly durationMs: number;
  readonly countsBySeverity: Record<Severity, number>;
}

export interface ScanResult {
  readonly rootDir: string;
  readonly timestamp: string;
  readonly findings: readonly Finding[];
  readonly summary: ScanSummary;
}

export type Decision = 'allow' | 'deny' | 'redact' | 'rate_limit';

export type PromptInjectionAction = 'deny' | 'redact' | 'warn';

export interface RateLimitPolicy {
  readonly maxRequests: number;
  readonly windowMs: number;
  readonly maxBudgetPerWindow?: number;
}

export interface AgentPolicy {
  readonly agentId: string;
  readonly tokenHashSha256: string;
  readonly allowedTools?: readonly string[];
  readonly deniedTools?: readonly string[];
  readonly rateLimit?: RateLimitPolicy;
}

export interface UpstreamMcpServer {
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export interface FairShieldConfig {
  readonly version: 1;
  readonly scanner: {
    readonly enabledPacks: readonly RulePackId[];
    readonly maxFileSizeBytes: number;
    readonly ignorePatterns: readonly string[];
    readonly failOnSeverity: Severity;
  };
  readonly gateway: {
    readonly port: number;
    readonly host: string;
    readonly allowedRoots: readonly string[];
    readonly blockPathTraversal: boolean;
    readonly blockDangerousCommands: boolean;
    readonly blockSSRF: boolean;
    readonly redactSecrets: boolean;
    readonly promptInjectionAction: PromptInjectionAction;
    readonly rateLimit: RateLimitPolicy;
    readonly agents: readonly AgentPolicy[];
    /** Fail-closed by default: unknown agentIds are denied unless this is explicitly true. */
    readonly allowUnknownAgents?: boolean;
    readonly upstreams: Readonly<Record<string, UpstreamMcpServer>>;
    readonly auditLogPath: string;
  };
}

export interface ToolCallRequest {
  readonly agentId: string;
  readonly tool: string;
  readonly args: Record<string, unknown>;
  readonly cost?: number;
}

export interface ToolResponseCheck {
  readonly agentId: string;
  readonly tool: string;
  readonly response: unknown;
}

export interface GuardVerdict {
  readonly decision: Decision;
  readonly allowed: boolean;
  readonly reasons: readonly string[];
  readonly ruleHits: readonly string[];
  readonly redactedPayload?: unknown;
  readonly remainingQuota?: number;
}

export interface AuditEvent {
  readonly seq: number;
  readonly timestamp: string;
  readonly agentId: string;
  readonly tool: string;
  readonly phase: 'request' | 'response';
  readonly decision: Decision;
  readonly reasons: readonly string[];
  readonly prevHash: string;
  readonly hash: string;
}
