import type {
  AgentPolicy,
  FairShieldConfig,
  GuardVerdict,
  ToolCallRequest,
  ToolResponseCheck,
} from '../core/types.js';
import { HashChainedAuditLog } from './audit-log.js';
import {
  detectDangerousCommand,
  detectPathTraversal,
  detectPromptInjectionInPayload,
  detectSSRF,
  redactSecretsInPayload,
  scanSsrfLiterals,
  type SsrfOptions,
} from './detectors.js';
import { FairUsageLimiter } from './rate-limiter.js';

export interface GuardOptions {
  /** Window used to cap audit entries written for unauthenticated requests. */
  readonly authFailureWindowMs?: number;
  /** Maximum audit entries written per client address per window. */
  readonly maxAuthFailuresPerAddress?: number;
  /** Maximum audit entries written for unauthenticated requests per window, across all addresses. */
  readonly maxAuthFailuresPerWindow?: number;
}

interface AuthFailureBucket {
  windowStartMs: number;
  count: number;
}

export class FairShieldGuard {
  private readonly limiter = new FairUsageLimiter();
  private readonly auditLog: HashChainedAuditLog;
  private readonly authFailureWindowMs: number;
  private readonly maxAuthFailuresPerAddress: number;
  private readonly maxAuthFailuresPerWindow: number;
  private readonly authFailureBuckets = new Map<string, AuthFailureBucket>();
  private authFailureWindowStartMs = Date.now();
  private authFailureWindowCount = 0;
  private authFailuresDropped = 0;

  constructor(
    private readonly config: FairShieldConfig,
    options: GuardOptions = {},
  ) {
    this.auditLog = new HashChainedAuditLog(config.gateway.auditLogPath);
    this.authFailureWindowMs = options.authFailureWindowMs ?? 60_000;
    this.maxAuthFailuresPerAddress = options.maxAuthFailuresPerAddress ?? 20;
    this.maxAuthFailuresPerWindow = options.maxAuthFailuresPerWindow ?? 200;
  }

  private findAgentPolicy(agentId: string): AgentPolicy | undefined {
    return this.config.gateway.agents.find((a) => a.agentId === agentId);
  }

  /**
   * Synchronous evaluation. DNS is not resolved here, so an SSRF check can only
   * see IP literals and local hostnames. Prefer `evaluateRequestAsync` where the
   * caller can await: the HTTP gateway and `fairshield check-call` both do.
   */
  evaluateRequest(req: ToolCallRequest): GuardVerdict {
    return this.decide(req, undefined);
  }

  /** Evaluation with DNS resolution for SSRF hostnames. */
  async evaluateRequestAsync(req: ToolCallRequest, ssrfOptions: SsrfOptions = {}): Promise<GuardVerdict> {
    const ssrfHit = this.config.gateway.blockSSRF ? await detectSSRF(req.args, ssrfOptions) : null;
    return this.decide(req, ssrfHit);
  }

  /**
   * @param precomputedSsrf `undefined` runs the literal-only SSRF check here,
   * `null` means a full check already ran and found nothing.
   */
  private decide(req: ToolCallRequest, precomputedSsrf: string | null | undefined): GuardVerdict {
    const gw = this.config.gateway;
    const agentPolicy = this.findAgentPolicy(req.agentId);
    const quotaPolicy = agentPolicy?.rateLimit ?? gw.rateLimit;
    const cost = req.cost ?? 1;

    // 1. Tool allow/deny list check
    if (agentPolicy?.deniedTools?.includes(req.tool)) {
      return this.finishRequest(req, {
        decision: 'deny',
        allowed: false,
        reasons: [`Tool "${req.tool}" is explicitly denied for agent "${req.agentId}"`],
        ruleHits: ['FS-GW-TOOL-DENIED'],
      });
    }
    if (agentPolicy?.allowedTools && !agentPolicy.allowedTools.includes(req.tool)) {
      return this.finishRequest(req, {
        decision: 'deny',
        allowed: false,
        reasons: [`Tool "${req.tool}" is not in allowedTools for agent "${req.agentId}"`],
        ruleHits: ['FS-GW-TOOL-NOT-ALLOWED'],
      });
    }

    // 2. Fair-usage check without charging: a denied call must not burn quota.
    const peek = this.limiter.peek(req.agentId, quotaPolicy, cost);
    if (!peek.allowed) {
      return this.finishRequest(req, {
        decision: 'rate_limit',
        allowed: false,
        reasons: [peek.reason ?? 'Fair-usage quota exceeded'],
        ruleHits: ['FS-GW-RATE-LIMIT'],
        remainingQuota: peek.remainingRequests,
      });
    }

    // 3. Anti-exploitation checks
    if (gw.blockPathTraversal) {
      const hit = detectPathTraversal(req.args, gw.allowedRoots);
      if (hit) {
        return this.finishRequest(req, {
          decision: 'deny',
          allowed: false,
          reasons: [hit],
          ruleHits: ['FS-GW-PATH-TRAVERSAL'],
          remainingQuota: peek.remainingRequests,
        });
      }
    }

    if (gw.blockDangerousCommands) {
      const hit = detectDangerousCommand(req.args);
      if (hit) {
        return this.finishRequest(req, {
          decision: 'deny',
          allowed: false,
          reasons: [hit],
          ruleHits: ['FS-GW-DANGEROUS-CMD'],
          remainingQuota: peek.remainingRequests,
        });
      }
    }

    if (gw.blockSSRF) {
      const hit = precomputedSsrf === undefined ? scanSsrfLiterals(req.args).hit : precomputedSsrf;
      if (hit) {
        return this.finishRequest(req, {
          decision: 'deny',
          allowed: false,
          reasons: [hit],
          ruleHits: ['FS-GW-SSRF'],
          remainingQuota: peek.remainingRequests,
        });
      }
    }

    // 4. The call will run, so charge it now.
    const quota = this.limiter.consume(req.agentId, quotaPolicy, cost);
    if (!quota.allowed) {
      return this.finishRequest(req, {
        decision: 'rate_limit',
        allowed: false,
        reasons: [quota.reason ?? 'Fair-usage quota exceeded'],
        ruleHits: ['FS-GW-RATE-LIMIT'],
        remainingQuota: quota.remainingRequests,
      });
    }

    // 5. Secret redaction in request args
    if (gw.redactSecrets) {
      const { redacted, hit } = redactSecretsInPayload(req.args);
      if (hit) {
        return this.finishRequest(req, {
          decision: 'redact',
          allowed: true,
          reasons: ['Secret pattern redacted from tool arguments'],
          ruleHits: ['FS-GW-SECRET-REDACTED'],
          redactedPayload: redacted,
          remainingQuota: quota.remainingRequests,
        });
      }
    }

    return this.finishRequest(req, {
      decision: 'allow',
      allowed: true,
      reasons: [],
      ruleHits: [],
      redactedPayload: req.args,
      remainingQuota: quota.remainingRequests,
    });
  }

  /**
   * Runs deterministic rules first, then an optional semantic/AI check.
   * Guardrail: semantic evaluation can ONLY escalate an allowed call to deny; it can never override a deterministic deny.
   */
  async evaluateRequestWithSemanticCheck(
    req: ToolCallRequest,
    semanticEvaluator: (req: ToolCallRequest) => Promise<{ block: boolean; reason?: string }>,
  ): Promise<GuardVerdict> {
    const base = await this.evaluateRequestAsync(req);
    if (!base.allowed) {
      return base;
    }
    const sem = await semanticEvaluator({ ...req, args: (base.redactedPayload as Record<string, unknown>) ?? req.args });
    if (sem.block) {
      return this.finishRequest(req, {
        decision: 'deny',
        allowed: false,
        reasons: [...base.reasons, sem.reason ?? 'Blocked by semantic policy check'],
        ruleHits: [...base.ruleHits, 'FS-GW-SEMANTIC-DENY'],
        ...(base.remainingQuota !== undefined ? { remainingQuota: base.remainingQuota } : {}),
      });
    }
    return base;
  }

  evaluateResponse(check: ToolResponseCheck): GuardVerdict {
    const gw = this.config.gateway;
    let payload = check.response;
    const reasons: string[] = [];
    const ruleHits: string[] = [];
    let modified = false;

    if (gw.redactSecrets) {
      const { redacted, hit } = redactSecretsInPayload(payload);
      if (hit) {
        payload = redacted;
        modified = true;
        reasons.push('Secret pattern redacted from tool response');
        ruleHits.push('FS-GW-SECRET-REDACTED');
      }
    }

    const inj = detectPromptInjectionInPayload(payload);
    if (inj.hit) {
      ruleHits.push('FS-GW-PROMPT-INJECTION');
      if (gw.promptInjectionAction === 'deny') {
        const verdict: GuardVerdict = {
          decision: 'deny',
          allowed: false,
          reasons: [...reasons, 'Prompt-injection payload blocked in tool response'],
          ruleHits,
        };
        this.auditLog.record({
          agentId: check.agentId,
          tool: check.tool,
          phase: 'response',
          decision: verdict.decision,
          reasons: verdict.reasons,
        });
        return verdict;
      }
      if (gw.promptInjectionAction === 'redact') {
        payload = inj.sanitized;
        modified = true;
        reasons.push('Prompt-injection payload redacted from tool response');
      } else {
        reasons.push('Prompt-injection warning flagged in tool response');
      }
    }

    const verdict: GuardVerdict = {
      decision: modified ? 'redact' : 'allow',
      allowed: true,
      reasons,
      ruleHits,
      redactedPayload: payload,
    };
    this.auditLog.record({
      agentId: check.agentId,
      tool: check.tool,
      phase: 'response',
      decision: verdict.decision,
      reasons: verdict.reasons,
    });
    return verdict;
  }

  /**
   * Records an unauthenticated or rejected auth attempt in the hash-chained audit log.
   *
   * Unauthenticated traffic is attacker-controlled, so it is capped: past the
   * per-address or per-window limit the entry is dropped instead of written,
   * and the drop count is exposed via `getDroppedAuthFailureCount()`.
   * Returns whether the attempt was written to the log.
   */
  recordAuthFailure(endpoint: string, remoteAddress = 'unknown'): boolean {
    const now = Date.now();
    if (now - this.authFailureWindowStartMs >= this.authFailureWindowMs) {
      this.authFailureWindowStartMs = now;
      this.authFailureWindowCount = 0;
      this.authFailureBuckets.clear();
    }

    const existing = this.authFailureBuckets.get(remoteAddress);
    const bucket: AuthFailureBucket =
      existing && now - existing.windowStartMs < this.authFailureWindowMs
        ? existing
        : { windowStartMs: now, count: 0 };

    if (bucket.count >= this.maxAuthFailuresPerAddress || this.authFailureWindowCount >= this.maxAuthFailuresPerWindow) {
      this.authFailuresDropped++;
      return false;
    }

    bucket.count += 1;
    this.authFailureBuckets.set(remoteAddress, bucket);
    this.authFailureWindowCount += 1;

    this.auditLog.record({
      agentId: 'unauthenticated',
      tool: (endpoint.split('?')[0] ?? '/').slice(0, 200) || '/',
      phase: 'request',
      decision: 'deny',
      reasons: ['Unauthorized: valid Bearer token required'],
    });
    return true;
  }

  /** How many unauthenticated requests were refused a log entry because of the cap. */
  getDroppedAuthFailureCount(): number {
    return this.authFailuresDropped;
  }

  private finishRequest(req: ToolCallRequest, verdict: GuardVerdict): GuardVerdict {
    this.auditLog.record({
      agentId: req.agentId,
      tool: req.tool,
      phase: 'request',
      decision: verdict.decision,
      reasons: verdict.reasons,
    });
    return verdict;
  }
}
