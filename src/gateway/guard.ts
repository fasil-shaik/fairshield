import type {
  AgentPolicy,
  FairShieldConfig,
  GuardVerdict,
  ToolCallRequest,
  ToolResponseCheck,
} from '../core/types.js';
import { createHash, randomUUID } from 'node:crypto';
import { dirname, join } from 'node:path';
import { analyzeResponseInjectionWithAi, type AiTriageOptions } from '../scanner/ai-triage.js';
import { sendWebhookAlert } from './alerts.js';
import { HashChainedAuditLog } from './audit-log.js';
import {
  detectDangerousCommand,
  detectDataExfiltration,
  detectPathTraversal,
  detectSSRFAsync,
  type SsrfOptions,
  detectPromptInjectionInPayload,
  detectSSRF,
  redactSecretsInPayload,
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
  private readonly limiter: FairUsageLimiter;
  private readonly authFailureWindowMs: number;
  private readonly maxAuthFailuresPerAddress: number;
  private readonly maxAuthFailuresPerWindow: number;
  private readonly authFailureBuckets = new Map<string, AuthFailureBucket>();
  private authFailureWindowStartMs = Date.now();
  private authFailureWindowCount = 0;
  private authFailuresDropped = 0;
  private readonly auditLog: HashChainedAuditLog;
  private readonly pendingApprovals = new Map<
    string,
    { bindingHash: string; expiresAtMs: number; agentId: string; tool: string; args: unknown }
  >();
  private readonly approvedIds = new Map<string, { bindingHash: string; expiresAtMs: number }>();
  private readonly agentWindowSpend = new Map<string, { windowStartMs: number; spend: number; denies: number }>();

  constructor(
    private readonly config: FairShieldConfig,
    options: GuardOptions = {},
  ) {
    this.auditLog = new HashChainedAuditLog(config.gateway.auditLogPath);
    this.limiter = new FairUsageLimiter(join(dirname(config.gateway.auditLogPath), 'rate-limit-state.json'));
    this.authFailureWindowMs = options.authFailureWindowMs ?? 60_000;
    this.maxAuthFailuresPerAddress = options.maxAuthFailuresPerAddress ?? 20;
    this.maxAuthFailuresPerWindow = options.maxAuthFailuresPerWindow ?? 200;
  }

  private findAgentPolicy(agentId: string): AgentPolicy | undefined {
    return this.config.gateway.agents.find((a) => a.agentId === agentId);
  }

  /**
   * Synchronous evaluation. DNS is not resolved here, so the SSRF check only
   * sees IP forms and local hostnames. Use evaluateRequestAsync where the
   * caller can await: the HTTP gateway and `fairshield check-call` both do.
   */
  evaluateRequest(req: ToolCallRequest): GuardVerdict {
    return this.evaluateRequestInternal(req, true, undefined);
  }

  /** Evaluation with DNS resolution for SSRF hostnames. */
  async evaluateRequestAsync(req: ToolCallRequest, ssrfOptions: SsrfOptions = {}): Promise<GuardVerdict> {
    const ssrfHit = this.config.gateway.blockSSRF ? await detectSSRFAsync(req.args, ssrfOptions) : null;
    return this.evaluateRequestInternal(req, true, ssrfHit);
  }

  /**
   * @param precomputedSsrf `undefined` runs the literal-only SSRF check here;
   * `null` means a full DNS-aware check already ran and found nothing.
   */
  private evaluateRequestInternal(
    req: ToolCallRequest,
    recordAudit: boolean,
    precomputedSsrf: string | null | undefined,
    chargeQuota = true,
  ): GuardVerdict {
    const finish = (verdict: GuardVerdict): GuardVerdict =>
      recordAudit ? this.finishRequest(req, verdict) : verdict;
    const gw = this.config.gateway;
    const agentPolicy = this.findAgentPolicy(req.agentId);

    // 0. Fail closed: unknown agents are denied unless explicitly allowed.
    if (!agentPolicy && gw.allowUnknownAgents !== true) {
      return finish({
        decision: 'deny',
        allowed: false,
        reasons: [`Unknown agent "${req.agentId}": register it with "fairshield agent add ${req.agentId}"`],
        ruleHits: ['FS-GW-UNKNOWN-AGENT'],
      });
    }
    if (req.cost !== undefined && (!Number.isFinite(req.cost) || req.cost < 0)) {
      return finish({
        decision: 'deny',
        allowed: false,
        reasons: ['Invalid cost: must be a finite number >= 0'],
        ruleHits: ['FS-GW-INVALID-COST'],
      });
    }

    // 1. Tool allow/deny list check
    if (agentPolicy?.deniedTools?.includes(req.tool)) {
      return finish({
        decision: 'deny',
        allowed: false,
        reasons: [`Tool "${req.tool}" is explicitly denied for agent "${req.agentId}"`],
        ruleHits: ['FS-GW-TOOL-DENIED'],
      });
    }
    if (agentPolicy?.allowedTools && !agentPolicy.allowedTools.includes(req.tool)) {
      return finish({
        decision: 'deny',
        allowed: false,
        reasons: [`Tool "${req.tool}" is not in allowedTools for agent "${req.agentId}"`],
        ruleHits: ['FS-GW-TOOL-NOT-ALLOWED'],
      });
    }

    // 2. Fair-usage rate & budget check
    // Peek only: a call that is about to be denied must not be charged.
    const quota = this.limiter.peek(
      req.agentId,
      agentPolicy?.rateLimit ?? gw.rateLimit,
      req.cost ?? 1,
    );
    if (!quota.allowed) {
      return finish({
        decision: 'rate_limit',
        allowed: false,
        reasons: [quota.reason ?? 'Fair-usage quota exceeded'],
        ruleHits: ['FS-GW-RATE-LIMIT'],
        remainingQuota: quota.remainingRequests,
      });
    }

    // 3. Anti-exploitation checks
    if (gw.blockPathTraversal) {
      const hit = detectPathTraversal(req.args, gw.allowedRoots);
      if (hit) {
        return finish({
          decision: 'deny',
          allowed: false,
          reasons: [hit],
          ruleHits: ['FS-GW-PATH-TRAVERSAL'],
          remainingQuota: quota.remainingRequests,
        });
      }
    }

    if (gw.blockDangerousCommands) {
      const hit = detectDangerousCommand(req.args);
      if (hit) {
        return finish({
          decision: 'deny',
          allowed: false,
          reasons: [hit],
          ruleHits: ['FS-GW-DANGEROUS-CMD'],
          remainingQuota: quota.remainingRequests,
        });
      }
    }

    if (gw.blockSSRF) {
      const hit = precomputedSsrf === undefined ? detectSSRF(req.args) : precomputedSsrf;
      if (hit) {
        return finish({
          decision: 'deny',
          allowed: false,
          reasons: [hit],
          ruleHits: ['FS-GW-SSRF'],
          remainingQuota: quota.remainingRequests,
        });
      }
    }

    const exfilHit = detectDataExfiltration(req.args);
    if (exfilHit) {
      return finish({
        decision: 'deny',
        allowed: false,
        reasons: [exfilHit],
        ruleHits: ['FS-GW-EXFIL'],
        remainingQuota: quota.remainingRequests,
      });
    }

    const approvalTools = agentPolicy?.requireApprovalTools ?? gw.requireApprovalTools ?? [];
    if (approvalTools.includes(req.tool)) {
      const now = Date.now();
      const canonicalize = (v: unknown): unknown => {
        if (Array.isArray(v)) return v.map(canonicalize);
        if (v && typeof v === 'object') {
          const out: Record<string, unknown> = {};
          for (const k of Object.keys(v as Record<string, unknown>).sort()) {
            out[k] = canonicalize((v as Record<string, unknown>)[k]);
          }
          return out;
        }
        return v;
      };
      const bindingHash = createHash('sha256')
        .update(JSON.stringify({ agentId: req.agentId, tool: req.tool, args: canonicalize(req.args) }))
        .digest('hex');
      const approved = req.approvalId ? this.approvedIds.get(req.approvalId) : undefined;
      if (approved && approved.bindingHash === bindingHash && approved.expiresAtMs > now) {
        this.approvedIds.delete(req.approvalId!);
      } else {
        if (req.approvalId && approved && approved.expiresAtMs <= now) {
          this.approvedIds.delete(req.approvalId);
        }
        const ttlMs = (gw as { approvalTtlMs?: number }).approvalTtlMs ?? 300_000;
        const approvalId = randomUUID();
        for (const [k, v] of this.pendingApprovals.entries()) {
          if (v.expiresAtMs <= now) this.pendingApprovals.delete(k);
        }
        for (const [k, v] of this.approvedIds.entries()) {
          if (v.expiresAtMs <= now) this.approvedIds.delete(k);
        }
        while (this.approvedIds.size >= 1000) {
          const oldest = this.approvedIds.keys().next().value;
          if (!oldest) break;
          this.approvedIds.delete(oldest);
        }
        while (this.pendingApprovals.size >= 1000) {
          const oldest = this.pendingApprovals.keys().next().value;
          if (!oldest) break;
          this.pendingApprovals.delete(oldest);
        }
        const redactedArgs = redactSecretsInPayload(req.args).redacted;
        this.pendingApprovals.set(approvalId, {
          bindingHash,
          expiresAtMs: now + ttlMs,
          agentId: req.agentId,
          tool: req.tool,
          args: redactedArgs,
        });
        return finish({
          decision: 'require_approval',
          allowed: false,
          approvalId,
          reasons: [`Tool "${req.tool}" requires human approval before execution`],
          ruleHits: ['FS-GW-HUMAN-APPROVAL'],
          remainingQuota: quota.remainingRequests,
        });
      }
    }

    // 4. The call will run, so charge it now. Denied calls never reach this.
    // Semantic evaluation defers charging until it has also allowed the call,
    // so a semantic deny neither consumes quota nor writes a second entry.
    if (!chargeQuota) {
      if (gw.redactSecrets) {
        const { redacted, hit } = redactSecretsInPayload(req.args);
        if (hit) {
          return finish({
            decision: 'redact',
            allowed: true,
            reasons: ['Secret pattern redacted from tool arguments'],
            ruleHits: ['FS-GW-SECRET-REDACTED'],
            redactedPayload: redacted,
            remainingQuota: quota.remainingRequests,
          });
        }
      }
      return finish({
        decision: 'allow',
        allowed: true,
        reasons: [],
        ruleHits: [],
        redactedPayload: req.args,
        remainingQuota: quota.remainingRequests,
      });
    }
    const charged = this.limiter.consume(req.agentId, agentPolicy?.rateLimit ?? gw.rateLimit, req.cost ?? 1);
    if (!charged.allowed) {
      return finish({
        decision: 'rate_limit',
        allowed: false,
        reasons: [charged.reason ?? 'Fair-usage quota exceeded'],
        ruleHits: ['FS-GW-RATE-LIMIT'],
        remainingQuota: charged.remainingRequests,
      });
    }

    // 5. Secret redaction in request args
    if (gw.redactSecrets) {
      const { redacted, hit } = redactSecretsInPayload(req.args);
      if (hit) {
        return finish({
          decision: 'redact',
          allowed: true,
          reasons: ['Secret pattern redacted from tool arguments'],
          ruleHits: ['FS-GW-SECRET-REDACTED'],
          redactedPayload: redacted,
          remainingQuota: charged.remainingRequests,
        });
      }
    }

    return finish({
      decision: 'allow',
      allowed: true,
      reasons: [],
      ruleHits: [],
      redactedPayload: req.args,
      remainingQuota: charged.remainingRequests,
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
    // Evaluate without recording, then write exactly one audit entry for the
    // call: the semantic verdict is part of the same call, not a second one.
    const ssrfHit = this.config.gateway.blockSSRF ? await detectSSRFAsync(req.args) : null;
    // No audit entry and no quota charge yet: both happen exactly once, after
    // the semantic verdict is known.
    const base = this.evaluateRequestInternal(req, false, ssrfHit, false);
    if (!base.allowed) {
      return this.finishRequest(req, base);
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
    const policy = this.findAgentPolicy(req.agentId)?.rateLimit ?? this.config.gateway.rateLimit;
    const charged = this.limiter.consume(req.agentId, policy, req.cost ?? 1);
    if (!charged.allowed) {
      return this.finishRequest(req, {
        decision: 'rate_limit',
        allowed: false,
        reasons: [charged.reason ?? 'Fair-usage quota exceeded'],
        ruleHits: ['FS-GW-RATE-LIMIT'],
        remainingQuota: charged.remainingRequests,
      });
    }
    return this.finishRequest(req, { ...base, remainingQuota: charged.remainingRequests });
  }

  evaluateResponse(check: ToolResponseCheck): GuardVerdict {
    const gw = this.config.gateway;
    if (!this.findAgentPolicy(check.agentId) && gw.allowUnknownAgents !== true) {
      const verdict: GuardVerdict = {
        decision: 'deny',
        allowed: false,
        reasons: [`Unknown agent "${check.agentId}"`],
        ruleHits: ['FS-GW-UNKNOWN-AGENT'],
      };
      this.auditLog.record({ agentId: check.agentId, tool: check.tool, phase: 'response', decision: 'deny', reasons: verdict.reasons });
      return verdict;
    }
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
   * Deterministic response check followed by opt-in AI prompt-injection advisory scan.
   * Never overrides a deterministic deny; can only escalate an allowed response.
   */
  async evaluateResponseWithAiCheck(
    check: ToolResponseCheck,
    aiOptions: AiTriageOptions = {},
  ): Promise<GuardVerdict> {
    const base = this.evaluateResponse(check);
    if (!base.allowed) return base;
    const ai = await analyzeResponseInjectionWithAi(check.tool, base.redactedPayload ?? check.response, aiOptions);
    if (ai.suspicious) {
      const escalated: GuardVerdict = {
        decision: 'deny',
        allowed: false,
        reasons: [...base.reasons, `AI response injection check: ${ai.reason}`],
        ruleHits: [...base.ruleHits, 'FS-GW-AI-PROMPT-INJECTION'],
      };
      this.auditLog.record({
        agentId: check.agentId,
        tool: check.tool,
        phase: 'response',
        decision: escalated.decision,
        reasons: escalated.reasons,
      });
      return escalated;
    }
    return base;
  }

  /**
   * Records an unauthenticated or rejected auth attempt in the hash-chained audit log.
   */
  /**
   * Records a rejected auth attempt in the hash-chained audit log.
   *
   * Unauthenticated traffic is attacker-controlled, so it is capped: past the
   * per-address or per-window limit the entry is dropped instead of written.
   * Returns whether the attempt was written.
   */
  recordAuthFailure(endpoint: string, reason = 'Unauthorized: valid Bearer token required', remoteAddress = 'unknown'): boolean {
    const now = Date.now();
    if (now - this.authFailureWindowStartMs >= this.authFailureWindowMs) {
      this.authFailureWindowStartMs = now;
      this.authFailureWindowCount = 0;
      this.authFailureBuckets.clear();
    }
    const existing = this.authFailureBuckets.get(remoteAddress);
    const bucket: AuthFailureBucket =
      existing && now - existing.windowStartMs < this.authFailureWindowMs ? existing : { windowStartMs: now, count: 0 };
    if (bucket.count >= this.maxAuthFailuresPerAddress || this.authFailureWindowCount >= this.maxAuthFailuresPerWindow) {
      this.authFailuresDropped++;
      return false;
    }
    bucket.count += 1;
    this.authFailureBuckets.set(remoteAddress, bucket);
    this.authFailureWindowCount += 1;

    this.auditLog.record({
      agentId: 'unauthenticated',
      // path only: a query string is attacker-controlled text, not a tool name
      tool: (endpoint.split('?')[0] ?? '/').slice(0, 200) || '/',
      phase: 'request',
      decision: 'deny',
      reasons: [reason],
    });
    return true;
  }

  /** How many unauthenticated requests were refused a log entry because of the cap. */
  getDroppedAuthFailureCount(): number {
    return this.authFailuresDropped;
  }

  listPendingApprovals(): Array<{ approvalId: string; agentId: string; tool: string; args: unknown; expiresAt: string }> {
    const now = Date.now();
    const out: Array<{ approvalId: string; agentId: string; tool: string; args: unknown; expiresAt: string }> = [];
    for (const [id, entry] of this.pendingApprovals.entries()) {
      if (entry.expiresAtMs <= now) {
        this.pendingApprovals.delete(id);
      } else {
        out.push({
          approvalId: id,
          agentId: entry.agentId,
          tool: entry.tool,
          args: entry.args,
          expiresAt: new Date(entry.expiresAtMs).toISOString(),
        });
      }
    }
    return out;
  }

  approvePendingRequest(approvalId: string): boolean {
    const entry = this.pendingApprovals.get(approvalId);
    if (!entry) return false;
    this.pendingApprovals.delete(approvalId);
    const now = Date.now();
    if (entry.expiresAtMs <= now) return false;
    for (const [k, v] of this.approvedIds.entries()) {
      if (v.expiresAtMs <= now) this.approvedIds.delete(k);
    }
    while (this.approvedIds.size >= 1000) {
      const oldest = this.approvedIds.keys().next().value;
      if (!oldest) break;
      this.approvedIds.delete(oldest);
    }
    this.approvedIds.set(approvalId, { bindingHash: entry.bindingHash, expiresAtMs: entry.expiresAtMs });
    return true;
  }

  denyPendingRequest(approvalId: string): boolean {
    return this.pendingApprovals.delete(approvalId);
  }

  private finishRequest(req: ToolCallRequest, verdict: GuardVerdict): GuardVerdict {
    this.auditLog.record({
      agentId: req.agentId,
      tool: req.tool,
      phase: 'request',
      decision: verdict.decision,
      reasons: verdict.reasons,
    });
    const webhookUrl = this.config.gateway.alertWebhookUrl;
    if (webhookUrl) {
      const agentPolicy = this.findAgentPolicy(req.agentId);
      const policy = agentPolicy?.rateLimit ?? this.config.gateway.rateLimit;
      const maxBudget = policy.maxBudgetPerWindow;
      const now = Date.now();
      const prev = this.agentWindowSpend.get(req.agentId);
      const state =
        prev && now - prev.windowStartMs < policy.windowMs
          ? prev
          : { windowStartMs: now, spend: 0, denies: 0 };
      if (verdict.allowed) {
        state.spend += req.cost ?? 1;
      } else if (verdict.decision === 'deny') {
        state.denies += 1;
      }
      this.agentWindowSpend.set(req.agentId, state);

      const costSpike =
        typeof req.cost === 'number' && maxBudget && (req.cost >= maxBudget * 0.5 || state.spend >= maxBudget * 0.8);
      const behaviorAnomaly = verdict.decision === 'deny' && state.denies >= 3;
      if (verdict.decision === 'deny' || verdict.decision === 'require_approval' || costSpike) {
        const title = behaviorAnomaly
          ? `BEHAVIOR ANOMALY — agent "${req.agentId}" (${state.denies} denials in window)`
          : costSpike
            ? `COST ANOMALY — agent "${req.agentId}" tool "${req.tool}" (spend=${state.spend}/${maxBudget})`
            : `${verdict.decision.toUpperCase()} — agent "${req.agentId}" tool "${req.tool}"`;
        void sendWebhookAlert(webhookUrl, {
          source: 'gateway',
          title,
          summary: verdict.reasons.join('; ') || `High cost/anomaly (${state.spend}/${maxBudget})`,
        });
      }
    }
    return verdict;
  }
}
