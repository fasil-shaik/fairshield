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
} from './detectors.js';
import { FairUsageLimiter } from './rate-limiter.js';

export class FairShieldGuard {
  private readonly limiter = new FairUsageLimiter();
  private readonly auditLog: HashChainedAuditLog;

  constructor(private readonly config: FairShieldConfig) {
    this.auditLog = new HashChainedAuditLog(config.gateway.auditLogPath);
  }

  private findAgentPolicy(agentId: string): AgentPolicy | undefined {
    return this.config.gateway.agents.find((a) => a.agentId === agentId);
  }

  evaluateRequest(req: ToolCallRequest): GuardVerdict {
    const gw = this.config.gateway;
    const agentPolicy = this.findAgentPolicy(req.agentId);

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

    // 2. Fair-usage rate & budget check
    const quota = this.limiter.consume(
      req.agentId,
      agentPolicy?.rateLimit ?? gw.rateLimit,
      req.cost ?? 1,
    );
    if (!quota.allowed) {
      return this.finishRequest(req, {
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
        return this.finishRequest(req, {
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
        return this.finishRequest(req, {
          decision: 'deny',
          allowed: false,
          reasons: [hit],
          ruleHits: ['FS-GW-DANGEROUS-CMD'],
          remainingQuota: quota.remainingRequests,
        });
      }
    }

    if (gw.blockSSRF) {
      const hit = detectSSRF(req.args);
      if (hit) {
        return this.finishRequest(req, {
          decision: 'deny',
          allowed: false,
          reasons: [hit],
          ruleHits: ['FS-GW-SSRF'],
          remainingQuota: quota.remainingRequests,
        });
      }
    }

    // 4. Secret redaction in request args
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
    const base = this.evaluateRequest(req);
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
   */
  recordAuthFailure(endpoint: string, reason = 'Unauthorized: valid Bearer token required'): void {
    this.auditLog.record({
      agentId: 'unauthenticated',
      tool: endpoint,
      phase: 'request',
      decision: 'deny',
      reasons: [reason],
    });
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
