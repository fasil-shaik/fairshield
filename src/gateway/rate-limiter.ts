import type { RateLimitPolicy } from '../core/types.js';

interface WindowBucket {
  windowStartMs: number;
  requests: number;
  budgetUsed: number;
}

export interface QuotaCheckResult {
  readonly allowed: boolean;
  readonly remainingRequests: number;
  readonly reason?: string;
}

/**
 * Per-agent sliding-window rate & budget limiter for fair-usage enforcement.
 *
 * Scope: one process. Buckets live in memory, so a restart resets every quota
 * and two gateway processes do not share a budget. See the README's
 * "Fair-usage limits" section before relying on this for a fleet.
 */
export class FairUsageLimiter {
  private readonly buckets = new Map<string, WindowBucket>();

  private resolve(agentId: string, policy: RateLimitPolicy, nowMs: number): WindowBucket {
    const existing = this.buckets.get(agentId);
    if (!existing || nowMs - existing.windowStartMs >= policy.windowMs) {
      return { windowStartMs: nowMs, requests: 0, budgetUsed: 0 };
    }
    return existing;
  }

  /** Non-consuming quota check: does this call fit, and if not, why. */
  peek(agentId: string, policy: RateLimitPolicy, cost = 1, nowMs = Date.now()): QuotaCheckResult {
    const bucket = this.resolve(agentId, policy, nowMs);
    if (bucket.requests + 1 > policy.maxRequests) {
      return {
        allowed: false,
        remainingRequests: 0,
        reason: `Fair-usage request limit exceeded (${policy.maxRequests}/${policy.windowMs}ms)`,
      };
    }
    if (policy.maxBudgetPerWindow !== undefined && bucket.budgetUsed + cost > policy.maxBudgetPerWindow) {
      return {
        allowed: false,
        remainingRequests: Math.max(0, policy.maxRequests - bucket.requests),
        reason: `Fair-usage budget limit exceeded (${policy.maxBudgetPerWindow}/${policy.windowMs}ms)`,
      };
    }
    return { allowed: true, remainingRequests: Math.max(0, policy.maxRequests - bucket.requests - 1) };
  }

  /**
   * Charges one call against the agent's quota. Callers must only invoke this
   * for calls that will actually run: denied calls are not billed.
   */
  consume(agentId: string, policy: RateLimitPolicy, cost = 1, nowMs = Date.now()): QuotaCheckResult {
    const bucket = this.resolve(agentId, policy, nowMs);
    this.buckets.set(agentId, bucket);

    if (bucket.requests + 1 > policy.maxRequests) {
      return {
        allowed: false,
        remainingRequests: 0,
        reason: `Fair-usage request limit exceeded (${policy.maxRequests}/${policy.windowMs}ms)`,
      };
    }

    if (policy.maxBudgetPerWindow !== undefined && bucket.budgetUsed + cost > policy.maxBudgetPerWindow) {
      return {
        allowed: false,
        remainingRequests: Math.max(0, policy.maxRequests - bucket.requests),
        reason: `Fair-usage budget limit exceeded (${policy.maxBudgetPerWindow}/${policy.windowMs}ms)`,
      };
    }

    bucket.requests += 1;
    bucket.budgetUsed += cost;
    return {
      allowed: true,
      remainingRequests: Math.max(0, policy.maxRequests - bucket.requests),
    };
  }
}
