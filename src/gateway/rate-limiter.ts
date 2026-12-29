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
 */
export class FairUsageLimiter {
  private readonly buckets = new Map<string, WindowBucket>();

  consume(agentId: string, policy: RateLimitPolicy, cost = 1, nowMs = Date.now()): QuotaCheckResult {
    const existing = this.buckets.get(agentId);
    let bucket: WindowBucket;

    if (!existing || nowMs - existing.windowStartMs >= policy.windowMs) {
      bucket = { windowStartMs: nowMs, requests: 0, budgetUsed: 0 };
      this.buckets.set(agentId, bucket);
    } else {
      bucket = existing;
    }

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
