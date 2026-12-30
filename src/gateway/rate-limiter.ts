import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { RateLimitPolicy } from '../core/types.js';

interface UsageEvent { t: number; cost: number }

export interface QuotaCheckResult {
  readonly allowed: boolean;
  readonly remainingRequests: number;
  readonly reason?: string;
}

/**
 * Per-agent sliding-window rate & budget limiter.
 * Events expire individually (true sliding window, not fixed buckets) and,
 * when a state path is given, survive process restarts.
 */
export class FairUsageLimiter {
  private readonly events = new Map<string, UsageEvent[]>();

  constructor(private readonly statePath?: string) {
    if (statePath && existsSync(statePath)) {
      try {
        const parsed = JSON.parse(readFileSync(statePath, 'utf8')) as Record<string, UsageEvent[]>;
        for (const [agent, list] of Object.entries(parsed)) {
          if (Array.isArray(list)) {
            this.events.set(agent, list.filter((e) => typeof e?.t === 'number' && typeof e?.cost === 'number'));
          }
        }
      } catch {
        throw new Error(`FairShield rate-limit state at ${statePath} is corrupt; refusing to reset quotas silently`);
      }
    }
  }

  private persist(): void {
    if (!this.statePath) return;
    mkdirSync(dirname(this.statePath), { recursive: true });
    const tmp = `${this.statePath}.tmp`;
    writeFileSync(tmp, JSON.stringify(Object.fromEntries(this.events)), 'utf8');
    renameSync(tmp, this.statePath);
  }

  /** Non-consuming check: does this call fit, and if not, why. */
  peek(agentId: string, policy: RateLimitPolicy, cost = 1, nowMs = Date.now()): QuotaCheckResult {
    const safeCost = Number.isFinite(cost) ? Math.max(0, cost) : 1;
    const cutoff = nowMs - policy.windowMs;
    const list = (this.events.get(agentId) ?? []).filter((e) => e.t > cutoff);
    const budgetUsed = list.reduce((sum, e) => sum + e.cost, 0);
    if (list.length + 1 > policy.maxRequests) {
      return { allowed: false, remainingRequests: 0, reason: `Fair-usage request limit exceeded (${policy.maxRequests}/${policy.windowMs}ms)` };
    }
    if (policy.maxBudgetPerWindow !== undefined && budgetUsed + safeCost > policy.maxBudgetPerWindow) {
      return {
        allowed: false,
        remainingRequests: Math.max(0, policy.maxRequests - list.length),
        reason: `Fair-usage budget limit exceeded (${policy.maxBudgetPerWindow}/${policy.windowMs}ms)`,
      };
    }
    return { allowed: true, remainingRequests: Math.max(0, policy.maxRequests - list.length - 1) };
  }

  /**
   * Charges one call. Callers must only invoke this for a call that will
   * actually run: a denied call must not burn the agent's quota.
   */
  consume(agentId: string, policy: RateLimitPolicy, cost = 1, nowMs = Date.now()): QuotaCheckResult {
    const safeCost = Number.isFinite(cost) ? Math.max(0, cost) : 1;
    const cutoff = nowMs - policy.windowMs;
    const list = (this.events.get(agentId) ?? []).filter((e) => e.t > cutoff);
    this.events.set(agentId, list);
    const budgetUsed = list.reduce((sum, e) => sum + e.cost, 0);

    if (list.length + 1 > policy.maxRequests) {
      return { allowed: false, remainingRequests: 0, reason: `Fair-usage request limit exceeded (${policy.maxRequests}/${policy.windowMs}ms)` };
    }
    if (policy.maxBudgetPerWindow !== undefined && budgetUsed + safeCost > policy.maxBudgetPerWindow) {
      return {
        allowed: false,
        remainingRequests: Math.max(0, policy.maxRequests - list.length),
        reason: `Fair-usage budget limit exceeded (${policy.maxBudgetPerWindow}/${policy.windowMs}ms)`,
      };
    }
    list.push({ t: nowMs, cost: safeCost });
    this.persist();
    return { allowed: true, remainingRequests: Math.max(0, policy.maxRequests - list.length) };
  }
}
