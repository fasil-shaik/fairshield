import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { AuditEvent, Decision } from '../core/types.js';

const GENESIS_HASH = '0'.repeat(64);

function computeEventHash(eventWithoutHash: Omit<AuditEvent, 'hash'>): string {
  return createHash('sha256').update(JSON.stringify(eventWithoutHash)).digest('hex');
}

export class HashChainedAuditLog {
  private seq = 0;
  private lastHash = GENESIS_HASH;

  constructor(private readonly filePath: string) {
    mkdirSync(dirname(filePath), { recursive: true });
    if (existsSync(filePath)) {
      const lines = readFileSync(filePath, 'utf8')
        .split(/\r?\n/)
        .filter((l) => l.trim().length > 0);
      if (lines.length > 0) {
        const last = JSON.parse(lines[lines.length - 1]!) as AuditEvent;
        this.seq = last.seq;
        this.lastHash = last.hash;
      }
    }
  }

  record(entry: {
    agentId: string;
    tool: string;
    phase: 'request' | 'response';
    decision: Decision;
    reasons: readonly string[];
  }): AuditEvent {
    const base: Omit<AuditEvent, 'hash'> = {
      seq: ++this.seq,
      timestamp: new Date().toISOString(),
      agentId: entry.agentId,
      tool: entry.tool,
      phase: entry.phase,
      decision: entry.decision,
      reasons: entry.reasons,
      prevHash: this.lastHash,
    };
    const hash = computeEventHash(base);
    const full: AuditEvent = { ...base, hash };
    this.lastHash = hash;
    appendFileSync(this.filePath, JSON.stringify(full) + '\n', 'utf8');
    return full;
  }
}

export interface AuditVerificationResult {
  readonly valid: boolean;
  readonly totalEntries: number;
  readonly tamperedLine?: number;
  readonly reason?: string;
}

/**
 * Verifies the SHA-256 hash chain of a FairShield JSONL audit log.
 */
export function verifyAuditLog(filePath: string): AuditVerificationResult {
  if (!existsSync(filePath)) {
    return { valid: true, totalEntries: 0 };
  }
  const lines = readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < lines.length; i++) {
    let parsed: AuditEvent;
    try {
      parsed = JSON.parse(lines[i]!) as AuditEvent;
    } catch {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'Invalid JSON' };
    }

    if (parsed.prevHash !== expectedPrev) {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'prevHash mismatch' };
    }

    const { hash, ...rest } = parsed;
    const expectedHash = computeEventHash(rest);
    if (hash !== expectedHash) {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'SHA-256 hash mismatch' };
    }
    expectedPrev = hash;
  }

  return { valid: true, totalEntries: lines.length };
}
