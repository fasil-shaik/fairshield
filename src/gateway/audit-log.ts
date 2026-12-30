import { createHash, createHmac } from 'node:crypto';
import {
  closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync,
} from 'node:fs';
import { dirname } from 'node:path';
import type { AuditEvent, Decision } from '../core/types.js';

const GENESIS_HASH = '0'.repeat(64);

function computeEventHash(eventWithoutHash: Omit<AuditEvent, 'hash'>, key?: string): string {
  const data = JSON.stringify(eventWithoutHash);
  return key ? createHmac('sha256', key).update(data).digest('hex') : createHash('sha256').update(data).digest('hex');
}

/** Optional keyed MAC. With a key set, entries cannot be forged without it. */
export function resolveAuditKey(explicit?: string): string | undefined {
  const candidate = explicit ?? process.env['FAIRSHIELD_AUDIT_KEY'];
  return candidate && candidate.length > 0 ? candidate : undefined;
}

export function auditHeadPath(filePath: string): string {
  return `${filePath}.head.json`;
}

interface AuditHead {
  seq: number;
  hash: string;
  totalEntries: number;
  macAlg?: 'sha256' | 'hmac-sha256';
  mac?: string;
}

function computeHeadMac(head: AuditHead, key: string): string {
  const { mac: _ignored, ...rest } = head;
  return createHmac('sha256', key).update(JSON.stringify(rest)).digest('hex');
}

function readHead(filePath: string): AuditHead | null {
  const headPath = auditHeadPath(filePath);
  if (!existsSync(headPath)) return null;
  return JSON.parse(readFileSync(headPath, 'utf8')) as AuditHead;
}

function readLines(filePath: string): string[] {
  if (!existsSync(filePath)) return [];
  return readFileSync(filePath, 'utf8').split(/\r?\n/).filter((l) => l.trim().length > 0);
}

function parseLine(line: string, lineNo: number): AuditEvent {
  try {
    return JSON.parse(line) as AuditEvent;
  } catch {
    throw new Error(`FairShield audit log line ${lineNo} is corrupt JSON; refusing to continue`);
  }
}

export class HashChainedAuditLog {
  private seq = 0;
  private lastHash = GENESIS_HASH;
  private readonly key: string | undefined;

  constructor(private readonly filePath: string) {
    this.key = resolveAuditKey();
    mkdirSync(dirname(filePath), { recursive: true });
    this.syncFromDisk(true);
  }

  private syncFromDisk(strict: boolean): void {
    const lines = readLines(this.filePath);
    const head = readHead(this.filePath);
    if (lines.length === 0) {
      if (head && head.totalEntries > 0 && strict) {
        throw new Error('FairShield audit log is missing/truncated but its head record exists; refusing to continue');
      }
      this.seq = 0;
      this.lastHash = GENESIS_HASH;
      return;
    }
    const last = parseLine(lines[lines.length - 1]!, lines.length);
    if (!head && strict) {
      throw new Error('FairShield audit log head record is missing; refusing to continue');
    }
    if (head && strict && (head.seq !== last.seq || head.hash !== last.hash || head.totalEntries !== lines.length)) {
      throw new Error('FairShield audit log tail does not match its head record (possible truncation); refusing to continue');
    }
    this.seq = last.seq;
    this.lastHash = last.hash;
  }

  private acquireLock(): () => void {
    const lockPath = `${this.filePath}.lock`;
    for (let attempt = 0; attempt < 200; attempt++) {
      try {
        const fd = openSync(lockPath, 'wx');
        return () => {
          try { closeSync(fd); } catch { /* already closed */ }
          try { unlinkSync(lockPath); } catch { /* already removed */ }
        };
      } catch {
        try {
          if (Date.now() - statSync(lockPath).mtimeMs > 10_000) unlinkSync(lockPath);
        } catch { /* lock vanished; retry */ }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
      }
    }
    throw new Error('FairShield audit log is locked by another process');
  }

  record(entry: {
    agentId: string;
    tool: string;
    phase: 'request' | 'response';
    decision: Decision;
    reasons: readonly string[];
  }): AuditEvent {
    const release = this.acquireLock();
    try {
      // Re-read tail under lock so concurrent processes cannot fork seq/hash.
      this.syncFromDisk(true);
      const base: Omit<AuditEvent, 'hash'> = {
        seq: this.seq + 1,
        timestamp: new Date().toISOString(),
        agentId: entry.agentId,
        tool: entry.tool,
        phase: entry.phase,
        decision: entry.decision,
        reasons: entry.reasons,
        prevHash: this.lastHash,
      };
      const hash = computeEventHash(base, this.key);
      const full: AuditEvent = { ...base, hash };
      const fd = openSync(this.filePath, 'a');
      try {
        writeSync(fd, JSON.stringify(full) + '\n');
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      const totalEntries = readLines(this.filePath).length;
      const headWithoutMac: AuditHead = {
        seq: full.seq,
        hash,
        totalEntries,
        macAlg: this.key ? 'hmac-sha256' : 'sha256',
      };
      const head: AuditHead = {
        ...headWithoutMac,
        ...(this.key ? { mac: computeHeadMac(headWithoutMac, this.key) } : {}),
      };
      const headTmp = `${auditHeadPath(this.filePath)}.tmp`;
      const headFd = openSync(headTmp, 'w');
      try {
        writeSync(headFd, JSON.stringify(head));
        fsyncSync(headFd);
      } finally {
        closeSync(headFd);
      }
      renameSync(headTmp, auditHeadPath(this.filePath));
      this.seq = full.seq;
      this.lastHash = hash;
      return full;
    } finally {
      release();
    }
  }
}

export interface AuditVerificationResult {
  readonly valid: boolean;
  readonly totalEntries: number;
  readonly tamperedLine?: number;
  readonly reason?: string;
}

/**
 * Verifies the SHA-256 hash chain, sequence continuity, and (when present)
 * the head sidecar, which makes tail truncation detectable.
 */
export function verifyAuditLog(filePath: string): AuditVerificationResult {
  if (!existsSync(filePath)) {
    // A log that was never written is fine; a log whose head says otherwise was
    // deleted, and a missing log can never be reported as intact.
    let head: AuditHead | null = null;
    try {
      head = readHead(filePath);
    } catch {
      return { valid: false, totalEntries: 0, reason: 'Audit head record is corrupt' };
    }
    if (head && head.totalEntries === 0) return { valid: true, totalEntries: 0 };
    return { valid: false, totalEntries: 0, reason: 'Audit log file is missing' };
  }
  const lines = readLines(filePath);
  let head: AuditHead | null = null;
  try {
    head = readHead(filePath);
  } catch {
    return { valid: false, totalEntries: lines.length, reason: 'Audit head record is corrupt' };
  }
  if (!head) {
    return { valid: false, totalEntries: lines.length, reason: 'Audit head record is missing' };
  }
  const key = resolveAuditKey();
  if (head.macAlg === 'hmac-sha256') {
    if (!key) {
      return { valid: false, totalEntries: lines.length, reason: 'Audit log is keyed (HMAC-SHA-256); set FAIRSHIELD_AUDIT_KEY to verify it' };
    }
    if (head.mac !== computeHeadMac(head, key)) {
      return { valid: false, totalEntries: lines.length, reason: 'Audit head record MAC mismatch' };
    }
  }
  if (key && head.macAlg !== 'hmac-sha256') {
    return { valid: false, totalEntries: lines.length, reason: 'Audit log is not HMAC-protected but FAIRSHIELD_AUDIT_KEY is set' };
  }
  if (lines.length === 0) {
    if (head.totalEntries > 0) {
      return { valid: false, totalEntries: 0, reason: 'Audit log truncated: head record expects entries' };
    }
    return { valid: true, totalEntries: 0 };
  }
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < lines.length; i++) {
    let parsed: AuditEvent;
    try {
      parsed = JSON.parse(lines[i]!) as AuditEvent;
    } catch {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'Invalid JSON' };
    }
    if (parsed.seq !== i + 1) {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'Sequence gap (entries removed or reordered)' };
    }
    if (parsed.prevHash !== expectedPrev) {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'prevHash mismatch' };
    }
    const { hash, ...rest } = parsed;
    if (hash !== computeEventHash(rest, head.macAlg === 'hmac-sha256' ? key : undefined)) {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'SHA-256 hash mismatch' };
    }
    expectedPrev = hash;
  }
  if (head.totalEntries !== lines.length || head.hash !== expectedPrev || head.seq !== lines.length) {
    return { valid: false, totalEntries: lines.length, reason: 'Audit log tail truncated or extended vs head record' };
  }
  return { valid: true, totalEntries: lines.length };
}
