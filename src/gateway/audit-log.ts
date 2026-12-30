import { createHash, createHmac, randomBytes } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { AuditEvent, Decision } from '../core/types.js';

const GENESIS_HASH = '0'.repeat(64);

export interface AuditHeadRecord {
  readonly version: 1;
  readonly logId: string;
  readonly entries: number;
  readonly lastHash: string;
  readonly createdAt: string;
  readonly macAlg: 'sha256' | 'hmac-sha256';
  /** Set when the anchor was created for a log that already had entries. */
  readonly adopted?: boolean;
  readonly mac?: string;
}

function computeEventHash(event: Omit<AuditEvent, 'hash'>, key?: string): string {
  const data = JSON.stringify(event);
  return key ? createHmac('sha256', key).update(data).digest('hex') : createHash('sha256').update(data).digest('hex');
}

function computeHeadMac(head: AuditHeadRecord, key: string): string {
  const { mac: _ignored, ...rest } = head;
  return createHmac('sha256', key).update(JSON.stringify(rest)).digest('hex');
}

/** Path of the head anchor that sits next to a JSONL audit log. */
export function auditHeadPath(filePath: string): string {
  return `${filePath}.head.json`;
}

/** The keyed-MAC key, when one is configured. Without it the chain is unkeyed. */
export function resolveAuditKey(explicit?: string): string | undefined {
  const candidate = explicit ?? process.env['FAIRSHIELD_AUDIT_KEY'];
  return candidate && candidate.length > 0 ? candidate : undefined;
}

function readLines(filePath: string): string[] {
  return readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);
}

/**
 * Append-only JSONL audit log with a SHA-256 (optionally HMAC-SHA-256) hash
 * chain plus a head anchor recording the expected entry count and tail hash.
 *
 * The chain makes edits detectable. The head anchor makes truncation
 * detectable. Neither survives an attacker who can rewrite the log *and* the
 * anchor together; see SECURITY.md for the exact guarantee.
 */
export class HashChainedAuditLog {
  private seq = 0;
  private lastHash = GENESIS_HASH;
  private logId: string;
  private createdAt: string;
  private adopted = false;
  private readonly headPath: string;
  private readonly key: string | undefined;

  constructor(
    private readonly filePath: string,
    options: { key?: string } = {},
  ) {
    mkdirSync(dirname(filePath), { recursive: true });
    this.headPath = auditHeadPath(filePath);
    this.key = resolveAuditKey(options.key);

    let adopted = false;
    let head: AuditHeadRecord | undefined;
    if (existsSync(this.headPath)) {
      try {
        head = JSON.parse(readFileSync(this.headPath, 'utf8')) as AuditHeadRecord;
      } catch {
        head = undefined;
      }
    }

    if (head && typeof head.logId === 'string') {
      this.logId = head.logId;
      this.lastHash = head.lastHash ?? GENESIS_HASH;
      this.seq = typeof head.entries === 'number' ? head.entries : 0;
      this.createdAt = head.createdAt ?? new Date().toISOString();
      this.adopted = head.adopted === true;
    } else if (existsSync(filePath)) {
      // A log with no anchor: adopt its tail so appends stay consistent, and
      // mark the anchor adopted so verification can say what it cannot prove.
      const lines = readLines(filePath);
      const last = lines.length > 0 ? (JSON.parse(lines[lines.length - 1]!) as AuditEvent) : undefined;
      this.logId = last?.logId ?? randomBytes(16).toString('hex');
      this.seq = last?.seq ?? 0;
      this.lastHash = last?.hash ?? GENESIS_HASH;
      this.createdAt = new Date().toISOString();
      adopted = true;
    } else {
      this.logId = randomBytes(16).toString('hex');
      this.createdAt = new Date().toISOString();
    }

    if (adopted) this.adopted = true;
    if (!head || adopted) this.writeHead();
  }

  private writeHead(): void {
    const head: AuditHeadRecord = {
      version: 1,
      logId: this.logId,
      entries: this.seq,
      lastHash: this.lastHash,
      createdAt: this.createdAt,
      macAlg: this.key ? 'hmac-sha256' : 'sha256',
      ...(this.adopted ? { adopted: true } : {}),
    };
    const payload: AuditHeadRecord = this.key ? { ...head, mac: computeHeadMac(head, this.key) } : head;
    const tmp = `${this.headPath}.tmp`;
    writeFileSync(tmp, JSON.stringify(payload) + '\n', 'utf8');
    renameSync(tmp, this.headPath);
  }

  record(entry: {
    agentId: string;
    tool: string;
    phase: 'request' | 'response';
    decision: Decision;
    reasons: readonly string[];
  }): AuditEvent {
    const base: Omit<AuditEvent, 'hash'> = {
      logId: this.logId,
      seq: ++this.seq,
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
    this.lastHash = hash;
    appendFileSync(this.filePath, JSON.stringify(full) + '\n', 'utf8');
    this.writeHead();
    return full;
  }
}

export interface AuditVerificationResult {
  readonly valid: boolean;
  readonly totalEntries: number;
  readonly tamperedLine?: number;
  readonly reason?: string;
  readonly logId?: string;
}

export interface AuditVerifyOptions {
  readonly headPath?: string;
  readonly key?: string;
}

/**
 * Verifies a FairShield JSONL audit log: hash chain, contiguous sequence
 * numbers, and agreement with the head anchor (entry count + tail hash).
 */
export function verifyAuditLog(filePath: string, options: AuditVerifyOptions = {}): AuditVerificationResult {
  const headPath = options.headPath ?? auditHeadPath(filePath);
  if (!existsSync(filePath)) {
    return { valid: false, totalEntries: 0, reason: 'Audit log file is missing' };
  }

  const lines = readLines(filePath);
  let head: AuditHeadRecord | undefined;
  if (existsSync(headPath)) {
    try {
      head = JSON.parse(readFileSync(headPath, 'utf8')) as AuditHeadRecord;
    } catch {
      return { valid: false, totalEntries: lines.length, reason: 'Audit head anchor is not valid JSON' };
    }
  }
  if (!head) {
    return {
      valid: false,
      totalEntries: lines.length,
      reason: 'Audit head anchor is missing, so truncation cannot be ruled out',
    };
  }

  const key = resolveAuditKey(options.key);
  if (head.macAlg === 'hmac-sha256') {
    if (!key) {
      return {
        valid: false,
        totalEntries: lines.length,
        reason: 'Audit log is keyed (HMAC-SHA-256); set FAIRSHIELD_AUDIT_KEY to verify it',
        logId: head.logId,
      };
    }
    const expectedMac = computeHeadMac(head, key);
    if (head.mac !== expectedMac) {
      return { valid: false, totalEntries: lines.length, reason: 'Audit head anchor MAC mismatch', logId: head.logId };
    }
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < lines.length; i++) {
    let parsed: AuditEvent;
    try {
      parsed = JSON.parse(lines[i]!) as AuditEvent;
    } catch {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'Invalid JSON', logId: head.logId };
    }

    if (parsed.seq !== i + 1) {
      return {
        valid: false,
        totalEntries: lines.length,
        tamperedLine: i + 1,
        reason: `Sequence gap (expected ${i + 1}, found ${parsed.seq})`,
        logId: head.logId,
      };
    }

    if (parsed.logId !== head.logId) {
      return {
        valid: false,
        totalEntries: lines.length,
        tamperedLine: i + 1,
        reason: 'logId mismatch',
        logId: head.logId,
      };
    }

    if (parsed.prevHash !== expectedPrev) {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'prevHash mismatch', logId: head.logId };
    }

    const { hash, ...rest } = parsed;
    const expectedHash = computeEventHash(rest, head.macAlg === 'hmac-sha256' ? key : undefined);
    if (hash !== expectedHash) {
      return { valid: false, totalEntries: lines.length, tamperedLine: i + 1, reason: 'SHA-256 hash mismatch', logId: head.logId };
    }
    expectedPrev = hash;
  }

  const tail = lines.length > 0 ? (JSON.parse(lines[lines.length - 1]!) as AuditEvent).hash : GENESIS_HASH;
  if (head.entries !== lines.length || head.lastHash !== tail) {
    return {
      valid: false,
      totalEntries: lines.length,
      reason: `Log does not match its head anchor (anchor says ${head.entries} entries, log has ${lines.length})`,
      logId: head.logId,
    };
  }

  if (head.adopted) {
    return {
      valid: false,
      totalEntries: lines.length,
      reason: 'Head anchor was created for a log that already had entries; earlier truncation cannot be ruled out',
      logId: head.logId,
    };
  }

  return { valid: true, totalEntries: lines.length, logId: head.logId };
}
