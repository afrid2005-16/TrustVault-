import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { computeAuditEntryHash } from './crypto.ts';

export type AuditAction =
  | 'signup'
  | 'admin_bootstrap'
  | 'login'
  | 'login_failed'
  | 'logout'
  | 'upload'
  | 'share'
  | 'share_update'
  | 'revoke'
  | 'view'
  | 'download'
  | 'delete'
  | 'access_denied';

export interface AuditEventInput {
  actorId: string | null;
  actorEmail: string;
  action: AuditAction;
  documentId?: string | null;
  documentTitle?: string | null;
  targetUserId?: string | null;
  targetEmail?: string | null;
  details?: Record<string, unknown>;
  ipAddress?: string;
}

export interface AuditLogRow {
  seq: number;
  id: string;
  actor_id: string | null;
  actor_email: string;
  action: AuditAction;
  document_id: string | null;
  document_title: string | null;
  target_user_id: string | null;
  target_email: string | null;
  details_json: string;
  ip_address: string;
  created_at: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  totalEntries: number;
  latestSeq: number;
  headHash: string;
  brokenAtSeq: number | null;
  reason: string | null;
}

/**
 * Appends a single tamper-evident, hash-chained entry to audit_logs.
 * Uses an IMMEDIATE SQLite transaction so sequence numbers and prev_hash links
 * remain strictly gapless and linear under concurrent writes.
 */
export function recordAuditEvent(db: Database.Database, input: AuditEventInput): AuditLogRow {
  const writeEntry = db.transaction((): AuditLogRow => {
    const latest = db
      .prepare('SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1')
      .get() as { seq: number; entry_hash: string } | undefined;

    const nextSeq = latest ? latest.seq + 1 : 1;
    const prevHash = latest ? latest.entry_hash : 'GENESIS';
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const detailsJson = JSON.stringify(input.details ?? {});
    const ipAddress = input.ipAddress ?? '';
    const documentId = input.documentId ?? null;
    const documentTitle = input.documentTitle ?? null;
    const targetUserId = input.targetUserId ?? null;
    const targetEmail = input.targetEmail ?? null;

    const entryHash = computeAuditEntryHash({
      seq: nextSeq,
      id,
      actor_id: input.actorId,
      actor_email: input.actorEmail,
      action: input.action,
      document_id: documentId,
      document_title: documentTitle,
      target_user_id: targetUserId,
      target_email: targetEmail,
      details_json: detailsJson,
      ip_address: ipAddress,
      created_at: createdAt,
      prev_hash: prevHash,
    });

    db.prepare(
      `INSERT INTO audit_logs (
        seq, id, actor_id, actor_email, action,
        document_id, document_title, target_user_id, target_email,
        details_json, ip_address, created_at, prev_hash, entry_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      nextSeq,
      id,
      input.actorId,
      input.actorEmail,
      input.action,
      documentId,
      documentTitle,
      targetUserId,
      targetEmail,
      detailsJson,
      ipAddress,
      createdAt,
      prevHash,
      entryHash
    );

    return {
      seq: nextSeq,
      id,
      actor_id: input.actorId,
      actor_email: input.actorEmail,
      action: input.action,
      document_id: documentId,
      document_title: documentTitle,
      target_user_id: targetUserId,
      target_email: targetEmail,
      details_json: detailsJson,
      ip_address: ipAddress,
      created_at: createdAt,
      prev_hash: prevHash,
      entry_hash: entryHash,
    };
  });

  return writeEntry.immediate();
}

/**
 * Cryptographically verifies the entire audit_logs table for:
 * 1. Gapless sequence numbering starting at 1 (detects deletions).
 * 2. Continuous prev_hash -> previous entry_hash linkage (detects insertions/reordering).
 * 3. Exact recomputed SHA-256 entry_hash match (detects in-place tampering).
 */
export function verifyAuditChain(db: Database.Database): AuditChainVerification {
  const rows = db
    .prepare(
      `SELECT seq, id, actor_id, actor_email, action,
              document_id, document_title, target_user_id, target_email,
              details_json, ip_address, created_at, prev_hash, entry_hash
       FROM audit_logs
       ORDER BY seq ASC`
    )
    .all() as AuditLogRow[];

  if (rows.length === 0) {
    return {
      valid: true,
      totalEntries: 0,
      latestSeq: 0,
      headHash: 'GENESIS',
      brokenAtSeq: null,
      reason: null,
    };
  }

  let expectedPrevHash = 'GENESIS';
  let expectedSeq = 1;

  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      return {
        valid: false,
        totalEntries: rows.length,
        latestSeq: rows[rows.length - 1].seq,
        headHash: rows[rows.length - 1].entry_hash,
        brokenAtSeq: row.seq,
        reason: `Sequence gap detected: expected seq ${expectedSeq}, found seq ${row.seq}`,
      };
    }

    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        latestSeq: rows[rows.length - 1].seq,
        headHash: rows[rows.length - 1].entry_hash,
        brokenAtSeq: row.seq,
        reason: `Broken hash link at seq ${row.seq}: prev_hash does not match prior entry`,
      };
    }

    const recomputed = computeAuditEntryHash(row);
    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        totalEntries: rows.length,
        latestSeq: rows[rows.length - 1].seq,
        headHash: rows[rows.length - 1].entry_hash,
        brokenAtSeq: row.seq,
        reason: `Tampered payload detected at seq ${row.seq}: recomputed SHA-256 mismatch`,
      };
    }

    expectedPrevHash = row.entry_hash;
    expectedSeq += 1;
  }

  const head = rows[rows.length - 1];
  return {
    valid: true,
    totalEntries: rows.length,
    latestSeq: head.seq,
    headHash: head.entry_hash,
    brokenAtSeq: null,
    reason: null,
  };
}
