import type Database from 'better-sqlite3';
import { Router } from 'express';
import { recordAuditEvent, verifyAuditChain, type AuditLogRow } from '../security/audit.ts';
import { getClientIp, requireAuth } from '../security/auth.ts';

const ALLOWED_ACTIONS = new Set([
  'signup',
  'admin_bootstrap',
  'login',
  'login_failed',
  'logout',
  'upload',
  'share',
  'share_update',
  'revoke',
  'view',
  'download',
  'delete',
  'access_denied',
]);

function mapAuditRow(row: AuditLogRow) {
  let details: Record<string, unknown> = {};
  try {
    details = JSON.parse(row.details_json);
  } catch {
    details = {};
  }
  return {
    seq: row.seq,
    id: row.id,
    actorId: row.actor_id,
    actorEmail: row.actor_email,
    action: row.action,
    documentId: row.document_id,
    documentTitle: row.document_title,
    targetUserId: row.target_user_id,
    targetEmail: row.target_email,
    details,
    ipAddress: row.ip_address,
    createdAt: row.created_at,
    prevHash: row.prev_hash,
    entryHash: row.entry_hash,
  };
}

export function createAuditRouter(db: Database.Database): Router {
  const router = Router();

  // Read append-only audit trail (admins see all; owners see their documents + own auth events)
  router.get('/', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const documentId =
      typeof req.query.documentId === 'string' && req.query.documentId.trim()
        ? req.query.documentId.trim()
        : null;
    const action =
      typeof req.query.action === 'string' && ALLOWED_ACTIONS.has(req.query.action)
        ? req.query.action
        : null;
    const rawLimit = Number(req.query.limit ?? 200);
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.floor(rawLimit), 1), 500) : 200;

    if (documentId && user.role !== 'admin') {
      const doc = db
        .prepare('SELECT id, owner_id, title FROM documents WHERE id = ?')
        .get(documentId) as { id: string; owner_id: string; title: string } | undefined;

      if (!doc) {
        res.status(404).json({ error: 'Document not found.' });
        return;
      }

      if (doc.owner_id !== user.id) {
        recordAuditEvent(db, {
          actorId: user.id,
          actorEmail: user.email,
          action: 'access_denied',
          documentId: doc.id,
          documentTitle: doc.title,
          details: { attemptedAction: 'read_audit_log', reason: 'owner_or_admin_required' },
          ipAddress,
        });
        res.status(403).json({
          error: 'Only the document owner or an administrator can read its audit trail.',
        });
        return;
      }
    }

    const conditions: string[] = [];
    const params: unknown[] = [];

    if (user.role !== 'admin') {
      conditions.push(
        '(a.document_id IN (SELECT id FROM documents WHERE owner_id = ?) OR (a.actor_id = ? AND a.document_id IS NULL))'
      );
      params.push(user.id, user.id);
    }

    if (documentId) {
      conditions.push('a.document_id = ?');
      params.push(documentId);
    }

    if (action) {
      conditions.push('a.action = ?');
      params.push(action);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    params.push(limit);

    const rows = db
      .prepare(
        `SELECT a.seq, a.id, a.actor_id, a.actor_email, a.action,
                a.document_id, a.document_title, a.target_user_id, a.target_email,
                a.details_json, a.ip_address, a.created_at, a.prev_hash, a.entry_hash
         FROM audit_logs a
         ${whereClause}
         ORDER BY a.seq DESC
         LIMIT ?`
      )
      .all(...params) as AuditLogRow[];

    res.json({
      entries: rows.map(mapAuditRow),
      scope: user.role === 'admin' ? 'global' : 'owned_documents',
    });
  });

  // Cryptographic SHA-256 hash-chain verification (G5 tamper-evidence check)
  router.get('/verify', requireAuth, (_req, res) => {
    const verification = verifyAuditChain(db);
    res.json(verification);
  });

  // Explicit append-only enforcement on mutation verbs (G5)
  const rejectMutation = (_req: unknown, res: { status: (code: number) => { json: (body: unknown) => void } }) => {
    res.status(405).json({
      error: 'Audit trail is strictly append-only. Entries cannot be modified or deleted.',
    });
  };

  router.put('/', rejectMutation);
  router.patch('/', rejectMutation);
  router.delete('/', rejectMutation);
  router.put('/:id', rejectMutation);
  router.patch('/:id', rejectMutation);
  router.delete('/:id', rejectMutation);

  return router;
}
