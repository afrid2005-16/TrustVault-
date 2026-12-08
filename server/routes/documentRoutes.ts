import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { Router, type Request, type Response } from 'express';
import multer from 'multer';
import { recordAuditEvent } from '../security/audit.ts';
import { getClientIp, requireAdmin, requireAuth } from '../security/auth.ts';
import {
  authorizeDocumentAccess,
  authorizeShareTokenAccess,
  type DocumentRow,
  type EffectivePermission,
} from '../security/authz.ts';
import { generateOpaqueToken, sha256Hex } from '../security/crypto.ts';
import {
  deleteStoredFile,
  generateStorageKey,
  readFileBuffer,
  sanitizeFilename,
  saveFileBuffer,
} from '../security/storage.ts';

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
  },
});

const TEXT_MIME_PREFIXES = ['text/'];
const TEXT_MIME_EXACT = new Set([
  'application/json',
  'application/xml',
  'application/csv',
  'application/x-yaml',
  'application/yaml',
]);
const INLINE_BINARY_MIMES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);

function isTextPreviewable(mimeType: string, filename: string): boolean {
  const lowerMime = mimeType.toLowerCase().split(';')[0].trim();
  if (lowerMime === 'text/html' || lowerMime === 'application/xhtml+xml') {
    // Treat HTML as plain text source so uploaded HTML can never execute scripts
    return true;
  }
  if (TEXT_MIME_PREFIXES.some((p) => lowerMime.startsWith(p)) || TEXT_MIME_EXACT.has(lowerMime)) {
    return true;
  }
  const ext = filename.toLowerCase().split('.').pop() ?? '';
  return ['txt', 'md', 'csv', 'json', 'log', 'yaml', 'yml', 'xml', 'ts', 'js', 'py', 'sql'].includes(
    ext
  );
}

function setNoStoreSecurityHeaders(res: Response): void {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

function serveDocumentView(
  res: Response,
  storageDir: string,
  doc: DocumentRow,
  effectivePermission: EffectivePermission,
  mode: string | undefined
): void {
  const buffer = readFileBuffer(storageDir, doc.storage_key);
  const safeName = sanitizeFilename(doc.original_filename);
  setNoStoreSecurityHeaders(res);
  res.setHeader('X-TrustVault-Permission', effectivePermission);

  if (mode === 'preview') {
    if (isTextPreviewable(doc.mime_type, doc.original_filename)) {
      res.json({
        id: doc.id,
        title: doc.title,
        originalFilename: doc.original_filename,
        mimeType: doc.mime_type,
        sizeBytes: doc.size_bytes,
        sha256Hash: doc.sha256_hash,
        effectivePermission,
        previewKind: 'text',
        textContent: buffer.toString('utf8'),
      });
      return;
    }

    const baseMime = doc.mime_type.toLowerCase().split(';')[0].trim();
    if (INLINE_BINARY_MIMES.has(baseMime)) {
      res.json({
        id: doc.id,
        title: doc.title,
        originalFilename: doc.original_filename,
        mimeType: baseMime,
        sizeBytes: doc.size_bytes,
        sha256Hash: doc.sha256_hash,
        effectivePermission,
        previewKind: baseMime === 'application/pdf' ? 'pdf' : 'image',
      });
      return;
    }

    res.json({
      id: doc.id,
      title: doc.title,
      originalFilename: doc.original_filename,
      mimeType: doc.mime_type,
      sizeBytes: doc.size_bytes,
      sha256Hash: doc.sha256_hash,
      effectivePermission,
      previewKind: 'unsupported',
    });
    return;
  }

  // Raw inline stream for PDF/images or direct API view calls.
  // Sandbox CSP ensures active content (e.g. HTML/SVG) can never run scripts in our origin.
  const baseMime = doc.mime_type.toLowerCase().split(';')[0].trim();
  const safeContentType =
    baseMime === 'text/html' || baseMime === 'image/svg+xml'
      ? 'text/plain; charset=utf-8'
      : doc.mime_type || 'application/octet-stream';

  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.setHeader('Content-Type', safeContentType);
  res.setHeader('Content-Disposition', `inline; filename="${safeName}"`);
  res.setHeader('Content-Length', String(buffer.length));
  res.send(buffer);
}

function serveDocumentDownload(res: Response, storageDir: string, doc: DocumentRow): void {
  const buffer = readFileBuffer(storageDir, doc.storage_key);
  const safeName = sanitizeFilename(doc.original_filename);
  setNoStoreSecurityHeaders(res);
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
  res.setHeader('Content-Length', String(buffer.length));
  res.send(buffer);
}

export function createDocumentRouter(db: Database.Database, storageDir: string): Router {
  const router = Router();

  // Upload a private-by-default document
  router.post('/documents', requireAuth, upload.single('file'), (req, res) => {
    const user = req.auth!.user;
    const file = req.file;
    if (!file || file.buffer.length === 0) {
      res.status(400).json({ error: 'A non-empty file is required.' });
      return;
    }

    const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const originalFilename = sanitizeFilename(file.originalname || 'untitled');
    const title = (rawTitle || originalFilename).slice(0, 160);
    const description =
      typeof req.body?.description === 'string' ? req.body.description.trim().slice(0, 500) : '';
    const mimeType = (file.mimetype || 'application/octet-stream').slice(0, 120);
    const sizeBytes = file.buffer.length;
    const sha256Hash = sha256Hex(file.buffer);
    const documentId = crypto.randomUUID();
    const storageKey = generateStorageKey();
    const createdAt = new Date().toISOString();
    const ipAddress = getClientIp(req);

    try {
      saveFileBuffer(storageDir, storageKey, file.buffer);

      const tx = db.transaction(() => {
        db.prepare(
          `INSERT INTO documents (
            id, owner_id, title, description, original_filename,
            mime_type, size_bytes, storage_key, sha256_hash, created_at, deleted_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
        ).run(
          documentId,
          user.id,
          title,
          description,
          originalFilename,
          mimeType,
          sizeBytes,
          storageKey,
          sha256Hash,
          createdAt
        );

        recordAuditEvent(db, {
          actorId: user.id,
          actorEmail: user.email,
          action: 'upload',
          documentId,
          documentTitle: title,
          details: {
            originalFilename,
            mimeType,
            sizeBytes,
            sha256Hash,
          },
          ipAddress,
        });
      });

      tx.immediate();

      res.status(201).json({
        document: {
          id: documentId,
          ownerId: user.id,
          title,
          description,
          originalFilename,
          mimeType,
          sizeBytes,
          sha256Hash,
          createdAt,
          activeShareCount: 0,
        },
      });
    } catch {
      deleteStoredFile(storageDir, storageKey);
      res.status(500).json({ error: 'Failed to save uploaded document.' });
    }
  });

  // List documents owned by the authenticated user
  router.get('/documents/owned', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const rows = db
      .prepare(
        `SELECT d.id, d.owner_id, d.title, d.description, d.original_filename,
                d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
                (SELECT COUNT(*) FROM document_shares s
                 WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS active_share_count
         FROM documents d
         WHERE d.owner_id = ? AND d.deleted_at IS NULL
         ORDER BY d.created_at DESC`
      )
      .all(user.id) as Array<{
      id: string;
      owner_id: string;
      title: string;
      description: string;
      original_filename: string;
      mime_type: string;
      size_bytes: number;
      sha256_hash: string;
      created_at: string;
      active_share_count: number;
    }>;

    res.json({
      documents: rows.map((r) => ({
        id: r.id,
        ownerId: r.owner_id,
        title: r.title,
        description: r.description,
        originalFilename: r.original_filename,
        mimeType: r.mime_type,
        sizeBytes: r.size_bytes,
        sha256Hash: r.sha256_hash,
        createdAt: r.created_at,
        activeShareCount: r.active_share_count,
      })),
    });
  });

  // List documents actively shared with the authenticated user
  router.get('/documents/shared', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const rows = db
      .prepare(
        `SELECT d.id, d.owner_id, d.title, d.description, d.original_filename,
                d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
                u.full_name AS owner_name, u.email AS owner_email,
                s.permission, s.share_token, s.updated_at AS shared_at
         FROM document_shares s
         INNER JOIN documents d ON d.id = s.document_id
         INNER JOIN users u ON u.id = d.owner_id
         WHERE s.shared_with_user_id = ?
           AND s.revoked_at IS NULL
           AND d.deleted_at IS NULL
         ORDER BY s.updated_at DESC`
      )
      .all(user.id) as Array<{
      id: string;
      owner_id: string;
      title: string;
      description: string;
      original_filename: string;
      mime_type: string;
      size_bytes: number;
      sha256_hash: string;
      created_at: string;
      owner_name: string;
      owner_email: string;
      permission: 'view' | 'download';
      share_token: string;
      shared_at: string;
    }>;

    res.json({
      documents: rows.map((r) => ({
        id: r.id,
        ownerId: r.owner_id,
        ownerName: r.owner_name,
        ownerEmail: r.owner_email,
        title: r.title,
        description: r.description,
        originalFilename: r.original_filename,
        mimeType: r.mime_type,
        sizeBytes: r.size_bytes,
        sha256Hash: r.sha256_hash,
        createdAt: r.created_at,
        permission: r.permission,
        shareToken: r.share_token,
        sharedAt: r.shared_at,
      })),
    });
  });

  // Admin-only listing of all active documents across TrustVault
  router.get('/documents/all', requireAdmin, (_req, res) => {
    const rows = db
      .prepare(
        `SELECT d.id, d.owner_id, d.title, d.description, d.original_filename,
                d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
                u.full_name AS owner_name, u.email AS owner_email,
                (SELECT COUNT(*) FROM document_shares s
                 WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS active_share_count
         FROM documents d
         INNER JOIN users u ON u.id = d.owner_id
         WHERE d.deleted_at IS NULL
         ORDER BY d.created_at DESC`
      )
      .all() as Array<{
      id: string;
      owner_id: string;
      title: string;
      description: string;
      original_filename: string;
      mime_type: string;
      size_bytes: number;
      sha256_hash: string;
      created_at: string;
      owner_name: string;
      owner_email: string;
      active_share_count: number;
    }>;

    res.json({
      documents: rows.map((r) => ({
        id: r.id,
        ownerId: r.owner_id,
        ownerName: r.owner_name,
        ownerEmail: r.owner_email,
        title: r.title,
        description: r.description,
        originalFilename: r.original_filename,
        mimeType: r.mime_type,
        sizeBytes: r.size_bytes,
        sha256Hash: r.sha256_hash,
        createdAt: r.created_at,
        activeShareCount: r.active_share_count,
      })),
    });
  });

  // Document metadata (G1 protected)
  router.get('/documents/:id', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeDocumentAccess(
      db,
      user,
      String(req.params.id),
      'view',
      ipAddress,
      'get_metadata'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    const owner = db
      .prepare('SELECT full_name, email FROM users WHERE id = ?')
      .get(decision.document.owner_id) as { full_name: string; email: string } | undefined;

    setNoStoreSecurityHeaders(res);
    res.json({
      document: {
        id: decision.document.id,
        ownerId: decision.document.owner_id,
        ownerName: owner?.full_name ?? '',
        ownerEmail: owner?.email ?? '',
        title: decision.document.title,
        description: decision.document.description,
        originalFilename: decision.document.original_filename,
        mimeType: decision.document.mime_type,
        sizeBytes: decision.document.size_bytes,
        sha256Hash: decision.document.sha256_hash,
        createdAt: decision.document.created_at,
        effectivePermission: decision.effectivePermission,
      },
    });
  });

  // View document content (G1, G2, G3, G5)
  router.get('/documents/:id/view', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeDocumentAccess(
      db,
      user,
      String(req.params.id),
      'view',
      ipAddress,
      'view_document'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'view',
      documentId: decision.document.id,
      documentTitle: decision.document.title,
      details: {
        via: 'document_id',
        effectivePermission: decision.effectivePermission,
        mode: req.query.mode === 'preview' ? 'preview' : 'inline',
      },
      ipAddress,
    });

    try {
      serveDocumentView(
        res,
        storageDir,
        decision.document,
        decision.effectivePermission,
        typeof req.query.mode === 'string' ? req.query.mode : undefined
      );
    } catch {
      res.status(500).json({ error: 'Unable to read stored document.' });
    }
  });

  // Download raw document file (G1, G2, G3 strictly blocks view-only, G5)
  router.get('/documents/:id/download', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeDocumentAccess(
      db,
      user,
      String(req.params.id),
      'download',
      ipAddress,
      'download_document'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'download',
      documentId: decision.document.id,
      documentTitle: decision.document.title,
      details: {
        via: 'document_id',
        effectivePermission: decision.effectivePermission,
      },
      ipAddress,
    });

    try {
      serveDocumentDownload(res, storageDir, decision.document);
    } catch {
      res.status(500).json({ error: 'Unable to read stored document.' });
    }
  });

  // List shares for a document (G4 owner/admin only)
  router.get('/documents/:id/shares', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeDocumentAccess(
      db,
      user,
      String(req.params.id),
      'manage',
      ipAddress,
      'list_shares'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    const rows = db
      .prepare(
        `SELECT s.id, s.document_id, s.shared_with_user_id, s.permission, s.share_token,
                s.created_at, s.updated_at, s.revoked_at,
                u.full_name AS recipient_name, u.email AS recipient_email
         FROM document_shares s
         INNER JOIN users u ON u.id = s.shared_with_user_id
         WHERE s.document_id = ?
         ORDER BY (s.revoked_at IS NOT NULL) ASC, s.updated_at DESC`
      )
      .all(decision.document.id) as Array<{
      id: string;
      document_id: string;
      shared_with_user_id: string;
      permission: 'view' | 'download';
      share_token: string;
      created_at: string;
      updated_at: string;
      revoked_at: string | null;
      recipient_name: string;
      recipient_email: string;
    }>;

    res.json({
      shares: rows.map((r) => ({
        id: r.id,
        documentId: r.document_id,
        userId: r.shared_with_user_id,
        recipientName: r.recipient_name,
        recipientEmail: r.recipient_email,
        permission: r.permission,
        shareToken: r.revoked_at ? null : r.share_token,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
        revokedAt: r.revoked_at,
      })),
    });
  });

  // Share document or update share permission (G4 owner/admin only, G5 audited)
  router.post('/documents/:id/shares', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeDocumentAccess(
      db,
      user,
      String(req.params.id),
      'manage',
      ipAddress,
      'share_document'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    const recipientEmail =
      typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const permission = req.body?.permission;

    if (!recipientEmail) {
      res.status(400).json({ error: 'Recipient email is required.' });
      return;
    }
    if (permission !== 'view' && permission !== 'download') {
      res.status(400).json({ error: 'Permission must be either "view" or "download".' });
      return;
    }

    const recipient = db
      .prepare('SELECT id, email, full_name FROM users WHERE email = ?')
      .get(recipientEmail) as { id: string; email: string; full_name: string } | undefined;

    if (!recipient) {
      res.status(404).json({ error: 'No registered user found with that email address.' });
      return;
    }

    if (recipient.id === decision.document.owner_id) {
      res.status(400).json({ error: 'The document owner already has full access.' });
      return;
    }

    const now = new Date().toISOString();

    const result = db.transaction(() => {
      const existing = db
        .prepare(
          `SELECT id, permission, share_token, revoked_at
           FROM document_shares
           WHERE document_id = ? AND shared_with_user_id = ?`
        )
        .get(decision.document.id, recipient.id) as
        | { id: string; permission: 'view' | 'download'; share_token: string; revoked_at: string | null }
        | undefined;

      if (!existing) {
        const shareId = crypto.randomUUID();
        const shareToken = generateOpaqueToken(24);
        db.prepare(
          `INSERT INTO document_shares (
            id, document_id, shared_with_user_id, granted_by_user_id,
            permission, share_token, created_at, updated_at, revoked_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`
        ).run(shareId, decision.document.id, recipient.id, user.id, permission, shareToken, now, now);

        recordAuditEvent(db, {
          actorId: user.id,
          actorEmail: user.email,
          action: 'share',
          documentId: decision.document.id,
          documentTitle: decision.document.title,
          targetUserId: recipient.id,
          targetEmail: recipient.email,
          details: { permission },
          ipAddress,
        });

        return { id: shareId, shareToken, createdAt: now, updatedAt: now };
      }

      // If previously revoked, mint a brand-new share token so the old revoked token stays dead forever.
      const nextToken = existing.revoked_at !== null ? generateOpaqueToken(24) : existing.share_token;
      const auditAction = existing.revoked_at !== null ? 'share' : 'share_update';

      db.prepare(
        `UPDATE document_shares
         SET permission = ?, share_token = ?, granted_by_user_id = ?, updated_at = ?, revoked_at = NULL
         WHERE id = ?`
      ).run(permission, nextToken, user.id, now, existing.id);

      recordAuditEvent(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: auditAction,
        documentId: decision.document.id,
        documentTitle: decision.document.title,
        targetUserId: recipient.id,
        targetEmail: recipient.email,
        details: {
          permission,
          previousPermission: existing.permission,
          regrantedAfterRevoke: existing.revoked_at !== null,
        },
        ipAddress,
      });

      return { id: existing.id, shareToken: nextToken, createdAt: now, updatedAt: now };
    }).immediate();

    res.status(201).json({
      share: {
        id: result.id,
        documentId: decision.document.id,
        userId: recipient.id,
        recipientName: recipient.full_name,
        recipientEmail: recipient.email,
        permission,
        shareToken: result.shareToken,
        updatedAt: result.updatedAt,
        revokedAt: null,
      },
    });
  });

  // Update active share permission level (G4 owner/admin only)
  router.patch('/documents/:id/shares/:userId', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeDocumentAccess(
      db,
      user,
      String(req.params.id),
      'manage',
      ipAddress,
      'update_share_permission'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    const permission = req.body?.permission;
    if (permission !== 'view' && permission !== 'download') {
      res.status(400).json({ error: 'Permission must be either "view" or "download".' });
      return;
    }

    const targetUserId = String(req.params.userId);
    const existing = db
      .prepare(
        `SELECT s.id, s.permission, u.email AS recipient_email, u.full_name AS recipient_name
         FROM document_shares s
         INNER JOIN users u ON u.id = s.shared_with_user_id
         WHERE s.document_id = ? AND s.shared_with_user_id = ? AND s.revoked_at IS NULL`
      )
      .get(decision.document.id, targetUserId) as
      | { id: string; permission: 'view' | 'download'; recipient_email: string; recipient_name: string }
      | undefined;

    if (!existing) {
      res.status(404).json({ error: 'No active share found for that user.' });
      return;
    }

    const now = new Date().toISOString();
    db.transaction(() => {
      db.prepare('UPDATE document_shares SET permission = ?, updated_at = ? WHERE id = ?').run(
        permission,
        now,
        existing.id
      );

      recordAuditEvent(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'share_update',
        documentId: decision.document.id,
        documentTitle: decision.document.title,
        targetUserId,
        targetEmail: existing.recipient_email,
        details: { previousPermission: existing.permission, permission },
        ipAddress,
      });
    }).immediate();

    res.json({
      share: {
        id: existing.id,
        documentId: decision.document.id,
        userId: targetUserId,
        recipientName: existing.recipient_name,
        recipientEmail: existing.recipient_email,
        permission,
        updatedAt: now,
      },
    });
  });

  // Revoke a user's access immediately (G2, G4, G5)
  const handleRevoke = (req: Request, res: Response) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeDocumentAccess(
      db,
      user,
      String(req.params.id),
      'manage',
      ipAddress,
      'revoke_share'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    const targetUserId = String(req.params.userId);
    const existing = db
      .prepare(
        `SELECT s.id, s.permission, u.email AS recipient_email
         FROM document_shares s
         INNER JOIN users u ON u.id = s.shared_with_user_id
         WHERE s.document_id = ? AND s.shared_with_user_id = ? AND s.revoked_at IS NULL`
      )
      .get(decision.document.id, targetUserId) as
      | { id: string; permission: 'view' | 'download'; recipient_email: string }
      | undefined;

    if (!existing) {
      res.status(404).json({ error: 'No active share found for this user.' });
      return;
    }

    const revokedAt = new Date().toISOString();
    db.transaction(() => {
      db.prepare('UPDATE document_shares SET revoked_at = ?, updated_at = ? WHERE id = ?').run(
        revokedAt,
        revokedAt,
        existing.id
      );

      recordAuditEvent(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'revoke',
        documentId: decision.document.id,
        documentTitle: decision.document.title,
        targetUserId,
        targetEmail: existing.recipient_email,
        details: { revokedPermission: existing.permission },
        ipAddress,
      });
    }).immediate();

    res.json({ ok: true, revokedAt });
  };

  router.delete('/documents/:id/shares/:userId', requireAuth, handleRevoke);
  router.post('/documents/:id/shares/:userId/revoke', requireAuth, handleRevoke);

  // Delete document (G4 owner/admin only, G5 audited, file blob unlinked)
  router.delete('/documents/:id', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeDocumentAccess(
      db,
      user,
      String(req.params.id),
      'manage',
      ipAddress,
      'delete_document'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    const deletedAt = new Date().toISOString();
    db.transaction(() => {
      db.prepare('UPDATE documents SET deleted_at = ? WHERE id = ?').run(
        deletedAt,
        decision.document.id
      );
      db.prepare(
        'UPDATE document_shares SET revoked_at = ?, updated_at = ? WHERE document_id = ? AND revoked_at IS NULL'
      ).run(deletedAt, deletedAt, decision.document.id);

      recordAuditEvent(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'delete',
        documentId: decision.document.id,
        documentTitle: decision.document.title,
        details: { originalFilename: decision.document.original_filename },
        ipAddress,
      });
    }).immediate();

    deleteStoredFile(storageDir, decision.document.storage_key);
    res.json({ ok: true, deletedAt });
  });

  // Share-token access endpoints (proving G1, G2, G3 across direct share links)
  router.get('/shares/token/:token', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeShareTokenAccess(
      db,
      user,
      String(req.params.token),
      'view',
      ipAddress,
      'share_token_metadata'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    const owner = db
      .prepare('SELECT full_name, email FROM users WHERE id = ?')
      .get(decision.document.owner_id) as { full_name: string; email: string } | undefined;

    setNoStoreSecurityHeaders(res);
    res.json({
      document: {
        id: decision.document.id,
        ownerId: decision.document.owner_id,
        ownerName: owner?.full_name ?? '',
        ownerEmail: owner?.email ?? '',
        title: decision.document.title,
        description: decision.document.description,
        originalFilename: decision.document.original_filename,
        mimeType: decision.document.mime_type,
        sizeBytes: decision.document.size_bytes,
        sha256Hash: decision.document.sha256_hash,
        createdAt: decision.document.created_at,
        effectivePermission: decision.effectivePermission,
      },
    });
  });

  router.get('/shares/token/:token/view', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeShareTokenAccess(
      db,
      user,
      String(req.params.token),
      'view',
      ipAddress,
      'share_token_view'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'view',
      documentId: decision.document.id,
      documentTitle: decision.document.title,
      details: {
        via: 'share_token',
        effectivePermission: decision.effectivePermission,
        mode: req.query.mode === 'preview' ? 'preview' : 'inline',
      },
      ipAddress,
    });

    try {
      serveDocumentView(
        res,
        storageDir,
        decision.document,
        decision.effectivePermission,
        typeof req.query.mode === 'string' ? req.query.mode : undefined
      );
    } catch {
      res.status(500).json({ error: 'Unable to read stored document.' });
    }
  });

  router.get('/shares/token/:token/download', requireAuth, (req, res) => {
    const user = req.auth!.user;
    const ipAddress = getClientIp(req);
    const decision = authorizeShareTokenAccess(
      db,
      user,
      String(req.params.token),
      'download',
      ipAddress,
      'share_token_download'
    );
    if (!decision.allowed) {
      res.status(decision.status).json({ error: decision.error });
      return;
    }

    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'download',
      documentId: decision.document.id,
      documentTitle: decision.document.title,
      details: {
        via: 'share_token',
        effectivePermission: decision.effectivePermission,
      },
      ipAddress,
    });

    try {
      serveDocumentDownload(res, storageDir, decision.document);
    } catch {
      res.status(500).json({ error: 'Unable to read stored document.' });
    }
  });

  return router;
}
