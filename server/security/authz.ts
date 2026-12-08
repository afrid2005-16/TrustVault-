import type Database from 'better-sqlite3';
import { recordAuditEvent } from './audit.ts';
import type { AuthenticatedUser } from './auth.ts';

export type RequiredAccessLevel = 'view' | 'download' | 'manage';
export type EffectivePermission = 'owner' | 'admin' | 'download' | 'view';

export interface DocumentRow {
  id: string;
  owner_id: string;
  title: string;
  description: string;
  original_filename: string;
  mime_type: string;
  size_bytes: number;
  storage_key: string;
  sha256_hash: string;
  created_at: string;
  deleted_at: string | null;
}

export interface ShareRow {
  id: string;
  document_id: string;
  shared_with_user_id: string;
  granted_by_user_id: string;
  permission: 'view' | 'download';
  share_token: string;
  created_at: string;
  updated_at: string;
  revoked_at: string | null;
}

export type AuthorizationResult =
  | {
      allowed: true;
      document: DocumentRow;
      effectivePermission: EffectivePermission;
      share: ShareRow | null;
    }
  | {
      allowed: false;
      status: 403 | 404;
      error: string;
    };

/**
 * Central server-side authorization gate for G1, G2, G3, and G4.
 * Every document read, view, download, share, revoke, or delete MUST pass through here.
 */
export function authorizeDocumentAccess(
  db: Database.Database,
  user: AuthenticatedUser,
  documentId: string,
  requiredLevel: RequiredAccessLevel,
  ipAddress: string,
  attemptedAction: string
): AuthorizationResult {
  const doc = db
    .prepare(
      `SELECT id, owner_id, title, description, original_filename, mime_type,
              size_bytes, storage_key, sha256_hash, created_at, deleted_at
       FROM documents
       WHERE id = ? AND deleted_at IS NULL`
    )
    .get(documentId) as DocumentRow | undefined;

  if (!doc) {
    return {
      allowed: false,
      status: 404,
      error: 'Document not found.',
    };
  }

  if (doc.owner_id === user.id) {
    return {
      allowed: true,
      document: doc,
      effectivePermission: 'owner',
      share: null,
    };
  }

  if (user.role === 'admin') {
    return {
      allowed: true,
      document: doc,
      effectivePermission: 'admin',
      share: null,
    };
  }

  // G4: Only owner or admin may manage shares, revoke access, or delete
  if (requiredLevel === 'manage') {
    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'access_denied',
      documentId: doc.id,
      documentTitle: doc.title,
      details: {
        attemptedAction,
        requiredLevel,
        reason: 'owner_or_admin_required',
      },
      ipAddress,
    });
    return {
      allowed: false,
      status: 403,
      error: 'Only the document owner or an administrator can perform this action.',
    };
  }

  // G1 & G2: Live query checking active (non-revoked) share for this exact user
  const share = db
    .prepare(
      `SELECT id, document_id, shared_with_user_id, granted_by_user_id,
              permission, share_token, created_at, updated_at, revoked_at
       FROM document_shares
       WHERE document_id = ? AND shared_with_user_id = ? AND revoked_at IS NULL`
    )
    .get(doc.id, user.id) as ShareRow | undefined;

  if (!share) {
    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'access_denied',
      documentId: doc.id,
      documentTitle: doc.title,
      details: {
        attemptedAction,
        requiredLevel,
        reason: 'no_active_share',
      },
      ipAddress,
    });
    return {
      allowed: false,
      status: 403,
      error: 'You do not have permission to access this document.',
    };
  }

  // G3: View-only recipients are strictly denied download access on the server
  if (requiredLevel === 'download' && share.permission !== 'download') {
    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'access_denied',
      documentId: doc.id,
      documentTitle: doc.title,
      details: {
        attemptedAction,
        requiredLevel,
        grantedPermission: share.permission,
        reason: 'insufficient_permission_level',
      },
      ipAddress,
    });
    return {
      allowed: false,
      status: 403,
      error: 'Download permission required. Your current access level is view-only.',
    };
  }

  return {
    allowed: true,
    document: doc,
    effectivePermission: share.permission,
    share,
  };
}

/**
 * Authorizes direct share-token routes (/api/shares/token/:token/*).
 * Proves G1, G2, and G3 even when a user holds a direct share token from earlier.
 */
export function authorizeShareTokenAccess(
  db: Database.Database,
  user: AuthenticatedUser,
  shareToken: string,
  requiredLevel: 'view' | 'download',
  ipAddress: string,
  attemptedAction: string
): AuthorizationResult {
  const share = db
    .prepare(
      `SELECT id, document_id, shared_with_user_id, granted_by_user_id,
              permission, share_token, created_at, updated_at, revoked_at
       FROM document_shares
       WHERE share_token = ?`
    )
    .get(shareToken) as ShareRow | undefined;

  if (!share) {
    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'access_denied',
      details: {
        attemptedAction,
        requiredLevel,
        reason: 'invalid_share_token',
      },
      ipAddress,
    });
    return {
      allowed: false,
      status: 403,
      error: 'Invalid or revoked share link.',
    };
  }

  const doc = db
    .prepare(
      `SELECT id, owner_id, title, description, original_filename, mime_type,
              size_bytes, storage_key, sha256_hash, created_at, deleted_at
       FROM documents
       WHERE id = ? AND deleted_at IS NULL`
    )
    .get(share.document_id) as DocumentRow | undefined;

  if (!doc) {
    return {
      allowed: false,
      status: 404,
      error: 'Document not found.',
    };
  }

  // Share token is strictly bound to its designated recipient (or owner/admin)
  const isOwnerOrAdmin = doc.owner_id === user.id || user.role === 'admin';
  if (!isOwnerOrAdmin && share.shared_with_user_id !== user.id) {
    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'access_denied',
      documentId: doc.id,
      documentTitle: doc.title,
      details: {
        attemptedAction,
        requiredLevel,
        reason: 'share_token_recipient_mismatch',
      },
      ipAddress,
    });
    return {
      allowed: false,
      status: 403,
      error: 'This share link is not assigned to your account.',
    };
  }

  // G2: Immediate revocation check
  if (share.revoked_at !== null && !isOwnerOrAdmin) {
    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'access_denied',
      documentId: doc.id,
      documentTitle: doc.title,
      details: {
        attemptedAction,
        requiredLevel,
        reason: 'share_token_revoked',
      },
      ipAddress,
    });
    return {
      allowed: false,
      status: 403,
      error: 'Access to this document has been revoked.',
    };
  }

  // G3: Permission level check on share token
  if (!isOwnerOrAdmin && requiredLevel === 'download' && share.permission !== 'download') {
    recordAuditEvent(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'access_denied',
      documentId: doc.id,
      documentTitle: doc.title,
      details: {
        attemptedAction,
        requiredLevel,
        grantedPermission: share.permission,
        reason: 'insufficient_permission_level',
      },
      ipAddress,
    });
    return {
      allowed: false,
      status: 403,
      error: 'Download permission required. Your current access level is view-only.',
    };
  }

  return {
    allowed: true,
    document: doc,
    effectivePermission:
      doc.owner_id === user.id
        ? 'owner'
        : user.role === 'admin'
          ? 'admin'
          : share.permission,
    share,
  };
}
