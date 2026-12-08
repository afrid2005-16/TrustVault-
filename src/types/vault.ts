export interface User {
  id: string;
  email: string;
  fullName: string;
  role: 'user' | 'admin';
  createdAt: string;
}

export interface AuthStatus {
  needsAdminBootstrap: boolean;
  requiresBootstrapSecret: boolean;
}

export interface OwnedDocument {
  id: string;
  ownerId: string;
  ownerName?: string;
  ownerEmail?: string;
  title: string;
  description: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256Hash: string;
  createdAt: string;
  activeShareCount: number;
}

export interface SharedDocument {
  id: string;
  ownerId: string;
  ownerName: string;
  ownerEmail: string;
  title: string;
  description: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256Hash: string;
  createdAt: string;
  permission: 'view' | 'download';
  shareToken: string;
  sharedAt: string;
}

export interface DocumentMetadata {
  id: string;
  ownerId: string;
  ownerName: string;
  ownerEmail: string;
  title: string;
  description: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256Hash: string;
  createdAt: string;
  effectivePermission: 'owner' | 'admin' | 'download' | 'view';
}

export interface ShareRecord {
  id: string;
  documentId: string;
  userId: string;
  recipientName: string;
  recipientEmail: string;
  permission: 'view' | 'download';
  shareToken: string | null;
  createdAt: string;
  updatedAt: string;
  revokedAt: string | null;
}

export interface DocumentPreview {
  id: string;
  title: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256Hash: string;
  effectivePermission: 'owner' | 'admin' | 'download' | 'view';
  previewKind: 'text' | 'pdf' | 'image' | 'unsupported';
  textContent?: string;
}

export interface AuditEntry {
  seq: number;
  id: string;
  actorId: string | null;
  actorEmail: string;
  action: string;
  documentId: string | null;
  documentTitle: string | null;
  targetUserId: string | null;
  targetEmail: string | null;
  details: Record<string, unknown>;
  ipAddress: string;
  createdAt: string;
  prevHash: string;
  entryHash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  totalEntries: number;
  latestSeq: number;
  headHash: string;
  brokenAtSeq: number | null;
  reason: string | null;
}
