import type {
  AuditChainVerification,
  AuditEntry,
  AuthStatus,
  DocumentMetadata,
  DocumentPreview,
  OwnedDocument,
  SharedDocument,
  ShareRecord,
  User,
} from '../types/vault';

// Session token is held strictly in JS memory (never localStorage or sessionStorage).
// HttpOnly session cookie restores sessions transparently across page reloads via /api/auth/me.
let inMemoryToken: string | null = null;

export function setInMemoryToken(token: string | null): void {
  inMemoryToken = token;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function buildHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'TrustVault',
    ...extra,
  };
  if (inMemoryToken) {
    headers.Authorization = `Bearer ${inMemoryToken}`;
  }
  return headers;
}

async function requestJson<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = buildHeaders(
    init.body && !(init.body instanceof FormData)
      ? { 'Content-Type': 'application/json' }
      : {}
  );

  const response = await fetch(url, {
    ...init,
    credentials: 'include',
    cache: 'no-store',
    headers: {
      ...headers,
      ...(init.headers as Record<string, string> | undefined),
    },
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message =
      typeof data?.error === 'string' ? data.error : `Request failed (${response.status})`;
    throw new ApiError(response.status, message);
  }

  return data as T;
}

export const api = {
  getAuthStatus(): Promise<AuthStatus> {
    return requestJson<AuthStatus>('/api/auth/status');
  },

  getMe(): Promise<{ user: User }> {
    return requestJson<{ user: User }>('/api/auth/me');
  },

  async signup(payload: {
    email: string;
    fullName: string;
    password: string;
  }): Promise<{ user: User }> {
    const res = await requestJson<{ user: User; token: string }>('/api/auth/signup', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setInMemoryToken(res.token);
    return { user: res.user };
  },

  async bootstrapAdmin(payload: {
    email: string;
    fullName: string;
    password: string;
    bootstrapSecret?: string;
  }): Promise<{ user: User }> {
    const res = await requestJson<{ user: User; token: string }>('/api/auth/bootstrap-admin', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setInMemoryToken(res.token);
    return { user: res.user };
  },

  async login(payload: { email: string; password: string }): Promise<{ user: User }> {
    const res = await requestJson<{ user: User; token: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setInMemoryToken(res.token);
    return { user: res.user };
  },

  async logout(): Promise<void> {
    try {
      await requestJson<{ ok: boolean }>('/api/auth/logout', { method: 'POST' });
    } finally {
      setInMemoryToken(null);
    }
  },

  getOwnedDocuments(): Promise<{ documents: OwnedDocument[] }> {
    return requestJson<{ documents: OwnedDocument[] }>('/api/documents/owned');
  },

  getSharedDocuments(): Promise<{ documents: SharedDocument[] }> {
    return requestJson<{ documents: SharedDocument[] }>('/api/documents/shared');
  },

  getAllDocuments(): Promise<{ documents: OwnedDocument[] }> {
    return requestJson<{ documents: OwnedDocument[] }>('/api/documents/all');
  },

  uploadDocument(formData: FormData): Promise<{ document: OwnedDocument }> {
    return requestJson<{ document: OwnedDocument }>('/api/documents', {
      method: 'POST',
      body: formData,
    });
  },

  deleteDocument(documentId: string): Promise<{ ok: boolean }> {
    return requestJson<{ ok: boolean }>(`/api/documents/${encodeURIComponent(documentId)}`, {
      method: 'DELETE',
    });
  },

  getDocumentShares(documentId: string): Promise<{ shares: ShareRecord[] }> {
    return requestJson<{ shares: ShareRecord[] }>(
      `/api/documents/${encodeURIComponent(documentId)}/shares`
    );
  },

  grantShare(
    documentId: string,
    payload: { email: string; permission: 'view' | 'download' }
  ): Promise<{ share: ShareRecord }> {
    return requestJson<{ share: ShareRecord }>(
      `/api/documents/${encodeURIComponent(documentId)}/shares`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    );
  },

  updateSharePermission(
    documentId: string,
    userId: string,
    permission: 'view' | 'download'
  ): Promise<{ share: ShareRecord }> {
    return requestJson<{ share: ShareRecord }>(
      `/api/documents/${encodeURIComponent(documentId)}/shares/${encodeURIComponent(userId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ permission }),
      }
    );
  },

  revokeShare(documentId: string, userId: string): Promise<{ ok: boolean; revokedAt: string }> {
    return requestJson<{ ok: boolean; revokedAt: string }>(
      `/api/documents/${encodeURIComponent(documentId)}/shares/${encodeURIComponent(userId)}`,
      {
        method: 'DELETE',
      }
    );
  },

  getShareTokenMetadata(token: string): Promise<{ document: DocumentMetadata }> {
    return requestJson<{ document: DocumentMetadata }>(
      `/api/shares/token/${encodeURIComponent(token)}`
    );
  },

  getDocumentPreview(target: { documentId?: string; shareToken?: string }): Promise<DocumentPreview> {
    const path = target.shareToken
      ? `/api/shares/token/${encodeURIComponent(target.shareToken)}/view?mode=preview`
      : `/api/documents/${encodeURIComponent(target.documentId ?? '')}/view?mode=preview`;
    return requestJson<DocumentPreview>(path);
  },

  async fetchDocumentBlob(
    target: { documentId?: string; shareToken?: string },
    kind: 'view' | 'download'
  ): Promise<{ blob: Blob; filename: string }> {
    const base = target.shareToken
      ? `/api/shares/token/${encodeURIComponent(target.shareToken)}`
      : `/api/documents/${encodeURIComponent(target.documentId ?? '')}`;
    const url = `${base}/${kind}`;

    const response = await fetch(url, {
      credentials: 'include',
      cache: 'no-store',
      headers: buildHeaders(),
    });

    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      const message =
        typeof data?.error === 'string' ? data.error : `Access refused (${response.status})`;
      throw new ApiError(response.status, message);
    }

    const disposition = response.headers.get('content-disposition') ?? '';
    const match = disposition.match(/filename="([^"]+)"/i);
    const filename = match?.[1] ?? 'document';
    const blob = await response.blob();
    return { blob, filename };
  },

  getAuditLog(params?: {
    documentId?: string;
    action?: string;
    limit?: number;
  }): Promise<{ entries: AuditEntry[]; scope: 'global' | 'owned_documents' }> {
    const search = new URLSearchParams();
    if (params?.documentId) search.set('documentId', params.documentId);
    if (params?.action) search.set('action', params.action);
    if (params?.limit) search.set('limit', String(params.limit));
    const qs = search.toString();
    return requestJson<{ entries: AuditEntry[]; scope: 'global' | 'owned_documents' }>(
      `/api/audit${qs ? `?${qs}` : ''}`
    );
  },

  verifyAuditChain(): Promise<AuditChainVerification> {
    return requestJson<AuditChainVerification>('/api/audit/verify');
  },
};
