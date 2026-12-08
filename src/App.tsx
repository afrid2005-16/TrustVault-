import React, { useCallback, useEffect, useState } from 'react';
import {
  Download,
  Eye,
  FileLock2,
  FolderOpen,
  History,
  LogOut,
  Menu,
  Search,
  Share2,
  Shield,
  ShieldCheck,
  Trash2,
  Upload,
  Users,
  X,
} from 'lucide-react';
import { AuditTrailView } from './components/AuditTrailView';
import { AuthScreen } from './components/AuthScreen';
import { DocumentViewerModal } from './components/DocumentViewerModal';
import { ShareDrawer } from './components/ShareDrawer';
import { ShareLinkLanding } from './components/ShareLinkLanding';
import { UploadModal } from './components/UploadModal';
import { ApiError, api } from './lib/api';
import { formatBytes, formatPermissionLabel, formatShortDate } from './lib/format';
import type { AuthStatus, OwnedDocument, SharedDocument, User } from './types/vault';

type WorkspaceSection = 'owned' | 'shared' | 'audit' | 'admin_all';

function extractShareTokenFromPath(): string | null {
  const match = window.location.pathname.match(/^\/share\/([A-Za-z0-9_-]{16,128})$/);
  return match ? match[1] : null;
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatus>({
    needsAdminBootstrap: false,
    requiresBootstrapSecret: false,
  });
  const [booting, setBooting] = useState(true);
  const [section, setSection] = useState<WorkspaceSection>('owned');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [shareTokenRoute, setShareTokenRoute] = useState<string | null>(() =>
    extractShareTokenFromPath()
  );

  const [ownedDocs, setOwnedDocs] = useState<OwnedDocument[]>([]);
  const [sharedDocs, setSharedDocs] = useState<SharedDocument[]>([]);
  const [adminAllDocs, setAdminAllDocs] = useState<OwnedDocument[]>([]);
  const [loadingDocs, setLoadingDocs] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  const [showUploadModal, setShowUploadModal] = useState(false);
  const [shareDrawerDoc, setShareDrawerDoc] = useState<OwnedDocument | null>(null);
  const [viewerTarget, setViewerTarget] = useState<{
    documentId?: string;
    shareToken?: string;
    title?: string;
  } | null>(null);
  const [auditDocumentFilter, setAuditDocumentFilter] = useState<string | null>(null);
  const [confirmDeleteDoc, setConfirmDeleteDoc] = useState<OwnedDocument | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [busyDownloadId, setBusyDownloadId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'info' | 'error'; message: string } | null>(
    null
  );

  const bootstrapSession = useCallback(async () => {
    setBooting(true);
    try {
      const [statusResult, meResult] = await Promise.allSettled([
        api.getAuthStatus(),
        api.getMe(),
      ]);
      if (statusResult.status === 'fulfilled') {
        setAuthStatus(statusResult.value);
      }
      if (meResult.status === 'fulfilled') {
        setUser(meResult.value.user);
      } else {
        setUser(null);
      }
    } finally {
      setBooting(false);
    }
  }, []);

  useEffect(() => {
    void bootstrapSession();
  }, [bootstrapSession]);

  const loadDocuments = useCallback(async (currentUser: User) => {
    setLoadingDocs(true);
    try {
      const calls: [
        Promise<{ documents: OwnedDocument[] }>,
        Promise<{ documents: SharedDocument[] }>,
        Promise<{ documents: OwnedDocument[] }> | null,
      ] = [
        api.getOwnedDocuments(),
        api.getSharedDocuments(),
        currentUser.role === 'admin' ? api.getAllDocuments() : null,
      ];

      const [ownedRes, sharedRes, allRes] = await Promise.all([
        calls[0],
        calls[1],
        calls[2] ?? Promise.resolve({ documents: [] }),
      ]);
      setOwnedDocs(ownedRes.documents);
      setSharedDocs(sharedRes.documents);
      setAdminAllDocs(allRes.documents);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof ApiError ? err.message : 'Unable to load documents.',
      });
    } finally {
      setLoadingDocs(false);
    }
  }, []);

  useEffect(() => {
    if (user) {
      void loadDocuments(user);
    }
  }, [user, loadDocuments]);

  const handleAuthenticated = (authenticatedUser: User) => {
    setUser(authenticatedUser);
    setFeedback(null);
    void api.getAuthStatus().then(setAuthStatus).catch(() => {});
  };

  const handleLogout = async () => {
    await api.logout();
    setUser(null);
    setOwnedDocs([]);
    setSharedDocs([]);
    setAdminAllDocs([]);
    setShareDrawerDoc(null);
    setViewerTarget(null);
    setConfirmDeleteDoc(null);
    setFeedback(null);
    void api.getAuthStatus().then(setAuthStatus).catch(() => {});
  };

  const handleDownload = async (documentId: string) => {
    setFeedback(null);
    setBusyDownloadId(documentId);
    try {
      const { blob, filename } = await api.fetchDocumentBlob({ documentId }, 'download');
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof ApiError ? err.message : 'Download refused by server.',
      });
    } finally {
      setBusyDownloadId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!confirmDeleteDoc || !user) return;
    setDeleting(true);
    setFeedback(null);
    try {
      await api.deleteDocument(confirmDeleteDoc.id);
      const deletedTitle = confirmDeleteDoc.title;
      setConfirmDeleteDoc(null);
      setFeedback({
        kind: 'info',
        message: `Deleted "${deletedTitle}" and immediately revoked all shares.`,
      });
      await loadDocuments(user);
    } catch (err) {
      setFeedback({
        kind: 'error',
        message: err instanceof ApiError ? err.message : 'Unable to delete document.',
      });
    } finally {
      setDeleting(false);
    }
  };

  const clearShareTokenRoute = () => {
    setShareTokenRoute(null);
    if (window.location.pathname.startsWith('/share/')) {
      window.history.replaceState({}, '', '/');
    }
  };

  if (booting) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center">
        <p className="text-sm text-slate-500">Loading TrustVault...</p>
      </div>
    );
  }

  if (!user) {
    return (
      <AuthScreen
        authStatus={authStatus}
        pendingShareToken={shareTokenRoute}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredOwned = ownedDocs.filter(
    (d) =>
      !normalizedQuery ||
      d.title.toLowerCase().includes(normalizedQuery) ||
      d.originalFilename.toLowerCase().includes(normalizedQuery)
  );
  const filteredShared = sharedDocs.filter(
    (d) =>
      !normalizedQuery ||
      d.title.toLowerCase().includes(normalizedQuery) ||
      d.originalFilename.toLowerCase().includes(normalizedQuery) ||
      d.ownerEmail.toLowerCase().includes(normalizedQuery)
  );
  const filteredAdminAll = adminAllDocs.filter(
    (d) =>
      !normalizedQuery ||
      d.title.toLowerCase().includes(normalizedQuery) ||
      d.originalFilename.toLowerCase().includes(normalizedQuery) ||
      (d.ownerEmail ?? '').toLowerCase().includes(normalizedQuery)
  );

  const sectionLabel: Record<WorkspaceSection, string> = {
    owned: 'My Documents',
    shared: 'Shared With Me',
    audit: 'Audit Trail',
    admin_all: 'All Vault Documents',
  };

  const navItems: Array<{ id: WorkspaceSection; label: string; icon: React.ReactNode; count?: number }> = [
    {
      id: 'owned',
      label: 'My Documents',
      icon: <FolderOpen className="w-4 h-4 shrink-0" aria-hidden="true" />,
      count: ownedDocs.length,
    },
    {
      id: 'shared',
      label: 'Shared With Me',
      icon: <Users className="w-4 h-4 shrink-0" aria-hidden="true" />,
      count: sharedDocs.length,
    },
    {
      id: 'audit',
      label: 'Audit Trail',
      icon: <History className="w-4 h-4 shrink-0" aria-hidden="true" />,
    },
    ...(user.role === 'admin'
      ? [
          {
            id: 'admin_all' as const,
            label: 'All Documents',
            icon: <Shield className="w-4 h-4 shrink-0" aria-hidden="true" />,
            count: adminAllDocs.length,
          },
        ]
      : []),
  ];

  const selectSection = (next: WorkspaceSection) => {
    clearShareTokenRoute();
    if (next !== 'audit') {
      setAuditDocumentFilter(null);
    }
    setSection(next);
    setMobileNavOpen(false);
    setFeedback(null);
  };

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="h-16 px-5 border-b border-slate-200 flex items-center justify-between">
        <button
          type="button"
          onClick={() => selectSection('owned')}
          className="text-base font-bold tracking-tight text-slate-900 flex items-center gap-2.5 whitespace-nowrap shrink-0"
        >
          <ShieldCheck className="w-5 h-5 text-blue-700" aria-hidden="true" />
          <span>TrustVault</span>
        </button>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close menu"
          className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 rounded"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 p-3 space-y-1" aria-label="Vault navigation">
        {navItems.map((item) => {
          const active = !shareTokenRoute && section === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => selectSection(item.id)}
              className={`w-full px-3 py-2.5 rounded-md text-sm font-medium flex items-center justify-between gap-3 transition-colors whitespace-nowrap ${
                active
                  ? 'bg-slate-100 text-slate-900'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'
              }`}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <span className={active ? 'text-blue-700' : 'text-slate-400'}>{item.icon}</span>
                <span className="truncate">{item.label}</span>
              </span>
              {typeof item.count === 'number' && (
                <span className="text-xs font-mono tabular-nums text-slate-500">{item.count}</span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-200 space-y-3">
        <div className="min-w-0">
          <p className="text-sm font-medium text-slate-900 truncate">{user.fullName}</p>
          <p className="text-xs text-slate-500 truncate">{user.email}</p>
          <p className="mt-1 text-xs text-slate-500">
            Role: <span className="font-medium text-slate-700">{user.role === 'admin' ? 'Administrator' : 'Member'}</span>
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="w-full px-3 py-2 text-xs font-medium text-slate-700 hover:text-slate-900 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap"
        >
          <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-50 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Sidebar Overlay */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-64 bg-white h-full border-r border-slate-200">{sidebarContent}</div>
          <div
            className="flex-1 bg-slate-900/40"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-6 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-1.5 text-slate-600 hover:text-slate-900 rounded"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 whitespace-nowrap shrink-0">Vault</span>
              <span className="text-slate-300" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-slate-900 truncate">
                {shareTokenRoute ? 'Shared Link' : sectionLabel[section]}
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowUploadModal(true)}
            className="px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <Upload className="w-4 h-4" aria-hidden="true" />
            <span>Upload Document</span>
          </button>
        </header>

        <main className="flex-1 p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-6">
          {feedback && (
            <div
              role={feedback.kind === 'error' ? 'alert' : 'status'}
              className={`p-3.5 rounded-md border text-sm flex items-center justify-between gap-4 ${
                feedback.kind === 'error'
                  ? 'bg-red-50 border-red-200 text-red-800'
                  : 'bg-white border-slate-200 text-slate-800'
              }`}
            >
              <span>{feedback.message}</span>
              <button
                type="button"
                onClick={() => setFeedback(null)}
                aria-label="Dismiss notification"
                className="p-1 text-slate-500 hover:text-slate-900 rounded shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {shareTokenRoute ? (
            <ShareLinkLanding
              token={shareTokenRoute}
              onBackToVault={() => {
                clearShareTokenRoute();
                setSection('shared');
              }}
              onOpenViewer={(token, title) => setViewerTarget({ shareToken: token, title })}
            />
          ) : section === 'audit' ? (
            <AuditTrailView
              ownedDocuments={user.role === 'admin' ? adminAllDocs : ownedDocs}
              isAdmin={user.role === 'admin'}
              initialDocumentId={auditDocumentFilter}
            />
          ) : (
            <>
              <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight text-slate-900">
                    {sectionLabel[section]}
                  </h1>
                  <p className="mt-1 text-sm text-slate-600">
                    {section === 'owned'
                      ? 'Files you uploaded remain private until you grant access to specific colleagues.'
                      : section === 'shared'
                        ? 'Documents colleagues shared with your account. Every open and download is checked live on the server.'
                        : 'Administrator view of all active documents stored in TrustVault.'}
                  </p>
                </div>

                <div className="relative w-full sm:w-72">
                  <Search
                    className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search documents..."
                    className="w-full pl-9 pr-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700"
                  />
                </div>
              </div>

              {section === 'owned' || section === 'admin_all' ? (
                <OwnedDocumentsTable
                  documents={section === 'owned' ? filteredOwned : filteredAdminAll}
                  loading={loadingDocs}
                  showOwnerColumn={section === 'admin_all'}
                  busyDownloadId={busyDownloadId}
                  onUploadClick={() => setShowUploadModal(true)}
                  onView={(doc) => setViewerTarget({ documentId: doc.id, title: doc.title })}
                  onDownload={(doc) => void handleDownload(doc.id)}
                  onManageShares={(doc) => setShareDrawerDoc(doc)}
                  onViewAudit={(doc) => {
                    setAuditDocumentFilter(doc.id);
                    setSection('audit');
                  }}
                  onRequestDelete={(doc) => setConfirmDeleteDoc(doc)}
                />
              ) : (
                <SharedDocumentsTable
                  documents={filteredShared}
                  loading={loadingDocs}
                  busyDownloadId={busyDownloadId}
                  onView={(doc) => setViewerTarget({ documentId: doc.id, title: doc.title })}
                  onDownload={(doc) => void handleDownload(doc.id)}
                />
              )}
            </>
          )}
        </main>
      </div>

      {showUploadModal && (
        <UploadModal
          onClose={() => setShowUploadModal(false)}
          onUploaded={(doc) => {
            setShowUploadModal(false);
            setSection('owned');
            setFeedback({
              kind: 'info',
              message: `Uploaded "${doc.title}" privately. Use Share to grant colleague access.`,
            });
            void loadDocuments(user);
          }}
        />
      )}

      {shareDrawerDoc && (
        <ShareDrawer
          document={shareDrawerDoc}
          onClose={() => setShareDrawerDoc(null)}
          onChanged={() => {
            void loadDocuments(user);
          }}
        />
      )}

      {viewerTarget && (
        <DocumentViewerModal target={viewerTarget} onClose={() => setViewerTarget(null)} />
      )}

      {confirmDeleteDoc && (
        <div
          className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-confirm-title"
        >
          <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <h2 id="delete-confirm-title" className="text-base font-semibold text-slate-900">
              Delete document permanently?
            </h2>
            <p className="text-sm text-slate-600">
              Deleting <span className="font-medium text-slate-900">{confirmDeleteDoc.title}</span>{' '}
              removes the stored file from disk and immediately revokes every active share. Historical
              audit log entries remain preserved.
            </p>
            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setConfirmDeleteDoc(null)}
                className="px-4 py-2 text-sm font-medium text-slate-700 hover:text-slate-900 rounded-md whitespace-nowrap"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleConfirmDelete()}
                className="px-4 py-2 text-sm font-medium text-white bg-red-700 hover:bg-red-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
              >
                {deleting ? 'Deleting...' : 'Delete Document'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

interface OwnedDocumentsTableProps {
  documents: OwnedDocument[];
  loading: boolean;
  showOwnerColumn: boolean;
  busyDownloadId: string | null;
  onUploadClick: () => void;
  onView: (doc: OwnedDocument) => void;
  onDownload: (doc: OwnedDocument) => void;
  onManageShares: (doc: OwnedDocument) => void;
  onViewAudit: (doc: OwnedDocument) => void;
  onRequestDelete: (doc: OwnedDocument) => void;
}

function OwnedDocumentsTable({
  documents,
  loading,
  showOwnerColumn,
  busyDownloadId,
  onUploadClick,
  onView,
  onDownload,
  onManageShares,
  onViewAudit,
  onRequestDelete,
}: OwnedDocumentsTableProps) {
  if (loading) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="h-11 bg-slate-100 rounded animate-pulse" />
        ))}
      </div>
    );
  }

  if (documents.length === 0) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg py-16 px-6 text-center">
        <FileLock2 className="w-8 h-8 text-slate-400 mx-auto mb-3" aria-hidden="true" />
        <h2 className="text-base font-semibold text-slate-900">No documents in your vault yet</h2>
        <p className="mt-1 text-sm text-slate-500 max-w-md mx-auto">
          Upload a confidential file to store it privately on the server and control exactly who can
          view or download it.
        </p>
        <button
          type="button"
          onClick={onUploadClick}
          className="mt-5 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors inline-flex items-center gap-2 whitespace-nowrap"
        >
          <Upload className="w-4 h-4" aria-hidden="true" />
          <span>Upload First Document</span>
        </button>
      </div>
    );
  }

  return (
    <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
              <th className="py-3 px-4">Document</th>
              {showOwnerColumn && <th className="py-3 px-4">Owner</th>}
              <th className="py-3 px-4 text-right">Size</th>
              <th className="py-3 px-4">Sharing</th>
              <th className="py-3 px-4">Uploaded</th>
              <th className="py-3 px-4 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-sm">
            {documents.map((doc) => (
              <tr key={doc.id} className="hover:bg-slate-50/80 transition-colors">
                <td className="py-3 px-4 min-w-[220px] max-w-[340px]">
                  <p className="font-medium text-slate-900 truncate">{doc.title}</p>
                  <p className="text-xs text-slate-500 truncate">{doc.originalFilename}</p>
                </td>
                {showOwnerColumn && (
                  <td className="py-3 px-4 text-xs text-slate-600 whitespace-nowrap">
                    {doc.ownerEmail ?? '—'}
                  </td>
                )}
                <td className="py-3 px-4 text-right font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                  {formatBytes(doc.sizeBytes)}
                </td>
                <td className="py-3 px-4 text-xs whitespace-nowrap">
                  {doc.activeShareCount === 0 ? (
                    <span className="text-slate-500">Private</span>
                  ) : (
                    <span className="text-blue-700 font-medium tabular-nums">
                      Shared with {doc.activeShareCount}{' '}
                      {doc.activeShareCount === 1 ? 'person' : 'people'}
                    </span>
                  )}
                </td>
                <td className="py-3 px-4 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                  {formatShortDate(doc.createdAt)}
                </td>
                <td className="py-3 px-4 text-right whitespace-nowrap">
                  <div className="inline-flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => onView(doc)}
                      className="px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 hover:bg-slate-100 rounded transition-colors inline-flex items-center gap-1"
                    >
                      <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>View</span>
                    </button>
                    <button
                      type="button"
                      disabled={busyDownloadId === doc.id}
                      onClick={() => onDownload(doc)}
                      className="px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 hover:bg-slate-100 rounded transition-colors inline-flex items-center gap-1"
                    >
                      <Download className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Download</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => onManageShares(doc)}
                      className="px-2.5 py-1.5 text-xs font-medium text-blue-700 hover:text-blue-900 hover:bg-blue-50 rounded transition-colors inline-flex items-center gap-1"
                    >
                      <Share2 className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Share</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => onViewAudit(doc)}
                      className="px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 hover:bg-slate-100 rounded transition-colors inline-flex items-center gap-1"
                    >
                      <History className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Audit</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => onRequestDelete(doc)}
                      aria-label={`Delete ${doc.title}`}
                      className="p-1.5 text-slate-400 hover:text-red-700 hover:bg-red-50 rounded transition-colors"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

interface SharedDocumentsTableProps {
  documents: SharedDocument[];
  loading: boolean;
  busyDownloadId: string | null;
  onView: (doc: SharedDocument) => void;
  onDownload: (doc: SharedDocument) => void;
}

function SharedDocumentsTable({
  documents,
  loading,
  busyDownloadId,
  onView,
  onDownload,
}: SharedDocumentsTableProps) {
  if (loading) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-4 space-y-3">
        {Array.from({ length: 3 }).map((_, i) => (
          <div key={i} className="h-11 bg-slate-100 rounded animate-pulse" />
        ))}
      </div>
    );
  }

  if (documents.length === 0) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg py-16 px-6 text-center">
        <Users className="w-8 h-8 text-slate-400 mx-auto mb-3" aria-hidden="true" />
        <h2 className="text-base font-semibold text-slate-900">No documents shared with you</h2>
        <p className="mt-1 text-sm text-slate-500 max-w-md mx-auto">
          When a colleague shares a document with your email address, it will appear here with your
          assigned permission level.
        </p>
      </div>
    );
  }

  return (
    <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
              <th className="py-3 px-4">Document</th>
              <th className="py-3 px-4">Owner</th>
              <th className="py-3 px-4 text-right">Size</th>
              <th className="py-3 px-4">Permission</th>
              <th className="py-3 px-4">Shared</th>
              <th className="py-3 px-4 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-sm">
            {documents.map((doc) => (
              <tr key={doc.id} className="hover:bg-slate-50/80 transition-colors">
                <td className="py-3 px-4 min-w-[220px] max-w-[340px]">
                  <p className="font-medium text-slate-900 truncate">{doc.title}</p>
                  <p className="text-xs text-slate-500 truncate">{doc.originalFilename}</p>
                </td>
                <td className="py-3 px-4 text-xs text-slate-600 whitespace-nowrap">
                  <span className="text-slate-900 font-medium">{doc.ownerName}</span>
                  <span className="text-slate-400"> · </span>
                  <span>{doc.ownerEmail}</span>
                </td>
                <td className="py-3 px-4 text-right font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                  {formatBytes(doc.sizeBytes)}
                </td>
                <td className="py-3 px-4 text-xs whitespace-nowrap">
                  <span
                    className={
                      doc.permission === 'download'
                        ? 'text-emerald-700 font-medium'
                        : 'text-amber-700 font-medium'
                    }
                  >
                    {formatPermissionLabel(doc.permission)}
                  </span>
                </td>
                <td className="py-3 px-4 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                  {formatShortDate(doc.sharedAt)}
                </td>
                <td className="py-3 px-4 text-right whitespace-nowrap">
                  <div className="inline-flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => onView(doc)}
                      className="px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 hover:bg-slate-100 rounded transition-colors inline-flex items-center gap-1"
                    >
                      <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>View</span>
                    </button>
                    {doc.permission === 'download' && (
                      <button
                        type="button"
                        disabled={busyDownloadId === doc.id}
                        onClick={() => onDownload(doc)}
                        className="px-2.5 py-1.5 text-xs font-medium text-blue-700 hover:text-blue-900 hover:bg-blue-50 rounded transition-colors inline-flex items-center gap-1"
                      >
                        <Download className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Download</span>
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
