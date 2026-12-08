import React, { useCallback, useEffect, useState } from 'react';
import { Check, Copy, UserPlus, X } from 'lucide-react';
import { ApiError, api } from '../lib/api';
import { formatUtcTimestamp } from '../lib/format';
import type { OwnedDocument, ShareRecord } from '../types/vault';

interface ShareDrawerProps {
  document: OwnedDocument;
  onClose: () => void;
  onChanged: () => void;
}

export function ShareDrawer({ document: doc, onClose, onChanged }: ShareDrawerProps) {
  const [shares, setShares] = useState<ShareRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [email, setEmail] = useState('');
  const [permission, setPermission] = useState<'view' | 'download'>('view');
  const [submitting, setSubmitting] = useState(false);
  const [busyUserId, setBusyUserId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadShares = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDocumentShares(doc.id);
      setShares(res.shares);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load access list.');
    } finally {
      setLoading(false);
    }
  }, [doc.id]);

  useEffect(() => {
    void loadShares();
  }, [loadShares]);

  const handleGrant = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);

    try {
      await api.grantShare(doc.id, { email, permission });
      setEmail('');
      setNotice(`Access granted (${permission === 'download' ? 'View & Download' : 'View only'}).`);
      await loadShares();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to grant access.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleUpdatePermission = async (userId: string, nextPermission: 'view' | 'download') => {
    setError(null);
    setNotice(null);
    setBusyUserId(userId);
    try {
      await api.updateSharePermission(doc.id, userId, nextPermission);
      setNotice('Permission level updated.');
      await loadShares();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to update permission.');
    } finally {
      setBusyUserId(null);
    }
  };

  const handleRevoke = async (userId: string, recipientEmail: string) => {
    setError(null);
    setNotice(null);
    setBusyUserId(userId);
    try {
      await api.revokeShare(doc.id, userId);
      setNotice(`Revoked access for ${recipientEmail}. All links and IDs are now refused.`);
      await loadShares();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to revoke access.');
    } finally {
      setBusyUserId(null);
    }
  };

  const handleCopyShareLink = async (share: ShareRecord) => {
    if (!share.shareToken) return;
    const url = `${window.location.origin}/share/${share.shareToken}`;
    try {
      await navigator.clipboard.writeText(url);
      setCopiedId(share.id);
      setTimeout(() => setCopiedId((prev) => (prev === share.id ? null : prev)), 2000);
    } catch {
      setNotice(`Share link: ${url}`);
    }
  };

  const activeShares = shares.filter((s) => s.revokedAt === null);
  const revokedShares = shares.filter((s) => s.revokedAt !== null);

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="share-drawer-title"
    >
      <div className="w-full max-w-xl bg-white h-full border-l border-slate-200 flex flex-col">
        <div className="px-6 py-4 border-b border-slate-200 flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h2 id="share-drawer-title" className="text-base font-semibold text-slate-900 truncate">
              Manage Access
            </h2>
            <p className="mt-0.5 text-sm text-slate-500 truncate">{doc.title}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close access panel"
            className="p-1.5 text-slate-500 hover:text-slate-900 rounded-md transition-colors shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-8">
          <form onSubmit={handleGrant} className="space-y-4">
            <div>
              <label htmlFor="share-email" className="block text-sm font-medium text-slate-700 mb-1.5">
                Colleague email
              </label>
              <input
                id="share-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="colleague@company.com"
                className="w-full px-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
              />
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div
                className="inline-flex items-center p-1 bg-slate-100 rounded-md self-start"
                role="radiogroup"
                aria-label="Permission level"
              >
                <button
                  type="button"
                  role="radio"
                  aria-checked={permission === 'view'}
                  onClick={() => setPermission('view')}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    permission === 'view'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  View only
                </button>
                <button
                  type="button"
                  role="radio"
                  aria-checked={permission === 'download'}
                  onClick={() => setPermission('download')}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    permission === 'download'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  View & Download
                </button>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
              >
                <UserPlus className="w-4 h-4" aria-hidden="true" />
                <span>{submitting ? 'Granting...' : 'Grant Access'}</span>
              </button>
            </div>
          </form>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-md bg-red-50 border border-red-200 text-sm text-red-800"
            >
              {error}
            </div>
          )}

          {notice && (
            <div className="p-3 rounded-md bg-slate-100 border border-slate-200 text-sm text-slate-800">
              {notice}
            </div>
          )}

          <div className="pt-6 border-t border-slate-200">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-slate-900">Active recipients</h3>
              <span className="text-xs text-slate-500 font-mono tabular-nums">
                {activeShares.length} active
              </span>
            </div>

            {loading ? (
              <div className="space-y-2">
                <div className="h-11 bg-slate-100 rounded animate-pulse" />
                <div className="h-11 bg-slate-100 rounded animate-pulse" />
              </div>
            ) : activeShares.length === 0 ? (
              <p className="text-sm text-slate-500 py-4">
                This document is currently private. No colleagues have active access.
              </p>
            ) : (
              <div className="divide-y divide-slate-200 border-t border-b border-slate-200">
                {activeShares.map((share) => {
                  const isBusy = busyUserId === share.userId;
                  return (
                    <div
                      key={share.id}
                      className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-slate-900 truncate">
                          {share.recipientName}
                        </p>
                        <p className="text-xs text-slate-500 truncate">{share.recipientEmail}</p>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <select
                          aria-label={`Permission for ${share.recipientEmail}`}
                          value={share.permission}
                          disabled={isBusy}
                          onChange={(e) =>
                            void handleUpdatePermission(
                              share.userId,
                              e.target.value as 'view' | 'download'
                            )
                          }
                          className="px-2.5 py-1.5 text-xs font-medium bg-white border border-slate-300 rounded text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-700"
                        >
                          <option value="view">View only</option>
                          <option value="download">View & Download</option>
                        </select>

                        {share.shareToken && (
                          <button
                            type="button"
                            onClick={() => void handleCopyShareLink(share)}
                            title="Copy recipient-bound share link"
                            className="px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 border border-slate-300 rounded inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                          >
                            {copiedId === share.id ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-700" aria-hidden="true" />
                                <span>Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>Copy Link</span>
                              </>
                            )}
                          </button>
                        )}

                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleRevoke(share.userId, share.recipientEmail)}
                          className="px-2.5 py-1.5 text-xs font-medium text-red-700 hover:text-red-900 border border-red-200 hover:border-red-300 rounded transition-colors whitespace-nowrap shrink-0"
                        >
                          Revoke
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {revokedShares.length > 0 && (
            <div className="pt-6 border-t border-slate-200">
              <h3 className="text-sm font-semibold text-slate-900 mb-3">Revoked history</h3>
              <div className="divide-y divide-slate-200 border-t border-b border-slate-200">
                {revokedShares.map((share) => (
                  <div key={share.id} className="py-3 flex items-center justify-between gap-4">
                    <div className="min-w-0">
                      <p className="text-sm text-slate-600 truncate">{share.recipientEmail}</p>
                      <p className="text-xs text-slate-400 font-mono tabular-nums">
                        Revoked {share.revokedAt ? formatUtcTimestamp(share.revokedAt) : ''}
                      </p>
                    </div>
                    <span className="text-xs font-medium text-red-700 whitespace-nowrap shrink-0">
                      Revoked
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
