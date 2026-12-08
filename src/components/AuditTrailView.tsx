import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search, ShieldCheck, ShieldAlert } from 'lucide-react';
import { ApiError, api } from '../lib/api';
import { formatActionLabel, formatUtcTimestamp, shortHash } from '../lib/format';
import type { AuditChainVerification, AuditEntry, OwnedDocument } from '../types/vault';

interface AuditTrailViewProps {
  ownedDocuments: OwnedDocument[];
  isAdmin: boolean;
  initialDocumentId?: string | null;
}

const ACTION_FILTERS = [
  { value: '', label: 'All actions' },
  { value: 'upload', label: 'Uploaded' },
  { value: 'share', label: 'Shared' },
  { value: 'share_update', label: 'Permission updated' },
  { value: 'revoke', label: 'Access revoked' },
  { value: 'view', label: 'Viewed' },
  { value: 'download', label: 'Downloaded' },
  { value: 'delete', label: 'Deleted' },
  { value: 'access_denied', label: 'Access denied' },
  { value: 'login', label: 'Signed in' },
  { value: 'login_failed', label: 'Sign-in failed' },
];

function summarizeDetails(entry: AuditEntry): string {
  const parts: string[] = [];
  if (entry.targetEmail) {
    parts.push(`Target: ${entry.targetEmail}`);
  }
  const d = entry.details;
  if (typeof d.permission === 'string') {
    parts.push(`Level: ${d.permission}`);
  }
  if (typeof d.revokedPermission === 'string') {
    parts.push(`Previous: ${d.revokedPermission}`);
  }
  if (typeof d.via === 'string') {
    parts.push(`Via: ${d.via.replace('_', ' ')}`);
  }
  if (typeof d.reason === 'string') {
    parts.push(`Reason: ${d.reason.replace(/_/g, ' ')}`);
  }
  return parts.join(' · ') || '—';
}

function actionTextClass(action: string): string {
  if (action === 'access_denied' || action === 'login_failed' || action === 'revoke' || action === 'delete') {
    return 'text-red-700 font-medium';
  }
  if (action === 'share' || action === 'share_update' || action === 'upload') {
    return 'text-blue-700 font-medium';
  }
  if (action === 'download' || action === 'view') {
    return 'text-slate-900 font-medium';
  }
  return 'text-slate-700';
}

export function AuditTrailView({
  ownedDocuments,
  isAdmin,
  initialDocumentId = null,
}: AuditTrailViewProps) {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionFilter, setActionFilter] = useState('');
  const [documentFilter, setDocumentFilter] = useState(initialDocumentId ?? '');
  const [searchQuery, setSearchQuery] = useState('');
  const [verification, setVerification] = useState<AuditChainVerification | null>(null);
  const [verifying, setVerifying] = useState(false);

  useEffect(() => {
    if (initialDocumentId !== null) {
      setDocumentFilter(initialDocumentId);
    }
  }, [initialDocumentId]);

  const loadAudit = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getAuditLog({
        documentId: documentFilter || undefined,
        action: actionFilter || undefined,
        limit: 250,
      });
      setEntries(res.entries);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load audit trail.');
    } finally {
      setLoading(false);
    }
  }, [actionFilter, documentFilter]);

  const handleVerifyChain = useCallback(async () => {
    setVerifying(true);
    try {
      const res = await api.verifyAuditChain();
      setVerification(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Chain verification failed.');
    } finally {
      setVerifying(false);
    }
  }, []);

  useEffect(() => {
    void loadAudit();
  }, [loadAudit]);

  useEffect(() => {
    void handleVerifyChain();
  }, [handleVerifyChain]);

  const filteredEntries = entries.filter((entry) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      entry.actorEmail.toLowerCase().includes(q) ||
      (entry.documentTitle ?? '').toLowerCase().includes(q) ||
      (entry.targetEmail ?? '').toLowerCase().includes(q) ||
      entry.action.toLowerCase().includes(q) ||
      entry.entryHash.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            {verification && !verification.valid ? (
              <ShieldAlert className="w-5 h-5 text-red-700 shrink-0" aria-hidden="true" />
            ) : (
              <ShieldCheck className="w-5 h-5 text-emerald-700 shrink-0" aria-hidden="true" />
            )}
            <h2 className="text-sm font-semibold text-slate-900">
              {verification
                ? verification.valid
                  ? 'Hash chain verified — no gaps or edits detected'
                  : `Integrity alert at sequence #${verification.brokenAtSeq}`
                : 'Append-only audit ledger'}
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {verification ? (
              <>
                {verification.totalEntries} chained entries · Head SHA-256{' '}
                {shortHash(verification.headHash, 16)} · Scope:{' '}
                {isAdmin ? 'All system events' : 'Your owned documents & account'}
              </>
            ) : (
              'Verifying SHA-256 audit chain...'
            )}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={verifying}
            onClick={() => void handleVerifyChain()}
            className="px-3.5 py-2 text-xs font-medium text-slate-700 hover:text-slate-900 bg-white border border-slate-300 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            {verifying ? 'Verifying...' : 'Verify Chain Integrity'}
          </button>
          <button
            type="button"
            onClick={() => void loadAudit()}
            className="px-3.5 py-2 text-xs font-medium text-slate-700 hover:text-slate-900 bg-white border border-slate-300 rounded-md transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div className="flex flex-col md:flex-row items-stretch md:items-center gap-3">
        <div className="relative flex-1">
          <Search
            className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by actor, document, target email, or hash..."
            className="w-full pl-9 pr-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700"
          />
        </div>

        <select
          aria-label="Filter by document"
          value={documentFilter}
          onChange={(e) => setDocumentFilter(e.target.value)}
          className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-700"
        >
          <option value="">All documents</option>
          {ownedDocuments.map((doc) => (
            <option key={doc.id} value={doc.id}>
              {doc.title}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by action"
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-700"
        >
          {ACTION_FILTERS.map((f) => (
            <option key={f.value} value={f.value}>
              {f.label}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div
          role="alert"
          className="p-3 rounded-md bg-red-50 border border-red-200 text-sm text-red-800"
        >
          {error}
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-3 px-4 font-mono">Seq</th>
                <th className="py-3 px-4">Timestamp (UTC)</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-4">Action</th>
                <th className="py-3 px-4">Document</th>
                <th className="py-3 px-4">Details</th>
                <th className="py-3 px-4 font-mono text-right">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {loading ? (
                Array.from({ length: 5 }).map((_, idx) => (
                  <tr key={idx}>
                    <td colSpan={7} className="py-3 px-4">
                      <div className="h-5 bg-slate-100 rounded animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : filteredEntries.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 px-4 text-center text-sm text-slate-500">
                    No matching audit entries recorded yet.
                  </td>
                </tr>
              ) : (
                filteredEntries.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      #{entry.seq}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                      {formatUtcTimestamp(entry.createdAt)}
                    </td>
                    <td className="py-2.5 px-4 text-slate-900 whitespace-nowrap max-w-[200px] truncate">
                      {entry.actorEmail}
                    </td>
                    <td className={`py-2.5 px-4 whitespace-nowrap ${actionTextClass(entry.action)}`}>
                      {formatActionLabel(entry.action)}
                    </td>
                    <td className="py-2.5 px-4 text-slate-700 max-w-[200px] truncate">
                      {entry.documentTitle ?? '—'}
                    </td>
                    <td className="py-2.5 px-4 text-xs text-slate-600 max-w-[260px] truncate">
                      {summarizeDetails(entry)}
                    </td>
                    <td
                      className="py-2.5 px-4 font-mono text-xs text-slate-500 text-right tabular-nums whitespace-nowrap"
                      title={entry.entryHash}
                    >
                      {shortHash(entry.entryHash, 12)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <p className="text-xs text-slate-500">
        Append-only enforcement: update and delete requests are rejected by both the API (HTTP 405)
        and SQLite triggers, and every row is linked to its predecessor via SHA-256.
      </p>
    </div>
  );
}
