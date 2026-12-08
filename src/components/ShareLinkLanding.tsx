import React, { useEffect, useState } from 'react';
import { ArrowLeft, Download, Eye, ShieldAlert } from 'lucide-react';
import { ApiError, api } from '../lib/api';
import { formatBytes, formatPermissionLabel, formatShortDate } from '../lib/format';
import type { DocumentMetadata } from '../types/vault';

interface ShareLinkLandingProps {
  token: string;
  onBackToVault: () => void;
  onOpenViewer: (token: string, title: string) => void;
}

export function ShareLinkLanding({
  token,
  onBackToVault,
  onOpenViewer,
}: ShareLinkLandingProps) {
  const [doc, setDoc] = useState<DocumentMetadata | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    let active = true;
    async function resolveToken() {
      setLoading(true);
      setError(null);
      try {
        const res = await api.getShareTokenMetadata(token);
        if (active) setDoc(res.document);
      } catch (err) {
        if (active) {
          setError(err instanceof ApiError ? err.message : 'Access to this share link was refused.');
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    void resolveToken();
    return () => {
      active = false;
    };
  }, [token]);

  const handleDownload = async () => {
    if (!doc) return;
    setError(null);
    setDownloading(true);
    try {
      const { blob, filename } = await api.fetchDocumentBlob({ shareToken: token }, 'download');
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Download refused by server.');
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto py-8 space-y-6">
      <button
        type="button"
        onClick={onBackToVault}
        className="inline-flex items-center gap-2 text-sm font-medium text-slate-600 hover:text-slate-900 transition-colors"
      >
        <ArrowLeft className="w-4 h-4" aria-hidden="true" />
        <span>Back to Vault</span>
      </button>

      {loading ? (
        <div className="bg-white border border-slate-200 rounded-lg p-8 text-sm text-slate-500">
          Verifying share link authorization on server...
        </div>
      ) : error && !doc ? (
        <div className="bg-white border border-red-200 rounded-lg p-8 space-y-3">
          <div className="flex items-center gap-2.5 text-red-700">
            <ShieldAlert className="w-5 h-5" aria-hidden="true" />
            <h2 className="text-base font-semibold">Access Denied</h2>
          </div>
          <p className="text-sm text-slate-700">{error}</p>
          <p className="text-xs text-slate-500">
            This denial has been recorded in the document audit trail.
          </p>
        </div>
      ) : doc ? (
        <div className="bg-white border border-slate-200 rounded-lg p-8 space-y-6">
          <div>
            <p className="text-xs text-slate-500">
              Shared by {doc.ownerName} ({doc.ownerEmail}) · Uploaded {formatShortDate(doc.createdAt)}
            </p>
            <h2 className="mt-2 text-2xl font-bold text-slate-900">{doc.title}</h2>
            {doc.description && <p className="mt-2 text-sm text-slate-600">{doc.description}</p>}
          </div>

          <div className="pt-4 border-t border-slate-200 grid grid-cols-1 sm:grid-cols-3 gap-4 text-sm">
            <div>
              <p className="text-xs text-slate-500">File</p>
              <p className="mt-0.5 font-medium text-slate-900 truncate">{doc.originalFilename}</p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Size</p>
              <p className="mt-0.5 font-mono tabular-nums text-slate-900">
                {formatBytes(doc.sizeBytes)}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Your Access</p>
              <p className="mt-0.5 font-medium text-slate-900">
                {formatPermissionLabel(doc.effectivePermission)}
              </p>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-md bg-red-50 border border-red-200 text-sm text-red-800"
            >
              {error}
            </div>
          )}

          <div className="pt-4 border-t border-slate-200 flex items-center gap-3">
            <button
              type="button"
              onClick={() => onOpenViewer(token, doc.title)}
              className="px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors inline-flex items-center gap-2 whitespace-nowrap"
            >
              <Eye className="w-4 h-4" aria-hidden="true" />
              <span>View Document</span>
            </button>

            {doc.effectivePermission !== 'view' && (
              <button
                type="button"
                disabled={downloading}
                onClick={() => void handleDownload()}
                className="px-4 py-2 text-sm font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors inline-flex items-center gap-2 whitespace-nowrap"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                <span>{downloading ? 'Downloading...' : 'Download File'}</span>
              </button>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
