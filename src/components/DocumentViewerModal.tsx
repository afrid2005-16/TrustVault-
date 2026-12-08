import React, { useEffect, useState } from 'react';
import { Download, FileText, X } from 'lucide-react';
import { ApiError, api } from '../lib/api';
import { formatBytes, formatPermissionLabel, shortHash } from '../lib/format';
import type { DocumentPreview } from '../types/vault';

interface DocumentViewerModalProps {
  target: { documentId?: string; shareToken?: string; title?: string };
  onClose: () => void;
}

export function DocumentViewerModal({ target, onClose }: DocumentViewerModalProps) {
  const [preview, setPreview] = useState<DocumentPreview | null>(null);
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let createdObjectUrl: string | null = null;

    async function load() {
      setLoading(true);
      setError(null);
      setDownloadError(null);
      try {
        const meta = await api.getDocumentPreview(target);
        if (!active) return;
        setPreview(meta);

        if (meta.previewKind === 'image' || meta.previewKind === 'pdf') {
          const { blob } = await api.fetchDocumentBlob(target, 'view');
          if (!active) return;
          createdObjectUrl = URL.createObjectURL(blob);
          setBlobUrl(createdObjectUrl);
        }
      } catch (err) {
        if (!active) return;
        setError(err instanceof ApiError ? err.message : 'Unable to open document.');
      } finally {
        if (active) setLoading(false);
      }
    }

    void load();

    return () => {
      active = false;
      if (createdObjectUrl) {
        URL.revokeObjectURL(createdObjectUrl);
      }
    };
  }, [target.documentId, target.shareToken]);

  const handleDownload = async () => {
    setDownloadError(null);
    setDownloading(true);
    try {
      const { blob, filename } = await api.fetchDocumentBlob(target, 'download');
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setDownloadError(err instanceof ApiError ? err.message : 'Download refused by server.');
    } finally {
      setDownloading(false);
    }
  };

  const canDownload =
    preview !== null &&
    (preview.effectivePermission === 'owner' ||
      preview.effectivePermission === 'admin' ||
      preview.effectivePermission === 'download');

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="viewer-modal-title"
    >
      <div className="w-full max-w-4xl h-[85vh] bg-white border border-slate-200 rounded-lg flex flex-col overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 id="viewer-modal-title" className="text-base font-semibold text-slate-900 truncate">
              {preview?.title ?? target.title ?? 'Document Viewer'}
            </h2>
            {preview && (
              <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500">
                <span className="truncate max-w-xs">{preview.originalFilename}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">{formatBytes(preview.sizeBytes)}</span>
                <span aria-hidden="true">·</span>
                <span className="font-medium text-slate-700">
                  {formatPermissionLabel(preview.effectivePermission)}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono">SHA-256 {shortHash(preview.sha256Hash, 12)}</span>
              </div>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {canDownload && (
              <button
                type="button"
                disabled={downloading}
                onClick={() => void handleDownload()}
                className="px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{downloading ? 'Downloading...' : 'Download File'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close document viewer"
              className="p-2 text-slate-500 hover:text-slate-900 rounded-md transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {downloadError && (
          <div
            role="alert"
            className="mx-6 mt-4 p-3 rounded-md bg-red-50 border border-red-200 text-sm text-red-800"
          >
            {downloadError}
          </div>
        )}

        <div className="flex-1 overflow-auto bg-slate-50 p-6">
          {loading ? (
            <div className="h-full flex items-center justify-center text-sm text-slate-500">
              Verifying server authorization and loading document...
            </div>
          ) : error ? (
            <div className="max-w-md mx-auto mt-16 bg-white border border-red-200 rounded-lg p-6 text-center">
              <p className="text-sm font-semibold text-red-800">Access Refused</p>
              <p className="mt-2 text-sm text-slate-600">{error}</p>
            </div>
          ) : preview?.previewKind === 'text' ? (
            <pre className="w-full min-h-full bg-white border border-slate-200 rounded-md p-6 text-sm font-mono text-slate-800 whitespace-pre-wrap break-words leading-relaxed">
              {preview.textContent ?? ''}
            </pre>
          ) : preview?.previewKind === 'image' && blobUrl ? (
            <div className="flex items-center justify-center min-h-full bg-white border border-slate-200 rounded-md p-6">
              <img
                src={blobUrl}
                alt={preview.title}
                referrerPolicy="no-referrer"
                className="max-w-full max-h-[65vh] object-contain"
              />
            </div>
          ) : preview?.previewKind === 'pdf' && blobUrl ? (
            <iframe
              src={blobUrl}
              title={preview.title}
              className="w-full h-full min-h-[60vh] bg-white border border-slate-200 rounded-md"
            />
          ) : (
            <div className="max-w-md mx-auto mt-16 bg-white border border-slate-200 rounded-lg p-6 text-center">
              <FileText className="w-8 h-8 text-slate-400 mx-auto mb-3" aria-hidden="true" />
              <p className="text-sm font-semibold text-slate-900">
                Inline preview is not available for this file type
              </p>
              <p className="mt-1 text-sm text-slate-600">
                {canDownload
                  ? 'Use Download File above to save a local copy.'
                  : 'Your current access level is view-only, so direct file downloads are disabled on the server.'}
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
