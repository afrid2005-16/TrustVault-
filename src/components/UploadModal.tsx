import React, { useRef, useState } from 'react';
import { Upload, X } from 'lucide-react';
import { ApiError, api } from '../lib/api';
import { formatBytes } from '../lib/format';
import type { OwnedDocument } from '../types/vault';

interface UploadModalProps {
  onClose: () => void;
  onUploaded: (doc: OwnedDocument) => void;
}

export function UploadModal({ onClose, onUploaded }: UploadModalProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleFileChange = (selected: File | null) => {
    setError(null);
    if (!selected) {
      setFile(null);
      return;
    }
    if (selected.size === 0) {
      setError('Cannot upload an empty file.');
      return;
    }
    if (selected.size > 10 * 1024 * 1024) {
      setError('File exceeds the 10 MB maximum upload limit.');
      return;
    }
    setFile(selected);
    if (!title.trim()) {
      setTitle(selected.name);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError('Choose a file to upload.');
      return;
    }
    setError(null);
    setSubmitting(true);

    try {
      const formData = new FormData();
      formData.append('file', file);
      if (title.trim()) formData.append('title', title.trim());
      if (description.trim()) formData.append('description', description.trim());

      const res = await api.uploadDocument(formData);
      onUploaded(res.document);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Upload failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="upload-modal-title"
    >
      <div className="w-full max-w-lg bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <h2 id="upload-modal-title" className="text-base font-semibold text-slate-900">
            Upload Confidential Document
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close upload dialog"
            className="p-1.5 text-slate-500 hover:text-slate-900 rounded-md transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-5">
          <div>
            <input
              ref={fileInputRef}
              type="file"
              onChange={(e) => handleFileChange(e.target.files?.[0] ?? null)}
              className="sr-only"
              id="vault-file-input"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                handleFileChange(e.dataTransfer.files?.[0] ?? null);
              }}
              className="w-full p-6 border border-dashed border-slate-300 hover:border-blue-700 rounded-md bg-slate-50 text-center transition-colors"
            >
              <Upload className="w-5 h-5 text-slate-500 mx-auto mb-2" aria-hidden="true" />
              {file ? (
                <div>
                  <p className="text-sm font-medium text-slate-900 truncate">{file.name}</p>
                  <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
                    {formatBytes(file.size)} · {file.type || 'application/octet-stream'}
                  </p>
                </div>
              ) : (
                <div>
                  <p className="text-sm font-medium text-slate-800">
                    Click to select or drop a file here
                  </p>
                  <p className="mt-1 text-xs text-slate-500">
                    Maximum size 10 MB · Stored privately outside the web root
                  </p>
                </div>
              )}
            </button>
          </div>

          <div>
            <label htmlFor="upload-title" className="block text-sm font-medium text-slate-700 mb-1.5">
              Document title
            </label>
            <input
              id="upload-title"
              type="text"
              maxLength={160}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Q4 Board Financial Summary"
              className="w-full px-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
            />
          </div>

          <div>
            <label
              htmlFor="upload-description"
              className="block text-sm font-medium text-slate-700 mb-1.5"
            >
              Notes (optional)
            </label>
            <textarea
              id="upload-description"
              rows={2}
              maxLength={500}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Internal classification or context for recipients"
              className="w-full px-3.5 py-2 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
            />
          </div>

          <p className="text-xs text-slate-500">
            Private by default: only you (and system administrators) can reach this file until you
            explicitly share it.
          </p>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-md bg-red-50 border border-red-200 text-sm text-red-800"
            >
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-200">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm font-medium text-slate-700 hover:text-slate-900 rounded-md transition-colors whitespace-nowrap"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || !file}
              className="px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
            >
              {submitting ? 'Uploading...' : 'Upload Document'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
