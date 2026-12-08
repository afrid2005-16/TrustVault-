import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { ApiError, api } from '../lib/api';
import type { AuthStatus, User } from '../types/vault';

interface AuthScreenProps {
  authStatus: AuthStatus;
  pendingShareToken: string | null;
  onAuthenticated: (user: User) => void;
}

type AuthTab = 'login' | 'signup' | 'bootstrap';

export function AuthScreen({
  authStatus,
  pendingShareToken,
  onAuthenticated,
}: AuthScreenProps) {
  const [tab, setTab] = useState<AuthTab>('login');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [bootstrapSecret, setBootstrapSecret] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      if (tab === 'login') {
        const res = await api.login({ email, password });
        onAuthenticated(res.user);
      } else if (tab === 'signup') {
        const res = await api.signup({ email, fullName, password });
        onAuthenticated(res.user);
      } else {
        const res = await api.bootstrapAdmin({
          email,
          fullName,
          password,
          bootstrapSecret: bootstrapSecret || undefined,
        });
        onAuthenticated(res.user);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Unable to reach the server. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col">
      <header className="w-full border-b border-slate-200 bg-white">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="/"
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 flex items-center gap-2.5"
          >
            <ShieldCheck className="w-5 h-5 text-blue-700" aria-hidden="true" />
            <span>TrustVault</span>
          </a>
          <div className="text-sm text-slate-500 whitespace-nowrap shrink-0">
            Confidential Document Control
          </div>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-12 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-between py-4">
            <div className="space-y-6">
              <h1 className="text-4xl font-bold tracking-tight text-slate-900 leading-tight">
                Access control enforced on the server, never on trust.
              </h1>
              <p className="text-base text-slate-600 leading-relaxed max-w-lg">
                Upload confidential files that stay private by default, grant view or download
                access to named colleagues, revoke any path immediately, and verify every access
                through an append-only audit ledger.
              </p>

              {pendingShareToken && (
                <div className="p-4 bg-white border border-slate-200 rounded-lg text-sm text-slate-700">
                  <p className="font-medium text-slate-900">Sign in to open shared document</p>
                  <p className="mt-1 text-slate-600">
                    Share links are bound to the authorized recipient account and verified on the
                    server before any file bytes are returned.
                  </p>
                </div>
              )}
            </div>

            <div className="mt-10 pt-8 border-t border-slate-200 grid grid-cols-1 sm:grid-cols-2 gap-6">
              <div>
                <p className="text-sm font-semibold text-slate-900">Immediate revocation</p>
                <p className="mt-1 text-sm text-slate-600">
                  Revoked document IDs and share links stop working on the next request with
                  no-store cache enforcement.
                </p>
              </div>
              <div>
                <p className="text-sm font-semibold text-slate-900">Tamper-evident ledger</p>
                <p className="mt-1 text-sm text-slate-600">
                  Every upload, share, view, download, revoke, and denied attempt is SHA-256
                  hash-chained and database-immutable.
                </p>
              </div>
            </div>
          </div>

          <div className="lg:col-span-6 bg-white border border-slate-200 rounded-lg p-8 flex flex-col justify-center">
            <div
              className="flex items-center gap-1 p-1 bg-slate-100 rounded-md mb-6"
              role="tablist"
              aria-label="Authentication mode"
            >
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'login'}
                onClick={() => {
                  setTab('login');
                  setError(null);
                }}
                className={`flex-1 px-3 py-2 text-sm font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  tab === 'login'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'signup'}
                onClick={() => {
                  setTab('signup');
                  setError(null);
                }}
                className={`flex-1 px-3 py-2 text-sm font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  tab === 'signup'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Create Account
              </button>
              {authStatus.needsAdminBootstrap && (
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === 'bootstrap'}
                  onClick={() => {
                    setTab('bootstrap');
                    setError(null);
                  }}
                  className={`flex-1 px-3 py-2 text-sm font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    tab === 'bootstrap'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Admin Setup
                </button>
              )}
            </div>

            <div className="mb-6">
              <h2 className="text-xl font-semibold text-slate-900">
                {tab === 'login'
                  ? 'Sign in to your vault'
                  : tab === 'signup'
                    ? 'Create a colleague account'
                    : 'Initialize administrator account'}
              </h2>
              <p className="mt-1 text-sm text-slate-600">
                {tab === 'login'
                  ? 'Sessions and passwords are verified on the server.'
                  : tab === 'signup'
                    ? 'Standard accounts can upload private files, share them, and inspect their own audit logs.'
                    : 'One-time setup to claim the first administrator role. This route locks permanently once completed.'}
              </p>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {tab !== 'login' && (
                <div>
                  <label htmlFor="auth-name" className="block text-sm font-medium text-slate-700 mb-1.5">
                    Full name
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    required
                    minLength={2}
                    maxLength={100}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Priya Nair"
                    className="w-full px-3.5 py-2.5 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
                  />
                </div>
              )}

              <div>
                <label htmlFor="auth-email" className="block text-sm font-medium text-slate-700 mb-1.5">
                  Work email
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@company.com"
                  className="w-full px-3.5 py-2.5 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
                />
              </div>

              <div>
                <label
                  htmlFor="auth-password"
                  className="block text-sm font-medium text-slate-700 mb-1.5"
                >
                  Password
                </label>
                <input
                  id="auth-password"
                  type="password"
                  required
                  minLength={tab === 'login' ? 1 : 8}
                  maxLength={128}
                  autoComplete={tab === 'login' ? 'current-password' : 'new-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={tab === 'login' ? 'Enter your password' : 'Minimum 8 characters'}
                  className="w-full px-3.5 py-2.5 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
                />
              </div>

              {tab === 'bootstrap' && authStatus.requiresBootstrapSecret && (
                <div>
                  <label
                    htmlFor="auth-bootstrap-secret"
                    className="block text-sm font-medium text-slate-700 mb-1.5"
                  >
                    Admin bootstrap secret
                  </label>
                  <input
                    id="auth-bootstrap-secret"
                    type="password"
                    required
                    value={bootstrapSecret}
                    onChange={(e) => setBootstrapSecret(e.target.value)}
                    placeholder="Configured ADMIN_BOOTSTRAP_SECRET"
                    className="w-full px-3.5 py-2.5 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
                  />
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="p-3 rounded-md bg-red-50 border border-red-200 text-sm text-red-800"
                >
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
              >
                <Lock className="w-4 h-4" aria-hidden="true" />
                <span>
                  {submitting
                    ? 'Verifying...'
                    : tab === 'login'
                      ? 'Sign In'
                      : tab === 'signup'
                        ? 'Create Account'
                        : 'Create Administrator'}
                </span>
              </button>
            </form>
          </div>
        </div>
      </main>
    </div>
  );
}
