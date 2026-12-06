import React, { useState } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { ShieldCheck, LogIn, AlertTriangle, Lock } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';

export const LoginPage: React.FC = () => {
  const { status, error, startOidcLogin } = useAuth();
  const location = useLocation();
  const [submitting, setSubmitting] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const fromPath = (location.state as { from?: string } | null)?.from || '/';

  if (status === 'authenticated') {
    return <Navigate to={fromPath} replace />;
  }

  const handleLogin = async () => {
    setLocalError(null);
    setSubmitting(true);
    try {
      await startOidcLogin();
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Unable to initiate OIDC login.');
      setSubmitting(false);
    }
  };

  const displayError = localError || error;

  return (
    <div className="max-w-lg mx-auto my-12 bg-white border border-slate-200 rounded-xl shadow-sm p-8">
      <div className="flex items-center space-x-3 mb-4">
        <div className="p-2.5 bg-indigo-50 text-indigo-700 rounded-lg border border-indigo-200">
          <ShieldCheck className="w-6 h-6" />
        </div>
        <div>
          <h1 className="text-xl font-bold text-slate-900">Sign in to SecureScan 3.0</h1>
          <p className="text-sm text-slate-500">Enterprise OIDC Authentication &amp; Multi-Tenant Workspace</p>
        </div>
      </div>

      <div className="bg-slate-50 border border-slate-200 rounded-lg p-4 mb-6 text-xs text-slate-600 space-y-1.5">
        <div className="flex items-center space-x-2 font-medium text-slate-800">
          <Lock className="w-3.5 h-3.5 text-emerald-600" />
          <span>Session Security Guarantees</span>
        </div>
        <p>Authentication uses HttpOnly cookies with server-validated sessions and in-memory CSRF protection.</p>
        <p>No bearer tokens, session secrets, or CSRF tokens are persisted in browser storage.</p>
      </div>

      {displayError && (
        <div
          role="alert"
          className="mb-5 p-3.5 bg-rose-50 border border-rose-200 rounded-lg text-sm text-rose-800 flex items-start space-x-2.5"
        >
          <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0 text-rose-600" />
          <span>{displayError}</span>
        </div>
      )}

      <button
        type="button"
        onClick={handleLogin}
        disabled={submitting || status === 'loading'}
        className="w-full inline-flex items-center justify-center space-x-2 px-4 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:bg-indigo-300 text-white text-sm font-medium transition-colors"
      >
        <LogIn className="w-4 h-4" />
        <span>{submitting ? 'Redirecting to Identity Provider...' : 'Continue with Enterprise OIDC'}</span>
      </button>
    </div>
  );
};
