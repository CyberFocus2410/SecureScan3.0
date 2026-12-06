import React, { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Loader2 } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';

export const OidcCallbackPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { handleOidcCallback } = useAuth();
  const startedRef = useRef(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;

    const providerError = searchParams.get('error');
    if (providerError) {
      setError(`Identity provider returned an error: ${providerError}`);
      return;
    }

    const code = searchParams.get('code');
    const state = searchParams.get('state');
    if (!code || !state) {
      setError('Missing required OIDC authorization code or state parameter.');
      return;
    }

    handleOidcCallback(code, state)
      .then(() => {
        setDone(true);
        navigate('/', { replace: true });
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : 'OIDC callback verification failed.');
      });
  }, [searchParams, handleOidcCallback, navigate]);

  return (
    <div className="max-w-lg mx-auto my-12 bg-white border border-slate-200 rounded-xl shadow-sm p-8 text-center">
      {error ? (
        <div role="alert" className="space-y-4">
          <div className="inline-flex p-3 rounded-full bg-rose-50 text-rose-600 border border-rose-200">
            <AlertTriangle className="w-6 h-6" />
          </div>
          <h1 className="text-lg font-semibold text-slate-900">Authentication Could Not Be Completed</h1>
          <p className="text-sm text-rose-700">{error}</p>
          <Link
            to="/login"
            className="inline-flex items-center justify-center px-4 py-2 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800"
          >
            Return to Sign In
          </Link>
        </div>
      ) : done ? (
        <div className="space-y-3">
          <CheckCircle2 className="w-8 h-8 text-emerald-600 mx-auto" />
          <p className="text-sm font-medium text-slate-800">Authenticated. Redirecting to workspace...</p>
        </div>
      ) : (
        <div className="space-y-3" role="status">
          <Loader2 className="w-8 h-8 text-indigo-600 animate-spin mx-auto" />
          <h1 className="text-base font-semibold text-slate-900">Completing OIDC Sign-In</h1>
          <p className="text-sm text-slate-500">Verifying state and establishing server-backed session...</p>
        </div>
      )}
    </div>
  );
};
