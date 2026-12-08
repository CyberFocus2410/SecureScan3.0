import React, { useEffect, useState } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { AlertTriangle, Building2, KeyRound, Lock, ShieldCheck, UserCheck } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { fetchAuthProviders } from '../../services/api';
import { AuthProviderMetadata } from '../../types/contracts';

const DEFAULT_FALLBACK_PROVIDERS: AuthProviderMetadata[] = [
  {
    provider_id: 'google',
    display_name: 'Google',
    category: 'individual',
    enabled: false,
    configured: false,
    visible: true,
    login_path: '/api/v1/auth/google/login',
    description: 'Sign in with your Google account (OpenID Connect).',
  },
  {
    provider_id: 'github',
    display_name: 'GitHub',
    category: 'individual',
    enabled: false,
    configured: false,
    visible: true,
    login_path: '/api/v1/auth/github/login',
    description: 'Sign in with GitHub identity only (no private repository access).',
  },
  {
    provider_id: 'enterprise_oidc',
    display_name: 'Enterprise SSO',
    category: 'enterprise',
    enabled: false,
    configured: false,
    visible: true,
    login_path: '/api/v1/auth/enterprise_oidc/login',
    description: 'Sign in with your organization OIDC identity provider.',
  },
  {
    provider_id: 'keycloak',
    display_name: 'Keycloak',
    category: 'enterprise',
    enabled: false,
    configured: false,
    visible: true,
    login_path: '/api/v1/auth/keycloak/login',
    description: 'Sign in with self-hosted Keycloak OIDC.',
  },
];

const BUTTON_LABEL: Record<string, string> = {
  google: 'Continue with Google',
  github: 'Continue with GitHub',
  enterprise_oidc: 'Continue with Enterprise SSO',
  keycloak: 'Continue with Keycloak',
};

export const LoginPage: React.FC = () => {
  const { status, error, startProviderLogin, startOidcLogin } = useAuth();
  const location = useLocation();
  const [providers, setProviders] = useState<AuthProviderMetadata[]>(DEFAULT_FALLBACK_PROVIDERS);
  const [loadingProviders, setLoadingProviders] = useState(true);
  const [submittingId, setSubmittingId] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);

  const fromPath = (location.state as { from?: string } | null)?.from || '/';

  useEffect(() => {
    let active = true;
    fetchAuthProviders()
      .then((list) => {
        if (active && Array.isArray(list) && list.length > 0) {
          setProviders(list);
        }
      })
      .catch(() => {
        // Keep safe disabled fallback list if backend unreachable
      })
      .finally(() => {
        if (active) setLoadingProviders(false);
      });
    return () => {
      active = false;
    };
  }, []);

  if (status === 'authenticated') {
    return <Navigate to={fromPath} replace />;
  }

  const handleProviderClick = async (provider: AuthProviderMetadata) => {
    if (!provider.enabled || !provider.configured) return;
    setLocalError(null);
    setSubmittingId(provider.provider_id);
    try {
      if (provider.provider_id === 'enterprise_oidc') {
        try {
          await startProviderLogin('enterprise_oidc');
        } catch {
          await startOidcLogin();
        }
      } else {
        await startProviderLogin(provider.provider_id);
      }
    } catch (err) {
      setLocalError(
        err instanceof Error ? err.message : `Unable to initiate ${provider.display_name} sign-in.`,
      );
      setSubmittingId(null);
    }
  };

  const individualProviders = providers.filter((p) => p.category === 'individual' && p.visible);
  const enterpriseProviders = providers.filter((p) => p.category === 'enterprise' && p.visible);
  const displayError = localError || error;

  const renderProviderButton = (p: AuthProviderMetadata) => {
    const isBusy = submittingId === p.provider_id;
    const isDisabled = !p.enabled || !p.configured || submittingId !== null || status === 'loading';
    const label = BUTTON_LABEL[p.provider_id] || `Continue with ${p.display_name}`;
    return (
      <div key={p.provider_id} className="space-y-1">
        <button
          type="button"
          onClick={() => handleProviderClick(p)}
          disabled={isDisabled}
          aria-disabled={isDisabled}
          className={`w-full inline-flex items-center justify-between px-4 py-2.5 rounded-lg text-sm font-medium border transition-colors focus:outline-none focus:ring-2 focus:ring-indigo-500 ${
            p.enabled && p.configured
              ? p.category === 'enterprise'
                ? 'bg-indigo-600 hover:bg-indigo-700 text-white border-indigo-600'
                : 'bg-white hover:bg-slate-50 text-slate-900 border-slate-300'
              : 'bg-slate-100 text-slate-400 border-slate-200 cursor-not-allowed'
          }`}
        >
          <span className="flex items-center space-x-2.5">
            {p.category === 'enterprise' ? (
              <Building2 className="w-4 h-4 shrink-0" />
            ) : (
              <UserCheck className="w-4 h-4 shrink-0" />
            )}
            <span>{isBusy ? `Redirecting to ${p.display_name}...` : label}</span>
          </span>
          <span className="text-[11px] font-mono opacity-85">
            {loadingProviders
              ? 'checking'
              : p.enabled && p.configured
                ? 'available'
                : 'unavailable'}
          </span>
        </button>
      </div>
    );
  };

  return (
    <div className="max-w-lg mx-auto my-12 bg-white border border-slate-200 rounded-xl shadow-sm p-8">
      <div className="flex items-center space-x-3 mb-5">
        <div className="p-2.5 bg-indigo-50 text-indigo-700 rounded-lg border border-indigo-200">
          <ShieldCheck className="w-6 h-6" />
        </div>
        <div>
          <h1 className="text-xl font-bold text-slate-900">Sign in to SecureScan 3.0</h1>
          <p className="text-sm text-slate-500">Multi-Provider Authentication &amp; Tenant Workspace</p>
        </div>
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

      <div className="space-y-6">
        <section aria-labelledby="individual-auth-heading" className="space-y-2.5">
          <h2
            id="individual-auth-heading"
            className="text-xs font-semibold uppercase tracking-wider text-slate-500 flex items-center space-x-1.5"
          >
            <UserCheck className="w-3.5 h-3.5" />
            <span>Individual Developer Sign-In</span>
          </h2>
          <div className="space-y-2">{individualProviders.map(renderProviderButton)}</div>
        </section>

        <div className="border-t border-slate-200" />

        <section aria-labelledby="enterprise-auth-heading" className="space-y-2.5">
          <h2
            id="enterprise-auth-heading"
            className="text-xs font-semibold uppercase tracking-wider text-slate-500 flex items-center space-x-1.5"
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>Enterprise &amp; Self-Hosted SSO</span>
          </h2>
          <div className="space-y-2">{enterpriseProviders.map(renderProviderButton)}</div>
        </section>
      </div>

      <div className="mt-6 bg-slate-50 border border-slate-200 rounded-lg p-4 text-xs text-slate-600 space-y-1.5">
        <div className="flex items-center space-x-2 font-medium text-slate-800">
          <Lock className="w-3.5 h-3.5 text-emerald-600" />
          <span>Session Security</span>
        </div>
        <p>Uses HttpOnly server-validated cookies and in-memory CSRF tokens; no tokens in browser storage.</p>
        <p>GitHub sign-in verifies identity only and does not grant private repository access.</p>
      </div>
    </div>
  );
};
