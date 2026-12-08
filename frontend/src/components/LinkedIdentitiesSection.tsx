import React, { useEffect, useState } from 'react';
import { Link2, Unlink, CheckCircle2, AlertTriangle } from 'lucide-react';
import {
  fetchAuthProviders,
  fetchLinkedIdentities,
  startLinkIdentity,
  unlinkIdentity,
} from '../services/api';
import { AuthProviderMetadata, LinkedIdentityItem } from '../types/contracts';
import { isTrustedAuthorizationRedirect } from '../auth/AuthContext';

export const LinkedIdentitiesSection: React.FC = () => {
  const [identities, setIdentities] = useState<LinkedIdentityItem[]>([]);
  const [providers, setProviders] = useState<AuthProviderMetadata[]>([]);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = async () => {
    setLoading(true);
    setError(null);
    try {
      const [idList, provList] = await Promise.all([fetchLinkedIdentities(), fetchAuthProviders()]);
      setIdentities(idList);
      setProviders(provList);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load linked identities.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void reload();
  }, []);

  const handleLink = async (providerId: string) => {
    setError(null);
    setMessage(null);
    try {
      const { authorization_url } = await startLinkIdentity(providerId);
      if (!isTrustedAuthorizationRedirect(authorization_url)) {
        throw new Error('Untrusted authorization redirect URL rejected.');
      }
      window.location.assign(authorization_url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start account linking.');
    }
  };

  const handleUnlink = async (identityId: string) => {
    setError(null);
    setMessage(null);
    try {
      await unlinkIdentity(identityId);
      setMessage('Linked identity removed.');
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unlink identity.');
    }
  };

  const linkedProviders = new Set(identities.map((i) => i.provider_name));
  const linkable = providers.filter((p) => p.enabled && p.configured && !linkedProviders.has(p.provider_id));

  return (
    <section
      aria-labelledby="linked-accounts-heading"
      className="bg-white border border-slate-200 rounded-xl p-6 space-y-4"
    >
      <div className="flex items-center justify-between">
        <div>
          <h2 id="linked-accounts-heading" className="text-base font-semibold text-slate-900 flex items-center gap-2">
            <Link2 className="w-4 h-4 text-indigo-600" />
            <span>Linked Sign-In Identities</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Explicitly connect or remove sign-in providers. Accounts are never merged automatically by email.
          </p>
        </div>
      </div>

      {message && (
        <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-lg text-xs text-emerald-800 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{message}</span>
        </div>
      )}
      {error && (
        <div role="alert" className="p-3 bg-rose-50 border border-rose-200 rounded-lg text-xs text-rose-800 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <p className="text-xs text-slate-500">Loading linked identities...</p>
      ) : (
        <div className="space-y-2">
          {identities.map((id) => (
            <div
              key={id.identity_id}
              className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg border border-slate-200 bg-slate-50 text-xs"
            >
              <div>
                <span className="font-semibold text-slate-900 uppercase">{id.provider_name}</span>
                <span className="text-slate-500 ml-2 font-mono">{id.subject}</span>
                {id.email_at_provider && (
                  <span className="text-slate-600 ml-2">
                    ({id.email_at_provider}
                    {id.email_verified_at_provider ? ' · verified' : ''})
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => handleUnlink(id.identity_id)}
                disabled={identities.length <= 1}
                title={identities.length <= 1 ? 'At least one sign-in method must remain' : 'Unlink identity'}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                <Unlink className="w-3.5 h-3.5" />
                <span>Unlink</span>
              </button>
            </div>
          ))}
        </div>
      )}

      {linkable.length > 0 && (
        <div className="pt-2 border-t border-slate-200 flex flex-wrap items-center gap-2">
          <span className="text-xs text-slate-600">Connect another provider:</span>
          {linkable.map((p) => (
            <button
              key={p.provider_id}
              type="button"
              onClick={() => handleLink(p.provider_id)}
              className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-medium"
            >
              Link {p.display_name}
            </button>
          ))}
        </div>
      )}
    </section>
  );
};
