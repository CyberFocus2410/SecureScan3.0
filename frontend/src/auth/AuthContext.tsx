import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Navigate, useLocation } from 'react-router-dom';
import {
  clearSecurityClientState,
  completeOidcCallback,
  completeProviderCallback,
  fetchCurrentPrincipal,
  fetchCurrentSession,
  getInMemoryCsrfToken,
  initiateOidcLogin,
  initiateProviderLogin,
  logoutSession,
  refreshCsrfToken,
  registerUnauthorizedHandler,
  renewSession,
} from '../services/api';
import { AuthenticatedPrincipalSummary, SessionStatus } from '../types/contracts';

export type AuthStateStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'error';

interface AuthContextValue {
  status: AuthStateStatus;
  principal: AuthenticatedPrincipalSummary | null;
  session: SessionStatus | null;
  error: string | null;
  refreshAuth: () => Promise<void>;
  startOidcLogin: () => Promise<void>;
  startProviderLogin: (providerId: string) => Promise<void>;
  handleOidcCallback: (code: string, state: string) => Promise<void>;
  handleProviderCallback: (providerId: string | undefined, code: string, state: string, iss?: string | null) => Promise<string>;
  renewCurrentSession: () => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function isTrustedAuthorizationRedirect(urlStr: string): boolean {
  try {
    const base = typeof window !== 'undefined' ? window.location.origin : 'http://localhost';
    const parsed = new URL(urlStr, base);
    if (parsed.protocol === 'https:') return true;
    const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
    return parsed.protocol === 'http:' && isLocal;
  } catch {
    return false;
  }
}

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<AuthStateStatus>('loading');
  const [principal, setPrincipal] = useState<AuthenticatedPrincipalSummary | null>(null);
  const [session, setSession] = useState<SessionStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  const clearAuthState = useCallback(() => {
    clearSecurityClientState();
    setPrincipal(null);
    setSession(null);
    setStatus('unauthenticated');
    queryClient.cancelQueries();
    queryClient.clear();
  }, [queryClient]);

  useEffect(() => {
    registerUnauthorizedHandler(() => {
      clearAuthState();
    });
    return () => registerUnauthorizedHandler(null);
  }, [clearAuthState]);

  const refreshAuth = useCallback(async () => {
    setStatus('loading');
    setError(null);
    try {
      const [me, sess] = await Promise.all([fetchCurrentPrincipal(), fetchCurrentSession()]);
      if (!me.is_active || sess.status !== 'ACTIVE') {
        clearAuthState();
        return;
      }
      if (!getInMemoryCsrfToken()) {
        await refreshCsrfToken();
      }
      setPrincipal(me);
      setSession(sess);
      setStatus('authenticated');
    } catch (err) {
      setPrincipal(null);
      setSession(null);
      setStatus('unauthenticated');
      if (err instanceof Error && !err.message.includes('401') && !err.message.includes('Authentication required')) {
        setError(err.message);
      }
    }
  }, [clearAuthState]);

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  const startOidcLogin = useCallback(async () => {
    setError(null);
    const { authorization_url } = await initiateOidcLogin();
    if (!isTrustedAuthorizationRedirect(authorization_url)) {
      throw new Error('Untrusted identity provider redirect URL rejected.');
    }
    window.location.assign(authorization_url);
  }, []);

  const startProviderLogin = useCallback(async (providerId: string) => {
    setError(null);
    const { authorization_url } = await initiateProviderLogin(providerId);
    if (!isTrustedAuthorizationRedirect(authorization_url)) {
      throw new Error('Untrusted identity provider redirect URL rejected.');
    }
    window.location.assign(authorization_url);
  }, []);

  const handleOidcCallback = useCallback(async (code: string, state: string) => {
    setStatus('loading');
    setError(null);
    try {
      const res = await completeOidcCallback(code, state);
      setPrincipal(res.principal);
      setStatus('authenticated');
      await refreshAuth();
    } catch (err) {
      clearAuthState();
      setStatus('error');
      setError(err instanceof Error ? err.message : 'OIDC authentication failed.');
      throw err;
    }
  }, [clearAuthState, refreshAuth]);

  const handleProviderCallback = useCallback(
    async (providerId: string | undefined, code: string, state: string, iss?: string | null): Promise<string> => {
      setStatus('loading');
      setError(null);
      try {
        const res = providerId
          ? await completeProviderCallback(providerId, code, state, iss)
          : await completeOidcCallback(code, state);
        setPrincipal(res.principal);
        setStatus('authenticated');
        await refreshAuth();
        return res.return_to || '/';
      } catch (err) {
        clearAuthState();
        setStatus('error');
        setError(err instanceof Error ? err.message : 'Authentication failed.');
        throw err;
      }
    },
    [clearAuthState, refreshAuth],
  );

  const renewCurrentSession = useCallback(async () => {
    const res = await renewSession();
    setSession(res.session);
  }, []);

  const logout = useCallback(async () => {
    try {
      await logoutSession();
    } finally {
      clearAuthState();
    }
  }, [clearAuthState]);

  return (
    <AuthContext.Provider
      value={{
        status,
        principal,
        session,
        error,
        refreshAuth,
        startOidcLogin,
        startProviderLogin,
        handleOidcCallback,
        handleProviderCallback,
        renewCurrentSession,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useOptionalAuth(): AuthContextValue | null {
  return useContext(AuthContext);
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}

export const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { status } = useAuth();
  const location = useLocation();

  if (status === 'loading') {
    return (
      <div className="max-w-4xl mx-auto p-8 text-center text-sm text-slate-500" role="status">
        Verifying authenticated session...
      </div>
    );
  }
  if (status !== 'authenticated') {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }
  return <>{children}</>;
};
