import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, LogOut, ShieldOff, AlertTriangle, CheckCircle2, KeyRound } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { listOwnSessions, revokeAllOwnSessions, revokeOwnSession } from '../../services/api';
import { SessionStatus } from '../../types/contracts';

export const SessionsPage: React.FC = () => {
  const { principal, session, renewCurrentSession, logout, refreshAuth } = useAuth();
  const [sessions, setSessions] = useState<SessionStatus[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmRevokeAll, setConfirmRevokeAll] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await listOwnSessions();
      setSessions(items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load active sessions.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handleRenew = async () => {
    setBusyId('renew');
    setError(null);
    setMessage(null);
    try {
      await renewCurrentSession();
      await loadSessions();
      setMessage('Current session renewed with a fresh CSRF token.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to renew session.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setBusyId(sessionId);
    setError(null);
    setMessage(null);
    try {
      await revokeOwnSession(sessionId);
      if (session && sessionId === session.session_id) {
        await refreshAuth();
        return;
      }
      await loadSessions();
      setMessage(`Revoked session ${sessionId.slice(0, 8)}...`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke session.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRevokeAll = async () => {
    setBusyId('revoke-all');
    setError(null);
    try {
      await revokeAllOwnSessions();
      await refreshAuth();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke all sessions.');
      setBusyId(null);
    }
  };

  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Session Management</h1>
          <p className="text-sm text-slate-500">
            Manage your own server-backed authenticated sessions for {principal?.subject || principal?.user_id}.
          </p>
        </div>
        <div className="flex items-center space-x-2.5">
          <button
            type="button"
            onClick={handleRenew}
            disabled={busyId !== null}
            className="inline-flex items-center space-x-1.5 px-3 py-2 rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-sm font-medium text-slate-700"
          >
            <RefreshCw className="w-4 h-4" />
            <span>Renew Session</span>
          </button>
          <button
            type="button"
            onClick={() => void logout()}
            disabled={busyId !== null}
            className="inline-flex items-center space-x-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium"
          >
            <LogOut className="w-4 h-4" />
            <span>Logout</span>
          </button>
        </div>
      </div>

      {message && (
        <div className="p-3.5 bg-emerald-50 border border-emerald-200 rounded-lg text-sm text-emerald-800 flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
          <span>{message}</span>
        </div>
      )}

      {error && (
        <div role="alert" className="p-3.5 bg-rose-50 border border-rose-200 rounded-lg text-sm text-rose-800 flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-900 flex items-center space-x-2">
            <KeyRound className="w-4 h-4 text-indigo-600" />
            <span>Your Sessions ({sessions.length})</span>
          </h2>
          {!confirmRevokeAll ? (
            <button
              type="button"
              onClick={() => setConfirmRevokeAll(true)}
              className="text-xs font-medium text-rose-700 hover:text-rose-800 border border-rose-200 bg-rose-50 px-2.5 py-1.5 rounded-md"
            >
              Revoke All Own Sessions
            </button>
          ) : (
            <div className="flex items-center space-x-2">
              <span className="text-xs text-rose-700 font-medium">Confirm sign-out everywhere?</span>
              <button
                type="button"
                onClick={handleRevokeAll}
                disabled={busyId !== null}
                className="text-xs font-medium bg-rose-600 text-white px-2.5 py-1 rounded-md hover:bg-rose-700"
              >
                Confirm Revoke All
              </button>
              <button
                type="button"
                onClick={() => setConfirmRevokeAll(false)}
                className="text-xs font-medium text-slate-600 px-2 py-1 rounded-md border border-slate-200"
              >
                Cancel
              </button>
            </div>
          )}
        </div>

        {loading ? (
          <p className="text-sm text-slate-500 py-4">Loading sessions...</p>
        ) : sessions.length === 0 ? (
          <p className="text-sm text-slate-500 py-4">No active sessions found.</p>
        ) : (
          <div className="divide-y divide-slate-200">
            {sessions.map((item) => {
              const isCurrent = session?.session_id === item.session_id;
              return (
                <div key={item.session_id} className="py-3 flex flex-wrap items-center justify-between gap-3 text-sm">
                  <div>
                    <div className="flex items-center space-x-2">
                      <span className="font-mono text-xs text-slate-800">{item.session_id}</span>
                      {isCurrent && (
                        <span className="px-2 py-0.5 text-xs font-medium rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200">
                          Current
                        </span>
                      )}
                      <span className="px-2 py-0.5 text-xs rounded-full bg-slate-100 text-slate-600">
                        {item.auth_provider}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 mt-1">
                      Expires: {new Date(item.absolute_expires_at).toLocaleString()} | Idle limit: {new Date(item.idle_expires_at).toLocaleString()}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRevokeSession(item.session_id)}
                    disabled={busyId !== null}
                    className="inline-flex items-center space-x-1 text-xs font-medium text-rose-700 hover:text-rose-800 border border-rose-200 px-2.5 py-1.5 rounded-md"
                  >
                    <ShieldOff className="w-3.5 h-3.5" />
                    <span>Revoke</span>
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
