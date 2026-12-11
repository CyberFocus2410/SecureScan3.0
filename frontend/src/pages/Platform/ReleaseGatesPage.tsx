import React, { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Lock, ShieldAlert, Eye } from 'lucide-react';
import { useOptionalWorkspace } from '../../auth/WorkspaceContext';
import {
  CanonicalEvidenceItem,
  fetchPlatformEvidence,
  fetchPlatformReleaseGates,
} from '../../services/platformApi';
import { tenantQueryKey } from '../../services/queryKeys';
import { EvidenceDrawer } from '../../components/EvidenceDrawer';

export const ReleaseGatesPage: React.FC = () => {
  const workspace = useOptionalWorkspace();
  const userId = workspace?.activeUserId ?? null;
  const orgId = workspace?.activeOrgId ?? '';
  const projectId = workspace?.activeProjectId ?? '';
  const [selectedEvidence, setSelectedEvidence] = useState<CanonicalEvidenceItem | null>(null);

  useEffect(() => {
    setSelectedEvidence(null);
  }, [userId, orgId, projectId]);

  const { data: gate, isLoading } = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'platform-release-gates'),
    queryFn: ({ signal }) => fetchPlatformReleaseGates(orgId, projectId, signal),
    enabled: Boolean(orgId && projectId),
  });

  const { data: evidence } = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'platform-evidence'),
    queryFn: ({ signal }) => fetchPlatformEvidence(orgId, projectId, signal),
    enabled: Boolean(orgId && projectId),
  });

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Release Gates (Gateway)</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Mandatory non-averaging release decisions: Ready within assessed scope, Conditionally ready, Blocked, or Insufficient evidence.
        </p>
      </header>

      {!orgId || !projectId ? (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center text-sm text-slate-600 dark:text-slate-400">
          Select an organization and project in Workspace to evaluate release gates.
        </div>
      ) : isLoading ? (
        <p className="text-sm text-slate-500">Evaluating release gates...</p>
      ) : (
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div>
                <span className="text-xs font-mono uppercase text-slate-500">Current Release Decision</span>
                <h2 className="text-xl font-bold text-slate-900 dark:text-white mt-0.5">{gate?.decision}</h2>
              </div>
              <span className="px-3 py-1 rounded-full text-xs font-semibold bg-slate-100 dark:bg-slate-800 flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5" /> Mandatory Gate Averaging Prohibited
              </span>
            </div>

            {gate && gate.coverage_limitations.length > 0 && (
              <div className="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 text-xs text-amber-900 dark:text-amber-200 space-y-1">
                <p className="font-semibold flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4" /> Coverage Limitations
                </p>
                <ul className="list-disc pl-5 space-y-0.5">
                  {gate.coverage_limitations.map((lim, idx) => (
                    <li key={idx}>{lim}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
            <h2 className="text-sm font-semibold">Canonical Evidence Records ({evidence?.total ?? 0})</h2>
            {evidence && evidence.items.length > 0 ? (
              <ul className="space-y-2 text-xs">
                {evidence.items.map((item) => (
                  <li
                    key={item.finding_id}
                    className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3"
                  >
                    <div>
                      <p className="font-semibold">{item.title}</p>
                      <p className="text-slate-500 font-mono">
                        {item.engine_id} · {item.evidence_state} · {item.validation_state}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setSelectedEvidence(item)}
                      className="px-3 py-1.5 rounded-lg bg-indigo-600 text-white text-xs font-medium flex items-center gap-1 hover:bg-indigo-500"
                    >
                      <Eye className="w-3.5 h-3.5" /> Inspect Evidence
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500">
                No canonical findings persisted for this project yet. Unverified scope prevents Ready status.
              </p>
            )}
          </section>
        </div>
      )}

      <EvidenceDrawer item={selectedEvidence} onClose={() => setSelectedEvidence(null)} />
    </div>
  );
};
