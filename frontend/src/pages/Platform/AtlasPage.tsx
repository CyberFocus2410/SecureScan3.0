import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Network, Info } from 'lucide-react';
import { useOptionalWorkspace } from '../../auth/WorkspaceContext';
import { fetchPlatformAtlas } from '../../services/platformApi';
import { tenantQueryKey } from '../../services/queryKeys';

export const AtlasPage: React.FC = () => {
  const workspace = useOptionalWorkspace();
  const userId = workspace?.activeUserId ?? null;
  const orgId = workspace?.activeOrgId ?? '';
  const projectId = workspace?.activeProjectId ?? '';

  const { data, isLoading } = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'platform-atlas'),
    queryFn: ({ signal }) => fetchPlatformAtlas(orgId, projectId, signal),
    enabled: Boolean(orgId && projectId),
  });

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Architecture &amp; Atlas Explorer</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Repository intelligence graph tracking components, API routes, DB models, external services, and PII flows.
        </p>
      </header>

      <div className="rounded-xl border border-indigo-200 dark:border-indigo-900 bg-indigo-50/70 dark:bg-indigo-950/40 p-4 flex items-start gap-3 text-xs text-indigo-900 dark:text-indigo-200">
        <Info className="w-4 h-4 flex-shrink-0 mt-0.5" />
        <span>
          {data?.non_promotion_notice ??
            'Inferred edges are never promoted to or displayed as observed facts. Every edge requires source provenance.'}
        </span>
      </div>

      {!orgId || !projectId ? (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center text-sm text-slate-600 dark:text-slate-400">
          Select an organization and project in Workspace to query tenant-scoped Atlas graph data.
        </div>
      ) : isLoading ? (
        <p className="text-sm text-slate-500">Loading Atlas graph...</p>
      ) : (
        <div className="grid md:grid-cols-2 gap-4">
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <Network className="w-4 h-4 text-indigo-500" /> Nodes ({data?.nodes.length ?? 0})
            </h2>
            {data && data.nodes.length > 0 ? (
              <ul className="space-y-2 text-xs">
                {data.nodes.map((n) => (
                  <li key={n.node_id} className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex justify-between">
                    <span className="font-medium">{n.name}</span>
                    <span className="font-mono text-slate-500">{n.node_type}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500">No indexed repository nodes yet for this project.</p>
            )}
          </section>

          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <h2 className="text-sm font-semibold">Provenance Edges ({data?.edges.length ?? 0})</h2>
            {data && data.edges.length > 0 ? (
              <ul className="space-y-2 text-xs">
                {data.edges.map((e) => (
                  <li key={e.edge_id} className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1">
                    <div className="flex justify-between">
                      <span className="font-mono">{e.relationship}</span>
                      <span className="px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 font-semibold">{e.label}</span>
                    </div>
                    <p className="text-slate-500 font-mono">
                      {e.source_file}:{e.line_range} ({e.extractor})
                    </p>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-slate-500">No Atlas edges persisted yet for this project.</p>
            )}
          </section>
        </div>
      )}
    </div>
  );
};
