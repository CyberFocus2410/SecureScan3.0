import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Bot, ShieldCheck } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchPlatformSwarm } from '../../services/platformApi';
import { RestrictedCapabilityBanner, SectionCard, StatusBadge } from '../../components/ui/Primitives';

export const SwarmPage: React.FC = () => {
  const { activeOrgId, activeProjectId } = useWorkspace();
  const { data, isLoading } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'platform-swarm'],
    queryFn: ({ signal }) => fetchPlatformSwarm(activeOrgId, activeProjectId, signal),
  });

  const persistedTasks = ((data as unknown as { persisted_tasks?: Array<Record<string, unknown>> })?.persisted_tasks) ?? [];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">AI Swarm Governance (A01–A24)</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Typed-contract multi-agent DAG with least-privilege delegations, prompt/response redaction, and kill-switch control.
        </p>
      </header>

      <RestrictedCapabilityBanner
        title="Adaptive AI Swarm Execution Deferred to WP-05"
        description="The A01–A24 governance registry, kill-switch enforcement, and persisted deterministic mock task records are active. Adaptive LLM-backed agent orchestration and autonomous remediation remain gated until WP-05."
        tone="info"
      />

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <span className="text-slate-500 block">Registered Agents</span>
          <span className="text-xl font-bold mt-1 block">{data?.total_agents ?? 24}</span>
        </div>
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <span className="text-slate-500 block">Kill-Switch Enforcement</span>
          <span className="text-xl font-bold mt-1 block">{data?.kill_switch_supported ? 'Enforced' : 'Pending'}</span>
        </div>
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <span className="text-slate-500 block">Self-Approval / Escalation</span>
          <span className="text-xl font-bold mt-1 block">Prohibited</span>
        </div>
      </div>

      {activeOrgId && activeProjectId && (
        <SectionCard
          title={`Persisted Swarm Tasks (${persistedTasks.length})`}
          subtitle="Real SwarmTaskModel records scoped to the active project. Deterministic mock execution is explicitly labeled."
        >
          {persistedTasks.length === 0 ? (
            <p className="text-xs text-slate-500 py-3">
              No persisted swarm tasks recorded for this project yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
                    <th className="py-2 pr-3">Task ID</th>
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Execution Mode</th>
                    <th className="py-2">Created</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {persistedTasks.map((t, idx) => (
                    <tr key={String(t.id ?? idx)}>
                      <td className="py-2 pr-3 font-mono">{String(t.id ?? '').slice(0, 8)}</td>
                      <td className="py-2 pr-3 font-mono text-indigo-600 dark:text-indigo-400">{String(t.agent_id ?? '—')}</td>
                      <td className="py-2 pr-3"><StatusBadge status={String(t.status ?? 'UNKNOWN')} /></td>
                      <td className="py-2 pr-3"><StatusBadge status={String(t.execution_mode ?? 'deterministic_mock')} /></td>
                      <td className="py-2 text-slate-500">{t.created_at ? new Date(String(t.created_at)).toLocaleString() : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SectionCard>
      )}

      {isLoading ? (
        <p className="text-sm text-slate-500">Loading agent registry...</p>
      ) : (
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {(data?.agents ?? []).map((a) => (
            <div key={a.agent_id} className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-bold text-indigo-600 dark:text-indigo-400 flex items-center gap-1">
                  <Bot className="w-3.5 h-3.5" /> {a.agent_id}
                </span>
                <span className="text-[11px] font-mono text-slate-500">TTL &le; {a.max_delegation_ttl_seconds}s</span>
              </div>
              <p className="text-sm font-semibold text-slate-900 dark:text-white">{a.name}</p>
              <p className="text-xs text-slate-600 dark:text-slate-400">{a.role}</p>
              <div className="flex items-center gap-1 text-[11px] text-emerald-700 dark:text-emerald-400 pt-1">
                <ShieldCheck className="w-3.5 h-3.5" /> Tools: {a.allowed_tools.length > 0 ? a.allowed_tools.join(', ') : 'read-only'}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
