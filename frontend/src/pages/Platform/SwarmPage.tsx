import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bot, Play, ShieldCheck, XCircle } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import {
  cancelSwarmRun,
  fetchPlatformSwarm,
  fetchSwarmProviders,
  fetchSwarmRunDetail,
  fetchSwarmRuns,
  startSwarmRun,
} from '../../services/platformApi';
import { tenantQueryKey } from '../../services/queryKeys';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  MetricCard,
  MetricGrid,
  PageHeader,
  RestrictedCapabilityBanner,
  SectionCard,
  StatusBadge,
} from '../../components/ui/Primitives';

export const SwarmPage: React.FC = () => {
  const { activeUserId, activeOrgId, activeProjectId, selectedAuditId } = useWorkspace();
  const queryClient = useQueryClient();
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [execMode, setExecMode] = useState<'deterministic_fixture' | 'model_driven'>('deterministic_fixture');

  const swarmQ = useQuery({
    queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'platform-swarm'),
    queryFn: ({ signal }) => fetchPlatformSwarm(activeOrgId, activeProjectId, signal),
  });

  const providersQ = useQuery({
    queryKey: ['swarm-providers'],
    queryFn: ({ signal }) => fetchSwarmProviders(signal),
  });

  const runsQ = useQuery({
    queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'swarm-runs'),
    queryFn: ({ signal }) => fetchSwarmRuns(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });

  const activeRunId = selectedRunId ?? runsQ.data?.runs?.[0]?.run_id ?? null;

  const detailQ = useQuery({
    queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'swarm-run-detail', activeRunId),
    queryFn: ({ signal }) => fetchSwarmRunDetail(activeOrgId!, activeProjectId!, activeRunId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId && activeRunId),
  });

  const startMut = useMutation({
    mutationFn: () =>
      startSwarmRun({
        organization_id: activeOrgId!,
        project_id: activeProjectId!,
        assessment_id: selectedAuditId!,
        execution_mode: execMode,
        provider: execMode === 'model_driven' ? 'ollama' : 'mock',
      }),
    onSuccess: (res) => {
      const rid = typeof res.run_id === 'string' ? res.run_id : null;
      if (rid) setSelectedRunId(rid);
      queryClient.invalidateQueries({ queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'swarm-runs') });
      queryClient.invalidateQueries({ queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'platform-swarm') });
    },
  });

  const cancelMut = useMutation({
    mutationFn: (rid: string) => cancelSwarmRun(activeOrgId!, activeProjectId!, rid),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'swarm-runs') });
      if (activeRunId) {
        queryClient.invalidateQueries({
          queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'swarm-run-detail', activeRunId),
        });
      }
    },
  });

  const providers = providersQ.data?.providers ?? [];
  const runs = runsQ.data?.runs ?? [];
  const detailResult = (detailQ.data?.result as Record<string, unknown> | undefined) ?? {};
  const detailTasks = (detailResult.tasks as Array<Record<string, unknown>> | undefined) ?? [];
  const detailVerifications = (detailResult.verifications as Array<Record<string, unknown>> | undefined) ?? [];
  const detailUsage = (detailResult.resource_usage as Record<string, unknown> | undefined) ?? {};

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Autonomous AI Swarm & Model Gateway (A01–A24)"
        subtitle="Bounded, evidence-driven multi-agent DAG with independent A23 verification, atomic resource governance, and strict provider policy."
        badge="WP-05 · A01–A24"
      />

      <RestrictedCapabilityBanner
        tone="info"
        title="Explicit Provider & Execution Mode Separation"
        description="Real model inference never falls back silently to deterministic fixture mode. Remote providers require explicit tenant remote-transfer authorization; local-only mode is enforced by default. E03–E05 arbitrary application execution remains IMPLEMENTED_RESTRICTED (H-015)."
      />

      <MetricGrid>
        <MetricCard label="Registered Agents" value={swarmQ.data?.total_agents ?? 24} hint="A01–A24 typed contracts" />
        <MetricCard
          label="Local-Only Mode"
          value={providersQ.data?.local_only_mode === false ? 'Remote Approved' : 'Enforced'}
          tone="success"
          hint="No silent local-to-cloud fallback"
        />
        <MetricCard label="Persisted Swarm Runs" value={runs.length} hint="Scoped to active project" />
        <MetricCard
          label="Executed Agents (Selected Run)"
          value={detailTasks.length}
          hint={detailTasks.length > 0 ? 'Adaptive subset only' : 'Run Swarm to inspect DAG'}
        />
      </MetricGrid>

      <SectionCard
        title="Model Provider Readiness"
        subtitle="Distinguishes configured, reachable, and inference-verified status. API keys or empty local daemons never imply operational readiness."
      >
        {providersQ.isLoading ? (
          <LoadingState message="Checking model provider readiness..." />
        ) : (
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {providers.map((p) => (
              <div key={p.provider} className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-bold text-slate-900 dark:text-white">{p.provider}</span>
                  <StatusBadge status={p.disposition} />
                </div>
                <p className="text-[11px] text-slate-500">
                  Configured: {p.configured ? 'Yes' : 'No'} · Reachable: {p.reachable ? 'Yes' : 'No'} · Verified:{' '}
                  {p.inference_verified ? 'Yes' : 'No'}
                </p>
                {p.model_id && <p className="font-mono text-[11px] text-indigo-600 dark:text-indigo-400">Model: {p.model_id}</p>}
                <p className="text-[11px] text-slate-600 dark:text-slate-400">{p.reason}</p>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      {activeOrgId && activeProjectId && (
        <SectionCard
          title="Start & Monitor Bounded Swarm Runs"
          subtitle="Select an assessment in the workspace bar to launch an adaptive A01→A21→A22→A23→A24 investigation."
        >
          <div className="flex flex-wrap items-center gap-3 mb-4">
            <select
              value={execMode}
              onChange={(e) => setExecMode(e.target.value as 'deterministic_fixture' | 'model_driven')}
              className="text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5"
              aria-label="Swarm execution mode"
            >
              <option value="deterministic_fixture">Explicit Deterministic Fixture Mode (Offline)</option>
              <option value="model_driven">Real Model-Driven Mode (Local Ollama / Approved Provider)</option>
            </select>
            <button
              type="button"
              disabled={!selectedAuditId || startMut.isPending}
              onClick={() => startMut.mutate()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 text-white text-xs font-medium disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {startMut.isPending ? 'Running Swarm...' : 'Start Bounded Run'}
            </button>
            {activeRunId && (
              <button
                type="button"
                disabled={cancelMut.isPending}
                onClick={() => cancelMut.mutate(activeRunId)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-rose-300 text-rose-700 text-xs font-medium disabled:opacity-50"
              >
                <XCircle className="w-3.5 h-3.5" />
                Cancel Run
              </button>
            )}
          </div>

          {startMut.error && <ErrorState message={(startMut.error as Error).message} />}

          {runs.length === 0 ? (
            <EmptyState
              title="No Persisted Swarm Runs Yet"
              description="Select an assessment in the header and start a bounded Swarm run to inspect the validated DAG, observations, and A23 independent verification outcomes."
            />
          ) : (
            <div className="space-y-4">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2 pr-3">Run ID</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">Mode / Plan</th>
                      <th className="py-2 pr-3">Provider / Model</th>
                      <th className="py-2 pr-3">Tasks</th>
                      <th className="py-2">Verifications</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {runs.map((r) => (
                      <tr
                        key={r.run_id}
                        onClick={() => setSelectedRunId(r.run_id)}
                        className={`cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50 ${
                          activeRunId === r.run_id ? 'bg-indigo-50/50 dark:bg-indigo-950/30' : ''
                        }`}
                      >
                        <td className="py-2 pr-3 font-mono">{r.run_id.slice(0, 8)}</td>
                        <td className="py-2 pr-3"><StatusBadge status={r.status} /></td>
                        <td className="py-2 pr-3 space-x-1">
                          <StatusBadge status={r.execution_mode} />
                          {r.plan_source && <StatusBadge status={r.plan_source} />}
                        </td>
                        <td className="py-2 pr-3 font-mono text-[11px]">{r.provider} · {r.model_id}</td>
                        <td className="py-2 pr-3">{r.tasks_count}</td>
                        <td className="py-2">{r.verifications_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {detailTasks.length > 0 && (
                <div className="grid lg:grid-cols-2 gap-4 pt-2">
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 space-y-2">
                    <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                      Validated Task DAG ({detailTasks.length} Executed)
                    </h3>
                    <ul className="space-y-2 text-xs">
                      {detailTasks.map((t, idx) => (
                        <li key={String(t.node_id ?? idx)} className="border-b border-slate-100 dark:border-slate-800 pb-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-semibold text-indigo-600 dark:text-indigo-400">
                              {String(t.agent_id)} ({String(t.node_id)})
                            </span>
                            <StatusBadge status={String(t.status ?? 'unknown')} />
                          </div>
                          <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">{String(t.summary ?? '')}</p>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 space-y-2">
                    <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                      A23 Independent Verification & Resource Usage
                    </h3>
                    <p className="text-[11px] text-slate-500">
                      Tool calls: {String(detailUsage.tool_calls_reserved ?? 0)} · Measured tokens:{' '}
                      {Number(detailUsage.input_tokens_measured ?? 0) + Number(detailUsage.output_tokens_measured ?? 0)} ·
                      Estimated tokens: {String(detailUsage.tokens_estimated ?? 0)}
                    </p>
                    <ul className="space-y-2 text-xs">
                      {detailVerifications.map((v, idx) => {
                        const quals = Array.isArray(v.qualifications) ? (v.qualifications as string[]) : [];
                        return (
                          <li key={String(v.claim_id ?? idx)} className="border-b border-slate-100 dark:border-slate-800 pb-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-[11px]">{String(v.proposing_agent_id)} · {String(v.claim_id)}</span>
                              <StatusBadge status={String(v.outcome ?? 'NOT_VERIFIED')} />
                            </div>
                            <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5">{String(v.rationale ?? '')}</p>
                            {quals.length > 0 && (
                              <p className="text-[10px] text-amber-700 dark:text-amber-400 mt-0.5">
                                Qualifications: {quals.join('; ')}
                              </p>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                </div>
              )}
            </div>
          )}
        </SectionCard>
      )}

      <SectionCard title="24-Agent Governance Registry (A01–A24)" subtitle="Distinct role contracts, least-privilege tool allowlists, and delegation TTL bounds.">
        {swarmQ.isLoading ? (
          <LoadingState message="Loading 24-agent registry..." />
        ) : (
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {(swarmQ.data?.agents ?? []).map((a) => (
              <div key={a.agent_id} className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-indigo-600 dark:text-indigo-400 flex items-center gap-1">
                    <Bot className="w-3.5 h-3.5" /> {a.agent_id}
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">TTL &le; {a.max_delegation_ttl_seconds}s</span>
                </div>
                <p className="text-xs font-semibold text-slate-900 dark:text-white">{a.name}</p>
                <p className="text-[11px] text-slate-600 dark:text-slate-400">{a.role}</p>
                <div className="flex items-center gap-1 text-[11px] text-emerald-700 dark:text-emerald-400 pt-1">
                  <ShieldCheck className="w-3.5 h-3.5" /> Tools: {a.allowed_tools.length > 0 ? a.allowed_tools.join(', ') : 'read-only'}
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
};
