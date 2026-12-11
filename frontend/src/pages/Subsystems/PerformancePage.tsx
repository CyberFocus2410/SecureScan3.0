import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchWorkspacePerformance } from '../../services/workspaceApi';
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
  WorkspaceRequiredState,
} from '../../components/ui/Primitives';

export const PerformancePage: React.FC = () => {
  const { activeOrgId, activeProjectId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'performance'],
    queryFn: ({ signal }) => fetchWorkspacePerformance(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });

  if (!activeOrgId || !activeProjectId) {
    return (
      <div className="max-w-6xl mx-auto px-4 py-8">
        <WorkspaceRequiredState onProvision={provisionPersonalWorkspace} provisioning={provisioning} />
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Scanner Execution Timing & Performance Readiness"
        subtitle="Measured SecureScan scanner execution durations and honest E17–E21 capability restrictions."
        badge="E17–E21"
      />

      {data && <RestrictedCapabilityBanner title="Scanner Execution Timings Only (Not Customer App Telemetry)" description={data.scope_notice} />}
      {isLoading && <LoadingState message="Loading scanner execution timings..." />}
      {error && <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />}

      {data && (
        <>
          <MetricGrid>
            <MetricCard label="Measured Scanner Runs" value={data.total_runs} />
            <MetricCard label="Avg Scanner Duration" value={`${data.average_duration_ms} ms`} hint="SecureScan worker timings" />
            <MetricCard label="Max Scanner Duration" value={`${data.max_duration_ms} ms`} />
            <MetricCard label="Customer Core Web Vitals" value="Not Measured" tone="warning" hint="E18 Lighthouse unavailable" />
          </MetricGrid>

          <SectionCard title="E17–E21 Performance & Resilience Engine Status">
            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {data.restricted_engines.map((eng) => (
                <div key={String(eng.engine_id)} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-bold">{String(eng.engine_id)}</span>
                    <StatusBadge status={String(eng.state || 'UNAVAILABLE')} />
                  </div>
                  <p className="text-xs font-semibold">{String(eng.name)}</p>
                  <p className="text-[11px] text-slate-500">
                    {Array.isArray(eng.limitations) ? eng.limitations.join(' ') : 'Unavailable'}
                  </p>
                </div>
              ))}
            </div>
          </SectionCard>

          <SectionCard title="Recent Scanner Execution Durations">
            {data.recent_runs.length === 0 ? (
              <EmptyState
                title="No Scanner Execution Timings Recorded"
                description="Run an assessment in this project to record actual per-scanner execution timings."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2 pr-3 font-semibold">Scanner</th>
                      <th className="py-2 px-3 font-semibold">Status</th>
                      <th className="py-2 px-3 font-semibold">Duration</th>
                      <th className="py-2 px-3 font-semibold">Findings</th>
                      <th className="py-2 pl-3 font-semibold">Recorded</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {data.recent_runs.map((r, i) => (
                      <tr key={`${r.audit_id}-${r.scanner}-${i}`}>
                        <td className="py-2 pr-3 font-mono font-semibold">{r.scanner}</td>
                        <td className="py-2 px-3"><StatusBadge status={r.status} /></td>
                        <td className="py-2 px-3 font-mono">{r.duration_ms} ms</td>
                        <td className="py-2 px-3 font-mono">{r.findings_count}</td>
                        <td className="py-2 pl-3 font-mono text-slate-500">
                          {r.created_at ? new Date(r.created_at).toLocaleString() : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>
        </>
      )}
    </div>
  );
};
