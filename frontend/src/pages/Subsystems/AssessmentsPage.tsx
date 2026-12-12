import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink, Play, XCircle } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { cancelAudit } from '../../services/api';
import { fetchWorkspaceAssessments } from '../../services/workspaceApi';
import {
  EmptyState,
  ErrorState,
  LoadingState,
  MetricCard,
  MetricGrid,
  PageHeader,
  SectionCard,
  StatusBadge,
  WorkspaceRequiredState,
} from '../../components/ui/Primitives';

export const AssessmentsPage: React.FC = () => {
  const { activeOrgId, activeProjectId, provisionPersonalWorkspace, provisioning } = useWorkspace();
  const [statusFilter, setStatusFilter] = React.useState('');
  const [intensityFilter, setIntensityFilter] = React.useState('');
  const [cancellingId, setCancellingId] = React.useState<string | null>(null);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'assessments', statusFilter, intensityFilter],
    queryFn: ({ signal }) =>
      fetchWorkspaceAssessments(activeOrgId!, activeProjectId!, {
        status: statusFilter || undefined,
        intensity: intensityFilter || undefined,
        limit: 50,
        signal,
      }),
    enabled: Boolean(activeOrgId && activeProjectId),
  });

  if (!activeOrgId || !activeProjectId) {
    return (
      <div className="max-w-6xl mx-auto px-4 py-8">
        <WorkspaceRequiredState onProvision={provisionPersonalWorkspace} provisioning={provisioning} />
      </div>
    );
  }

  const handleCancel = async (auditId: string) => {
    setCancellingId(auditId);
    try {
      await cancelAudit(auditId);
      await refetch();
    } finally {
      setCancellingId(null);
    }
  };

  const items = data?.items ?? [];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Assessments & Execution History"
        subtitle="Real persisted assessment runs, WP-02 intensity coverage omissions, executed scanners, and cancellation controls."
        badge="WP-02 Intensity Coverage"
        actions={
          <Link
            to="/"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800 dark:bg-white dark:text-slate-900"
          >
            <Play className="w-3.5 h-3.5" /> Start Assessment
          </Link>
        }
      />

      <div className="flex flex-wrap items-center gap-3">
        <label className="text-xs font-medium text-slate-600 dark:text-slate-400 flex items-center gap-2">
          Status:
          <select
            aria-label="Filter assessments by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
          >
            <option value="">All States</option>
            <option value="QUEUED">QUEUED</option>
            <option value="IMPORTING">IMPORTING</option>
            <option value="SCANNING">SCANNING</option>
            <option value="NORMALIZING">NORMALIZING</option>
            <option value="COMPLETED">COMPLETED</option>
            <option value="PARTIAL">PARTIAL</option>
            <option value="FAILED">FAILED</option>
            <option value="CANCELLED">CANCELLED</option>
          </select>
        </label>
        <label className="text-xs font-medium text-slate-600 dark:text-slate-400 flex items-center gap-2">
          Intensity:
          <select
            aria-label="Filter assessments by intensity"
            value={intensityFilter}
            onChange={(e) => setIntensityFilter(e.target.value)}
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
          >
            <option value="">All Tiers</option>
            <option value="QUICK">QUICK</option>
            <option value="STANDARD">STANDARD</option>
            <option value="DEEP">DEEP</option>
          </select>
        </label>
      </div>

      {isLoading && <LoadingState message="Loading project assessments..." />}
      {error && <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />}

      {data && (
        <>
          <MetricGrid>
            <MetricCard label="Total Assessments" value={data.total} />
            <MetricCard
              label="Completed"
              value={items.filter((a) => a.status === 'COMPLETED').length}
              tone="success"
            />
            <MetricCard
              label="Partial Coverage"
              value={items.filter((a) => a.status === 'PARTIAL').length}
              tone="warning"
            />
            <MetricCard
              label="Failed / Cancelled"
              value={items.filter((a) => a.status === 'FAILED' || a.status === 'CANCELLED').length}
              tone="danger"
            />
          </MetricGrid>

          <SectionCard
            title="Assessment Runs"
            subtitle="Omitted higher-tier tools and unavailable infrastructure are recorded explicitly — never reported as Pass."
          >
            {items.length === 0 ? (
              <EmptyState
                title="No Assessments Found"
                description="Start a new repository or target audit to execute offline security scanners and populate assessment records."
                action={
                  <Link
                    to="/"
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 text-white text-xs font-semibold"
                  >
                    Start New Audit
                  </Link>
                }
              />
            ) : (
              <div className="space-y-4">
                {items.map((a) => {
                  const cov = a.intensity_coverage as
                    | {
                        omitted_by_intensity_count?: number;
                        omission_notice?: string;
                        executed_tools_count?: number;
                      }
                    | undefined;
                  const canCancel = ['QUEUED', 'IMPORTING', 'SCANNING', 'NORMALIZING'].includes(a.status);
                  return (
                    <div
                      key={a.id}
                      className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-3 bg-slate-50/40 dark:bg-slate-950/30"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5 flex-wrap">
                          <StatusBadge status={a.status} />
                          <span className="font-mono text-xs font-bold text-slate-900 dark:text-white">
                            {a.repository_name || a.id.slice(0, 12)}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-[11px] font-mono">
                            {a.intensity}
                          </span>
                          {a.commit_sha && (
                            <span className="text-[11px] font-mono text-slate-500">rev: {a.commit_sha.slice(0, 10)}</span>
                          )}
                        </div>
                        <div className="flex items-center gap-2 text-xs">
                          <Link
                            to={`/audits/${a.id}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-300 dark:border-slate-700 hover:bg-white dark:hover:bg-slate-800 font-medium"
                          >
                            Progress <ExternalLink className="w-3 h-3" />
                          </Link>
                          <Link
                            to={`/audits/${a.id}/security`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-indigo-600 text-white font-medium"
                          >
                            Findings ({a.findings_count})
                          </Link>
                          {canCancel && (
                            <button
                              type="button"
                              onClick={() => void handleCancel(a.id)}
                              disabled={cancellingId === a.id}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-rose-600 text-white font-medium disabled:opacity-50"
                            >
                              <XCircle className="w-3 h-3" /> Cancel
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px] text-slate-600 dark:text-slate-400">
                        <div>
                          <span className="text-slate-400 block">Created</span>
                          <span className="font-mono">{a.created_at ? new Date(a.created_at).toLocaleString() : '—'}</span>
                        </div>
                        <div>
                          <span className="text-slate-400 block">Scanner Runs / Receipts</span>
                          <span className="font-mono">
                            {a.scanner_runs_count} runs · {a.receipts_available} completed
                          </span>
                        </div>
                        <div>
                          <span className="text-slate-400 block">Stage</span>
                          <span className="font-mono">{a.current_stage}</span>
                        </div>
                        <div>
                          <span className="text-slate-400 block">Omitted by Intensity</span>
                          <span className="font-mono">
                            {cov?.omitted_by_intensity_count !== undefined ? `${cov.omitted_by_intensity_count} tools` : '—'}
                          </span>
                        </div>
                      </div>

                      {cov?.omission_notice && (
                        <p className="text-[11px] text-amber-800 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/40 px-3 py-1.5 rounded-lg border border-amber-200 dark:border-amber-900">
                          {cov.omission_notice}
                        </p>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </SectionCard>
        </>
      )}
    </div>
  );
};
