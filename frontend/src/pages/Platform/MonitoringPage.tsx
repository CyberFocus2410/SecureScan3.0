import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, Shield } from 'lucide-react';
import { useOptionalWorkspace } from '../../auth/WorkspaceContext';
import { fetchMonitoringSummary } from '../../services/platformApi';
import { tenantQueryKey } from '../../services/queryKeys';

export const MonitoringPage: React.FC = () => {
  const workspace = useOptionalWorkspace();
  const userId = workspace?.activeUserId ?? null;
  const orgId = workspace?.activeOrgId ?? '';
  const projectId = workspace?.activeProjectId ?? '';

  const { data, isLoading } = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'platform-monitoring'),
    queryFn: ({ signal }) => fetchMonitoringSummary(orgId, projectId, signal),
    enabled: Boolean(orgId && projectId),
  });

  const categories = data?.categories_supported ?? [
    'tls_cert_expiry',
    'dns_header_drift',
    'dependency_cve_advisory',
    'repo_branch_drift',
    'api_service_uptime_sla',
    'runtime_exception_log_spike',
    'compliance_posture_drift',
    'agent_budget_anomaly',
  ];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Continuous Monitoring (Sentinel)</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Explicitly enrolled continuous monitoring, alert deduplication, quotas, and reappearance detection.
        </p>
      </header>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-center justify-between text-xs">
        <span className="flex items-center gap-2 font-semibold">
          <Shield className="w-4 h-4 text-emerald-500" />
          Unenrolled Targets Touch Prohibited: {data?.unenrolled_touch_prohibited ?? true ? 'Enforced' : 'Off'}
        </span>
        <span className="font-mono text-slate-500">Alerts: {data?.alerts_count ?? 0}</span>
      </div>

      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
        <h2 className="text-sm font-semibold flex items-center gap-2">
          <Activity className="w-4 h-4 text-indigo-500" /> Supported §23 Monitoring Categories
        </h2>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
          {categories.map((c) => (
            <div key={c} className="p-2.5 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono">
              {c}
            </div>
          ))}
        </div>
      </section>

      {!orgId || !projectId ? (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center text-sm text-slate-600 dark:text-slate-400">
          Select an organization and project in Workspace to view enrolled monitoring targets.
        </div>
      ) : isLoading ? (
        <p className="text-sm text-slate-500">Loading Sentinel monitoring targets...</p>
      ) : data && data.enrolled_targets.length > 0 ? (
        <ul className="space-y-2 text-xs">
          {data.enrolled_targets.map((t) => (
            <li key={t.target_id} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              {t.target_uri} ({t.status})
            </li>
          ))}
        </ul>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center text-sm text-slate-600 dark:text-slate-400">
          Zero targets explicitly enrolled in Sentinel for this project. Unenrolled targets are never scanned.
        </div>
      )}
    </div>
  );
};
