import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink, Search } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchWorkspaceFindings } from '../../services/workspaceApi';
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

export const SecurityHubPage: React.FC = () => {
  const { activeOrgId, activeProjectId, selectedAuditId, provisionPersonalWorkspace, provisioning } = useWorkspace();
  const [severity, setSeverity] = React.useState('');
  const [category, setCategory] = React.useState('');
  const [search, setSearch] = React.useState('');

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'security-findings', selectedAuditId, severity, category, search],
    queryFn: ({ signal }) =>
      fetchWorkspaceFindings(activeOrgId!, activeProjectId!, {
        auditId: selectedAuditId,
        severity: severity || undefined,
        category: category || undefined,
        search: search || undefined,
        limit: 100,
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

  const sevCounts = data?.severity_counts ?? {};

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Security Assurance Hub"
        subtitle="Deduplicated persisted vulnerabilities with native + normalized severity, tool attribution, and corroborating evidence."
        badge="E06–E15"
      />

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px] max-w-sm">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="search"
            aria-label="Search findings by rule, title, or path"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule, title, or file path..."
            className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs"
          />
        </div>
        <select
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
          <option value="INFO">INFO</option>
        </select>
        <select
          aria-label="Filter by category"
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs"
        >
          <option value="">All Categories</option>
          <option value="sast">SAST</option>
          <option value="secrets">Secrets</option>
          <option value="sca">SCA / Supply Chain</option>
          <option value="iac">Infrastructure / IaC</option>
          <option value="api_security">API Security</option>
          <option value="database">Database</option>
          <option value="ai_security">AI Security</option>
        </select>
      </div>

      {isLoading && <LoadingState message="Loading persisted security findings..." />}
      {error && <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />}

      {data && (
        <>
          <MetricGrid>
            <MetricCard label="Total Findings" value={data.total} hint="Deduplicated in scope" />
            <MetricCard label="Critical" value={Number(sevCounts.CRITICAL ?? 0)} tone="danger" />
            <MetricCard label="High" value={Number(sevCounts.HIGH ?? 0)} tone="warning" />
            <MetricCard label="Medium / Low" value={Number(sevCounts.MEDIUM ?? 0) + Number(sevCounts.LOW ?? 0)} />
          </MetricGrid>

          <SectionCard
            title="Consolidated Vulnerability Ledger"
            subtitle="Click any finding to inspect redacted evidence, SHA-256 digest, corroboration, and Fix Pack."
          >
            {data.items.length === 0 ? (
              <EmptyState
                title="No Findings Recorded in Current Scope"
                description="Zero findings does not establish absence of vulnerabilities if assessments have not run or engines were omitted."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 pr-3 font-semibold">Severity (Norm / Native)</th>
                      <th className="py-2.5 px-3 font-semibold">Finding & Rule</th>
                      <th className="py-2.5 px-3 font-semibold">Location</th>
                      <th className="py-2.5 px-3 font-semibold">Tool</th>
                      <th className="py-2.5 px-3 font-semibold">Evidence</th>
                      <th className="py-2.5 pl-3 font-semibold text-right">Detail</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {data.items.map((f) => (
                      <tr key={f.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                        <td className="py-2.5 pr-3 whitespace-nowrap">
                          <StatusBadge status={f.severity} />
                          {f.native_severity && f.native_severity !== f.severity && (
                            <span className="ml-1.5 text-[10px] font-mono text-slate-400">({f.native_severity})</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="font-semibold text-slate-900 dark:text-white line-clamp-1">{f.title}</div>
                          <div className="text-[11px] font-mono text-slate-500">
                            {f.rule_id} · {f.category}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 dark:text-slate-400 max-w-[200px] truncate">
                          {f.file_path}:{f.start_line}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {f.tool} {f.tool_version ? `v${f.tool_version}` : ''}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                          {f.corroborating_evidence_count} rec · {f.evidence_digest ? f.evidence_digest.slice(0, 8) : '—'}
                        </td>
                        <td className="py-2.5 pl-3 text-right whitespace-nowrap">
                          <Link
                            to={`/findings/${f.id}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-medium"
                          >
                            Inspect <ExternalLink className="w-3 h-3" />
                          </Link>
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
