import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchPlatformAtlas } from '../../services/platformApi';
import { fetchWorkspaceApplications, fetchWorkspaceFindings } from '../../services/workspaceApi';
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

export const DatabasePage: React.FC = () => {
  const { activeOrgId, activeProjectId, selectedAuditId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const appsQ = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'applications'],
    queryFn: ({ signal }) => fetchWorkspaceApplications(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });
  const atlasQ = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'atlas'],
    queryFn: ({ signal }) => fetchPlatformAtlas(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });
  const findingsQ = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'db-findings', selectedAuditId],
    queryFn: ({ signal }) =>
      fetchWorkspaceFindings(activeOrgId!, activeProjectId!, {
        auditId: selectedAuditId,
        category: 'database,db,dpdp',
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

  const dbNodes = (atlasQ.data?.nodes ?? []).filter((n) =>
    ['database', 'model', 'table', 'schema', 'sql'].some((k) => n.node_type.toLowerCase().includes(k)),
  );
  const runtimeCap = appsQ.data?.capabilities?.runtime_database || 'UNAVAILABLE';
  const findings = findingsQ.data?.items ?? [];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Database Security Assurance"
        subtitle="Source-based schema, SQL, RLS, and NoSQL hardening findings. Raw connection strings and credentials are never displayed."
        badge="E16 · Read-Only"
      />

      <RestrictedCapabilityBanner
        title={`Static Schema Inspection Active · Live Runtime DB Probing: ${runtimeCap}`}
        description="Observations below originate from static source/schema analysis (db_static, sqlfluff, pgaudit-rls, nosql-hardening). Live read-only runtime database inspection remains gated behind RUNTIME_DB_ENABLED=true and verified target ownership."
      />

      {findingsQ.isLoading && <LoadingState message="Loading database security findings..." />}
      {findingsQ.error && <ErrorState message={(findingsQ.error as Error).message} />}

      <MetricGrid>
        <MetricCard label="Schema / Model Artifacts" value={dbNodes.length} />
        <MetricCard label="Static DB Findings" value={findingsQ.data?.total ?? 0} tone="warning" />
        <MetricCard label="Runtime DB Capability" value={String(runtimeCap)} tone={runtimeCap === 'AVAILABLE' ? 'success' : 'warning'} />
        <MetricCard label="Write / DDL Permissions" value="Zero" tone="success" hint="Read-only by design" />
      </MetricGrid>

      <SectionCard title="Database & Access-Control Findings">
        {findings.length === 0 ? (
          <EmptyState
            title="No Database Security Findings Persisted"
            description="Run an assessment on a repository containing SQL migrations, ORM models, or database configurations."
          />
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {findings.map((f) => (
              <div key={f.id} className="py-3 flex flex-wrap items-center justify-between gap-2">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <StatusBadge status={f.severity} />
                    <span className="font-semibold text-slate-900 dark:text-white">{f.title}</span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-500">
                    {f.file_path}:{f.start_line} · {f.tool} · {f.rule_id}
                  </div>
                </div>
                <Link to={`/findings/${f.id}`} className="inline-flex items-center gap-1 text-indigo-600 font-medium">
                  Inspect <ExternalLink className="w-3 h-3" />
                </Link>
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
};
