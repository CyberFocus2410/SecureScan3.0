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

export const ApiIntelligencePage: React.FC = () => {
  const { activeOrgId, activeProjectId, selectedAuditId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const atlasQ = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'atlas'],
    queryFn: ({ signal }) => fetchPlatformAtlas(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });
  const appsQ = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'applications'],
    queryFn: ({ signal }) => fetchWorkspaceApplications(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });
  const findingsQ = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'api-findings', selectedAuditId],
    queryFn: ({ signal }) =>
      fetchWorkspaceFindings(activeOrgId!, activeProjectId!, {
        auditId: selectedAuditId,
        category: 'api_security,api,auth,dast',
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

  const endpointNodes = (atlasQ.data?.nodes ?? []).filter((n) =>
    ['endpoint', 'route', 'api', 'openapi', 'graphql'].some((k) => n.node_type.toLowerCase().includes(k)),
  );
  const observedEdges = (atlasQ.data?.edges ?? []).filter((e) => e.label === 'observed');
  const inferredEdges = (atlasQ.data?.edges ?? []).filter((e) => e.label !== 'observed');
  const verifiedTargets = (appsQ.data?.targets ?? []).filter((t) => t.verified).length;
  const findings = findingsQ.data?.items ?? [];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="API Intelligence & Contract Assurance"
        subtitle="Static route discovery (observed vs. inferred), API/BOLA findings, and target verification posture."
        badge="E08 · E09"
      />

      <RestrictedCapabilityBanner
        title="Passive Static Discovery Active; Active API Fuzzing Restricted"
        description="Static OpenAPI/route analysis operates offline. Active API fuzzers (Schemathesis, RESTler, Arjun) and live BOLA matrix probing remain blocked until target ownership verification and a verified internal egress proxy are provisioned."
      />

      {findingsQ.isLoading && <LoadingState message="Loading API findings and Atlas routes..." />}
      {findingsQ.error && <ErrorState message={(findingsQ.error as Error).message} />}

      <MetricGrid>
        <MetricCard label="Discovered API Nodes" value={endpointNodes.length} />
        <MetricCard label="Observed vs Inferred Edges" value={`${observedEdges.length} / ${inferredEdges.length}`} />
        <MetricCard label="Verified Targets" value={verifiedTargets} tone={verifiedTargets > 0 ? 'success' : 'warning'} />
        <MetricCard label="API Findings" value={findingsQ.data?.total ?? 0} tone="warning" />
      </MetricGrid>

      <SectionCard title="API Security & BOLA Findings">
        {findings.length === 0 ? (
          <EmptyState
            title="No API Findings Persisted"
            description="Run an assessment on a backend repository to analyze route auth guards, BOLA patterns, and OpenAPI definitions."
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
