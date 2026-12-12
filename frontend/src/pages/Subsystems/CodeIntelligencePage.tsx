import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchPlatformAtlas } from '../../services/platformApi';
import { fetchWorkspaceApplications, fetchWorkspaceEngineering, fetchWorkspaceFindings } from '../../services/workspaceApi';
import { tenantQueryKey } from '../../services/queryKeys';
import {
  EmptyState,
  ErrorState,
  EvidenceCodeBlock,
  LoadingState,
  MetricCard,
  MetricGrid,
  PageHeader,
  RestrictedCapabilityBanner,
  SectionCard,
  StatusBadge,
  WorkspaceRequiredState,
} from '../../components/ui/Primitives';

export const CodeIntelligencePage: React.FC = () => {
  const { activeUserId, activeOrgId, activeProjectId, selectedAuditId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const appsQ = useQuery({
    queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'applications'),
    queryFn: ({ signal }) => fetchWorkspaceApplications(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });
  const atlasQ = useQuery({
    queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'atlas'),
    queryFn: ({ signal }) => fetchPlatformAtlas(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });
  const engQ = useQuery({
    queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'engineering', selectedAuditId),
    queryFn: ({ signal }) => fetchWorkspaceEngineering(activeOrgId!, activeProjectId!, { auditId: selectedAuditId, signal }),
    enabled: Boolean(activeOrgId && activeProjectId),
  });
  const findingsQ = useQuery({
    queryKey: tenantQueryKey(activeUserId, activeOrgId, activeProjectId, 'code-findings', selectedAuditId),
    queryFn: ({ signal }) =>
      fetchWorkspaceFindings(activeOrgId!, activeProjectId!, {
        auditId: selectedAuditId,
        category: 'sast,injection,crypto,auth,syntax,complexity,maintainability,unreachable_code,duplication,unused_code,code_quality,configuration',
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

  const repos = appsQ.data?.repositories ?? [];
  const languages = Array.from(new Set(repos.flatMap((r) => r.detected_languages)));
  const nodes = atlasQ.data?.nodes ?? [];
  const findings = findingsQ.data?.items ?? [];
  const engineCounts = findingsQ.data?.engine_counts ?? {};
  const e02QualityCount =
    typeof engineCounts.E02 === 'number'
      ? engineCounts.E02
      : findings.filter((f) => f.engine === 'E02').length;
  const e06SastCount =
    Object.entries(engineCounts)
      .filter(([eng]) => eng !== 'E02')
      .reduce((acc, [, n]) => acc + (typeof n === 'number' ? n : 0), 0) ||
    findings.filter((f) => f.engine !== 'E02').length;

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Code Intelligence & Quality Assurance"
        subtitle="Static discovery (E01), offline code quality/complexity (E02), and SAST security findings (E06)."
        badge="E01 · E02 · E06"
      />

      <RestrictedCapabilityBanner
        tone="info"
        title="E02 Offline Code Quality Active · Distinct From Security Vulnerabilities"
        description={
          engQ.data?.notice ||
          'Displays E01 static discovery, E02 offline quality/complexity/syntax diagnostics (Ruff --isolated + Python AST + Node syntax), and E06 SAST findings. Code quality diagnostics are separated from security vulnerabilities.'
        }
      />

      {(appsQ.isLoading || findingsQ.isLoading) && <LoadingState message="Loading code intelligence records..." />}
      {findingsQ.error && <ErrorState message={(findingsQ.error as Error).message} />}

      <MetricGrid>
        <MetricCard label="Languages Detected" value={languages.length} hint={languages.slice(0, 4).join(', ') || 'None yet'} />
        <MetricCard label="Atlas Components" value={nodes.length} hint="Observed AST/config nodes" />
        <MetricCard label="Code Quality (E02)" value={e02QualityCount} tone="default" hint="Non-security quality diagnostics" />
        <MetricCard label="SAST Findings (E06)" value={e06SastCount} tone="warning" hint="Security vulnerabilities only" />
      </MetricGrid>

      <SectionCard title="Source-Code Findings" subtitle="Untrusted source snippets are redacted and escaped as plain text.">
        {findings.length === 0 ? (
          <EmptyState
            title="No Source-Code Findings Recorded"
            description="Run an assessment on a repository in this project to populate SAST findings and Atlas code nodes."
          />
        ) : (
          <div className="space-y-4">
            {findings.map((f) => (
              <div key={f.id} className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <StatusBadge status={f.severity} />
                    <span className="font-semibold text-xs text-slate-900 dark:text-white">{f.title}</span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {f.file_path}:{f.start_line} · {f.rule_id}
                    </span>
                  </div>
                  <Link
                    to={`/findings/${f.id}`}
                    className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 hover:underline"
                  >
                    Inspect <ExternalLink className="w-3 h-3" />
                  </Link>
                </div>
                <EvidenceCodeBlock text={f.redacted_snippet} label={`${f.tool} (${f.file_path}:${f.start_line})`} />
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
};
