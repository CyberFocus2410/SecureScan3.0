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
    queryKey: ['tenant', activeOrgId, activeProjectId, 'code-findings', selectedAuditId],
    queryFn: ({ signal }) =>
      fetchWorkspaceFindings(activeOrgId!, activeProjectId!, {
        auditId: selectedAuditId,
        category: 'sast,injection,crypto,auth',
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
  const frameworks = Array.from(new Set(repos.flatMap((r) => r.detected_frameworks)));
  const nodes = atlasQ.data?.nodes ?? [];
  const findings = findingsQ.data?.items ?? [];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Code Intelligence & Static Analysis"
        subtitle="Detected languages, frameworks, Atlas source components, and security-oriented SAST findings."
        badge="E01 · E06"
      />

      <RestrictedCapabilityBanner
        tone="info"
        title="Security SAST Active vs. Future E02–E04 Engines"
        description="Displays persisted security-oriented static analysis (E06) and Atlas AST indexing (E01). Maintainability/typing (E02), isolated builds (E03), and runtime profiling (E04) remain deferred to WP-04. Source excerpts are rendered strictly as untrusted plain text."
      />

      {(appsQ.isLoading || findingsQ.isLoading) && <LoadingState message="Loading code intelligence records..." />}
      {findingsQ.error && <ErrorState message={(findingsQ.error as Error).message} />}

      <MetricGrid>
        <MetricCard label="Languages Detected" value={languages.length} hint={languages.slice(0, 4).join(', ') || 'None yet'} />
        <MetricCard label="Frameworks" value={frameworks.length} hint={frameworks.slice(0, 4).join(', ') || 'None yet'} />
        <MetricCard label="Atlas Components" value={nodes.length} hint="Observed AST/config nodes" />
        <MetricCard label="SAST Findings" value={findingsQ.data?.total ?? 0} tone="warning" />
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
