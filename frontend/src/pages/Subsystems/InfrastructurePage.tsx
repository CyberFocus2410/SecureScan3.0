import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchWorkspaceFindings } from '../../services/workspaceApi';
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

export const InfrastructurePage: React.FC = () => {
  const { activeOrgId, activeProjectId, selectedAuditId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'infra-findings', selectedAuditId],
    queryFn: ({ signal }) =>
      fetchWorkspaceFindings(activeOrgId!, activeProjectId!, {
        auditId: selectedAuditId,
        category: 'iac,container,cicd,cloud,tls,misconfig',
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

  const items = data?.items ?? [];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Infrastructure, Containers & CI/CD Security"
        subtitle="Assessed repository Dockerfiles, Kubernetes manifests, Terraform modules, and GitHub Workflows."
        badge="E12 · E13"
      />

      <RestrictedCapabilityBanner
        title="Repository IaC Configuration vs. Live Cloud CSPM"
        description="Findings below assess target repository infrastructure manifests (Checkov, Hadolint, Kube-Linter, Zizmor, Actionlint), NOT the host running SecureScan. Live cloud CSPM connectors (Prowler, ScoutSuite, Steampipe, Cartography) remain CREDENTIALS_REQUIRED / BLOCKED until configured."
      />

      {isLoading && <LoadingState message="Loading infrastructure security findings..." />}
      {error && <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />}

      {data && (
        <>
          <MetricGrid>
            <MetricCard label="Infrastructure Findings" value={data.total} tone="warning" />
            <MetricCard label="Critical" value={Number(data.severity_counts.CRITICAL ?? 0)} tone="danger" />
            <MetricCard label="High" value={Number(data.severity_counts.HIGH ?? 0)} tone="warning" />
            <MetricCard label="Live Cloud CSPM" value="Restricted" tone="warning" hint="Credentials + egress required" />
          </MetricGrid>

          <SectionCard title="Persisted IaC, Container & CI/CD Findings">
            {items.length === 0 ? (
              <EmptyState
                title="No Infrastructure Findings Recorded"
                description="Run an assessment on a repository containing Dockerfiles, Terraform, Kubernetes, or GitHub Actions workflows."
              />
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                {items.map((f) => (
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
        </>
      )}
    </div>
  );
};
