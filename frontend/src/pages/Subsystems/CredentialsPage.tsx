import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchWorkspaceFindings } from '../../services/workspaceApi';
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

export const CredentialsPage: React.FC = () => {
  const { activeOrgId, activeProjectId, selectedAuditId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'credentials', selectedAuditId],
    queryFn: ({ signal }) =>
      fetchWorkspaceFindings(activeOrgId!, activeProjectId!, {
        auditId: selectedAuditId,
        category: 'secrets',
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
        title="Credentials & Secrets Hygiene"
        subtitle="Detected secret patterns redacted at the parser boundary. Raw secret values are never stored or rendered."
        badge="E10 · Secrets"
      />

      <RestrictedCapabilityBanner
        title="Pattern Detection vs. Live Credential Validity"
        description="Secret scanners detect exposed credential patterns and high-entropy artifacts offline. SecureScan does NOT contact third-party providers to test live credential validity. All excerpts are redacted as [REDACTED:<type>]."
      />

      {isLoading && <LoadingState message="Loading redacted credential findings..." />}
      {error && <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />}

      {data && (
        <>
          <MetricGrid>
            <MetricCard label="Secret Findings" value={data.total} tone={data.total > 0 ? 'danger' : 'default'} />
            <MetricCard label="Critical" value={Number(data.severity_counts.CRITICAL ?? 0)} tone="danger" />
            <MetricCard label="High" value={Number(data.severity_counts.HIGH ?? 0)} tone="warning" />
            <MetricCard label="Raw Values Exposed" value={0} tone="success" hint="Parser-boundary redaction enforced" />
          </MetricGrid>

          <SectionCard title="Redacted Secret Detections">
            {items.length === 0 ? (
              <EmptyState
                title="No Secret Findings Persisted"
                description="Run a repository assessment to scan source code and git history with Gitleaks, TruffleHog, Detect-Secrets, and Talisman."
              />
            ) : (
              <div className="space-y-4">
                {items.map((f) => (
                  <div key={f.id} className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <StatusBadge status={f.severity} />
                        <span className="font-semibold text-xs text-slate-900 dark:text-white">{f.title}</span>
                        <span className="font-mono text-[11px] text-slate-500">
                          {f.file_path}:{f.start_line} · tool: {f.tool}
                        </span>
                      </div>
                      <Link
                        to={`/findings/${f.id}`}
                        className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600 hover:underline"
                      >
                        Remediation <ExternalLink className="w-3 h-3" />
                      </Link>
                    </div>
                    <EvidenceCodeBlock
                      text={f.redacted_snippet}
                      label={`Digest: ${f.evidence_digest ? f.evidence_digest.slice(0, 16) : 'n/a'} · Pattern match (not live-verified)`}
                    />
                    {f.how_to_fix && <p className="text-xs text-slate-600 dark:text-slate-400">{f.how_to_fix}</p>}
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
