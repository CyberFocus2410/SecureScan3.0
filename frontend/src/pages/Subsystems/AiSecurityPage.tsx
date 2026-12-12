import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchToolCatalog } from '../../services/api';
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

export const AiSecurityPage: React.FC = () => {
  const { activeOrgId, activeProjectId, selectedAuditId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const findingsQ = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'ai-findings', selectedAuditId],
    queryFn: ({ signal }) =>
      fetchWorkspaceFindings(activeOrgId!, activeProjectId!, {
        auditId: selectedAuditId,
        category: 'ai_security',
        limit: 100,
        signal,
      }),
    enabled: Boolean(activeOrgId && activeProjectId),
  });
  const catalogQ = useQuery({
    queryKey: ['tool-catalog'],
    queryFn: ({ signal }) => fetchToolCatalog(signal),
  });

  if (!activeOrgId || !activeProjectId) {
    return (
      <div className="max-w-6xl mx-auto px-4 py-8">
        <WorkspaceRequiredState onProvision={provisionPersonalWorkspace} provisioning={provisioning} />
      </div>
    );
  }

  const aiTools = (catalogQ.data?.tools ?? []).filter((t) => t.engine_id === 'E15');
  const items = findingsQ.data?.items ?? [];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="AI & LLM Application Security"
        subtitle="Static LLM prompt-injection, Promptfoo config, ML model serialization findings, and AI capability states."
        badge="E15 · AI Security"
      />

      <RestrictedCapabilityBanner
        title="Static AI Auditing Operational; Live Red-Team Endpoints Restricted (WP-05)"
        description="Offline AI code/model/Promptfoo config auditing runs locally. Live adversarial LLM probes (Garak, PyRIT) remain CREDENTIALS_REQUIRED / BLOCKED without target endpoints and verified egress. Adaptive multi-agent AI Swarm execution belongs to WP-05."
      />

      {findingsQ.isLoading && <LoadingState message="Loading AI security findings..." />}
      {findingsQ.error && <ErrorState message={(findingsQ.error as Error).message} />}

      <MetricGrid>
        <MetricCard label="AI Security Findings" value={findingsQ.data?.total ?? 0} tone="warning" />
        <MetricCard label="Registered E15 Tools" value={aiTools.length} />
        <MetricCard
          label="Operational / Verified"
          value={aiTools.filter((t) => t.capability_state === 'VERIFIED' || t.capability_state === 'OPERATIONAL').length}
          tone="success"
        />
        <MetricCard
          label="Credentials Required"
          value={aiTools.filter((t) => t.capability_state === 'CREDENTIALS_REQUIRED').length}
          tone="warning"
        />
      </MetricGrid>

      <SectionCard title="E15 AI Security Tool Capabilities">
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {aiTools.map((t) => (
            <div key={t.id} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-xs">{t.display_name}</span>
                <StatusBadge status={t.capability_state || t.status} />
              </div>
              <p className="text-[11px] text-slate-500 line-clamp-2">{t.reason}</p>
            </div>
          ))}
        </div>
      </SectionCard>

      <SectionCard title="Persisted AI & ML Findings">
        {items.length === 0 ? (
          <EmptyState
            title="No AI Security Findings Recorded"
            description="Run an assessment on a repository containing LLM prompts, Promptfoo configs, or ML model artifacts."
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
    </div>
  );
};
