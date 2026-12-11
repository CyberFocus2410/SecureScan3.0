import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchPlatformAtlas, fetchPlatformEngines } from '../../services/platformApi';
import { fetchWorkspaceApplications } from '../../services/workspaceApi';
import {
  EmptyState,
  LoadingState,
  MetricCard,
  MetricGrid,
  PageHeader,
  RestrictedCapabilityBanner,
  SectionCard,
  StatusBadge,
  WorkspaceRequiredState,
} from '../../components/ui/Primitives';

export const FunctionalTestingPage: React.FC = () => {
  const { activeOrgId, activeProjectId, provisionPersonalWorkspace, provisioning } = useWorkspace();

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
  const enginesQ = useQuery({
    queryKey: ['platform-engines'],
    queryFn: fetchPlatformEngines,
  });

  if (!activeOrgId || !activeProjectId) {
    return (
      <div className="max-w-6xl mx-auto px-4 py-8">
        <WorkspaceRequiredState onProvision={provisionPersonalWorkspace} provisioning={provisioning} />
      </div>
    );
  }

  const testNodes = (atlasQ.data?.nodes ?? []).filter(
    (n) =>
      n.node_type.toLowerCase().includes('test') ||
      (n.source_file || '').toLowerCase().includes('test') ||
      n.name.toLowerCase().includes('pytest') ||
      n.name.toLowerCase().includes('vitest'),
  );
  const engE03_E05 = (enginesQ.data?.engines ?? []).filter((e) => ['E03', 'E04', 'E05'].includes(e.engine_id));

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Functional Testing & Build Assurance"
        subtitle="Detected repository test artifacts and honest capability posture for E03–E05."
        badge="E03–E05 · WP-04 Deferred"
      />

      <RestrictedCapabilityBanner
        title="Untrusted Customer Build & Test Execution Restricted (WP-04)"
        description="Executing customer build scripts (npm install, mvn, pip install) and untrusted test suites (pytest, Vitest, Playwright) is intentionally disabled in WP-03 to prevent host/worker compromise. Isolated build microVM execution will be implemented in WP-04."
      />

      {(appsQ.isLoading || enginesQ.isLoading) && <LoadingState message="Loading engine states and test artifacts..." />}

      <MetricGrid>
        <MetricCard label="Repositories in Scope" value={appsQ.data?.repositories.length ?? 0} />
        <MetricCard label="Detected Test Artifacts" value={testNodes.length} hint="Static Atlas observations" />
        <MetricCard label="E03–E05 Active Engines" value={0} tone="warning" hint="Deferred to WP-04 microVMs" />
        <MetricCard label="Executed Customer Tests" value={0} hint="Blocked by execution policy" />
      </MetricGrid>

      <SectionCard title="E03–E05 Engine Capability Restrictions">
        <div className="grid sm:grid-cols-3 gap-3">
          {engE03_E05.map((e) => (
            <div key={e.engine_id} className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-bold">{e.engine_id}</span>
                <StatusBadge status={e.state} />
              </div>
              <p className="text-xs font-semibold">{e.name}</p>
              <p className="text-[11px] text-slate-500">{(e.limitations ?? []).join(' ') || 'Unavailable pending WP-04.'}</p>
            </div>
          ))}
        </div>
      </SectionCard>

      <SectionCard title="Observed Test Artifacts (Static Inspection Only)">
        {testNodes.length === 0 ? (
          <EmptyState
            title="No Test Artifacts Indexed Yet"
            description="Run an offline repository assessment to index repository structure into Atlas without executing customer test code."
          />
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {testNodes.map((n) => (
              <li key={n.node_id} className="py-2 flex items-center justify-between">
                <span className="font-mono font-medium">{n.name}</span>
                <span className="font-mono text-slate-500">{n.source_file || n.node_type}</span>
              </li>
            ))}
          </ul>
        )}
      </SectionCard>
    </div>
  );
};
