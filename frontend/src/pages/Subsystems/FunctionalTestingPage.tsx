import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchPlatformAtlas, fetchPlatformEngines } from '../../services/platformApi';
import { fetchWorkspaceApplications, fetchWorkspaceEngineering } from '../../services/workspaceApi';
import { tenantQueryKey } from '../../services/queryKeys';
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
        title="Build, Runtime & Functional Assurance"
        subtitle="WP-04 E03–E05 engineering capabilities, 10-language support matrix, stage outcomes, and observed test artifacts."
        badge="E02–E05 · WP-04"
      />

      <RestrictedCapabilityBanner
        title="Dedicated Application Isolation Required for Live E03–E05 Execution"
        description={
          engQ.data?.notice ||
          'E02 Code Quality operates offline in WP-01 Docker isolation. E03 (Build), E04 (Runtime), and E05 (Functional Testing) remain IMPLEMENTED_RESTRICTED until a dedicated microVM runtime (Firecracker/gVisor/Kata) and verified offline dependency cache are provisioned.'
        }
      />

      {(appsQ.isLoading || enginesQ.isLoading || engQ.isLoading) && <LoadingState message="Loading WP-04 engineering capabilities and stage results..." />}

      <MetricGrid>
        <MetricCard label="Repositories in Scope" value={appsQ.data?.repositories.length ?? 0} />
        <MetricCard label="Detected Test Artifacts" value={testNodes.length} hint="Static Atlas observations" />
        <MetricCard
          label="E02 Code Quality"
          value={String((engQ.data?.capabilities?.code_quality as Record<string, unknown> | undefined)?.disposition ?? 'OPERATIONAL_VERIFIED').replace(/_/g, ' ')}
          tone="success"
          hint="WP-01 offline Docker sandbox"
        />
        <MetricCard
          label="E03–E05 App Execution"
          value={String((engQ.data?.capabilities?.app_build as Record<string, unknown> | undefined)?.disposition ?? 'IMPLEMENTED_RESTRICTED').replace(/_/g, ' ')}
          tone="warning"
          hint="MicroVM runtime required"
        />
      </MetricGrid>

      {engQ.data?.language_support_matrix && engQ.data.language_support_matrix.length > 0 && (
        <SectionCard title="10-Language Engineering Capability Matrix" subtitle="Authoritative per-language discovery, quality, build, runtime, and functional test support.">
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Language</th>
                  <th className="py-2 px-2">Discovery</th>
                  <th className="py-2 px-2">E02 Quality</th>
                  <th className="py-2 px-2">E03 Build</th>
                  <th className="py-2 px-2">E04 Runtime</th>
                  <th className="py-2 pl-2">E05 Functional</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {engQ.data.language_support_matrix.map((row) => (
                  <tr key={String(row.language)}>
                    <td className="py-2 pr-3 font-semibold">{String(row.language)}</td>
                    <td className="py-2 px-2"><StatusBadge status={String(row.discovery)} /></td>
                    <td className="py-2 px-2"><StatusBadge status={String(row.code_quality_e02)} /></td>
                    <td className="py-2 px-2"><StatusBadge status={String(row.build_e03)} /></td>
                    <td className="py-2 px-2"><StatusBadge status={String(row.runtime_e04)} /></td>
                    <td className="py-2 pl-2"><StatusBadge status={String(row.functional_e05)} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </SectionCard>
      )}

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
