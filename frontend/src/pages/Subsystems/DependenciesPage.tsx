import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { generatePlatformExport } from '../../services/platformApi';
import { fetchWorkspaceDependencies } from '../../services/workspaceApi';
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

export const DependenciesPage: React.FC = () => {
  const { activeOrgId, activeProjectId, selectedAuditId, provisionPersonalWorkspace, provisioning } = useWorkspace();
  const [exportStatus, setExportStatus] = React.useState<string | null>(null);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'dependencies', selectedAuditId],
    queryFn: ({ signal }) =>
      fetchWorkspaceDependencies(activeOrgId!, activeProjectId!, { auditId: selectedAuditId, signal }),
    enabled: Boolean(activeOrgId && activeProjectId),
  });

  if (!activeOrgId || !activeProjectId) {
    return (
      <div className="max-w-6xl mx-auto px-4 py-8">
        <WorkspaceRequiredState onProvision={provisionPersonalWorkspace} provisioning={provisioning} />
      </div>
    );
  }

  const handleExport = async (fmt: 'cyclonedx' | 'spdx') => {
    setExportStatus(`Generating ${fmt.toUpperCase()} export...`);
    try {
      const res = await generatePlatformExport(activeOrgId, activeProjectId, fmt);
      setExportStatus(`Exported ${res.filename} (SHA-256: ${res.sha256.slice(0, 12)}...)`);
    } catch (err) {
      setExportStatus(`Export failed: ${err instanceof Error ? err.message : 'Error'}`);
    }
  };

  const intelEntries = Object.entries(data?.offline_intel ?? {});

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Dependencies, SBOM & Offline Advisory Intelligence"
        subtitle="Persisted SBOM components, license policy observations, and offline vulnerability database snapshot readiness."
        badge="E11 · Supply Chain"
        actions={
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => void handleExport('cyclonedx')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Download className="w-3.5 h-3.5" /> Export CycloneDX
            </button>
            <button
              type="button"
              onClick={() => void handleExport('spdx')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Download className="w-3.5 h-3.5" /> Export SPDX
            </button>
          </div>
        }
      />

      {exportStatus && (
        <div role="status" className="text-xs font-mono px-4 py-2 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
          {exportStatus}
        </div>
      )}

      {data && <RestrictedCapabilityBanner title="Inventory vs. CVE Verification Distinction" description={data.notice} />}
      {isLoading && <LoadingState message="Loading SBOM inventory and offline advisory status..." />}
      {error && <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />}

      {data && (
        <>
          <MetricGrid>
            <MetricCard label="SBOM Components" value={data.total_components} hint="Extracted from manifests/lockfiles" />
            <MetricCard label="SCA Findings" value={data.vulnerability_findings_count} tone="warning" />
            <MetricCard label="License Findings" value={data.license_findings_count} />
            <MetricCard
              label="Offline Datasets Ready"
              value={`${intelEntries.filter(([, v]) => (v as { status?: string }).status === 'AVAILABLE').length}/${intelEntries.length}`}
              tone="warning"
              hint="CONFIGURATION_REQUIRED when absent"
            />
          </MetricGrid>

          <SectionCard
            title="Offline Vulnerability Intelligence Datasets (H-014)"
            subtitle="SHA-256 manifest verification checks file integrity only, not authenticated upstream publisher identity."
          >
            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {intelEntries.map(([dsId, meta]) => {
                const m = meta as { status?: string; version?: string; reason?: string };
                return (
                  <div key={dsId} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold">{dsId}</span>
                      <StatusBadge status={m.status === 'MISSING' ? 'CONFIGURATION_REQUIRED' : m.status || 'NOT_VERIFIED'} />
                    </div>
                    <p className="text-[11px] text-slate-500 line-clamp-2">{m.reason || 'Snapshot status recorded.'}</p>
                  </div>
                );
              })}
            </div>
          </SectionCard>

          <SectionCard title="Persisted SBOM Components">
            {data.components.length === 0 ? (
              <EmptyState
                title="No SBOM Components Persisted"
                description="Run an assessment on a repository containing package lockfiles to extract CycloneDX/SPDX component inventory."
              />
            ) : (
              <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2 pr-3 font-semibold">Package</th>
                      <th className="py-2 px-3 font-semibold">Version</th>
                      <th className="py-2 px-3 font-semibold">Ecosystem</th>
                      <th className="py-2 px-3 font-semibold">License</th>
                      <th className="py-2 pl-3 font-semibold">PURL</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {data.components.map((c) => (
                      <tr key={c.id}>
                        <td className="py-2 pr-3 font-semibold text-slate-900 dark:text-white">{c.name}</td>
                        <td className="py-2 px-3 font-mono text-[11px]">{c.version}</td>
                        <td className="py-2 px-3 font-mono text-[11px]">{c.ecosystem}</td>
                        <td className="py-2 px-3 text-[11px]">{c.license || '—'}</td>
                        <td className="py-2 pl-3 font-mono text-[11px] text-slate-500 truncate max-w-xs">{c.purl || '—'}</td>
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
