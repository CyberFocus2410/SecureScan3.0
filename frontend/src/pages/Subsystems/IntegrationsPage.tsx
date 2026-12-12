import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchWorkspaceIntegrations } from '../../services/workspaceApi';
import {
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

export const IntegrationsPage: React.FC = () => {
  const { activeOrgId, activeProjectId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'integrations'],
    queryFn: ({ signal }) => fetchWorkspaceIntegrations(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });

  if (!activeOrgId || !activeProjectId) {
    return (
      <div className="max-w-6xl mx-auto px-4 py-8">
        <WorkspaceRequiredState onProvision={provisionPersonalWorkspace} provisioning={provisioning} />
      </div>
    );
  }

  const items = data?.integrations ?? [];

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Integrations & External Prerequisites"
        subtitle="Authoritative status of authentication providers, GitHub PR writes, offline intelligence, and cloud/AI connectors."
        badge="H-008 · H-013 · H-014"
      />

      <RestrictedCapabilityBanner
        tone="info"
        title="Zero Plaintext Secrets Exposed"
        description="This view reports integration availability states only. Environment credentials are managed out-of-band by operators and are never exposed or editable via browser UI."
      />

      {isLoading && <LoadingState message="Loading integration capability states..." />}
      {error && <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />}

      {data && (
        <>
          <MetricGrid>
            <MetricCard label="Isolation Backend" value={data.isolation_backend} />
            <MetricCard label="Connected" value={items.filter((i) => i.state === 'CONNECTED').length} tone="success" />
            <MetricCard
              label="Credentials Required"
              value={items.filter((i) => i.state === 'CREDENTIALS_REQUIRED').length}
              tone="warning"
            />
            <MetricCard
              label="Restricted / Infra Req"
              value={items.filter((i) => i.state === 'RESTRICTED' || i.state === 'INFRASTRUCTURE_REQUIRED').length}
              tone="warning"
            />
          </MetricGrid>

          <SectionCard title="Configured & Restricted Integrations">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <tr>
                    <th className="py-2.5 pr-4 font-semibold">Integration</th>
                    <th className="py-2.5 px-3 font-semibold">Category</th>
                    <th className="py-2.5 px-3 font-semibold">State</th>
                    <th className="py-2.5 pl-3 font-semibold">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {items.map((item) => (
                    <tr key={item.id}>
                      <td className="py-2.5 pr-4 font-semibold text-slate-900 dark:text-white">{item.name}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-500">{item.category}</td>
                      <td className="py-2.5 px-3"><StatusBadge status={item.state} /></td>
                      <td className="py-2.5 pl-3 text-[11px] text-slate-600 dark:text-slate-400">{item.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SectionCard>
        </>
      )}
    </div>
  );
};
