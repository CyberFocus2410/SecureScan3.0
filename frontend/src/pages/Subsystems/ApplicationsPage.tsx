import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink, FolderGit2, Globe, Play, Plus } from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { fetchWorkspaceApplications } from '../../services/workspaceApi';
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

export const ApplicationsPage: React.FC = () => {
  const { activeOrgId, activeProjectId, provisionPersonalWorkspace, provisioning } = useWorkspace();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'applications'],
    queryFn: ({ signal }) => fetchWorkspaceApplications(activeOrgId!, activeProjectId!, signal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });

  if (!activeOrgId || !activeProjectId) {
    return (
      <div className="max-w-6xl mx-auto px-4 py-8">
        <WorkspaceRequiredState onProvision={provisionPersonalWorkspace} provisioning={provisioning} />
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <PageHeader
        title="Applications & Scoped Assets"
        subtitle="Authorized source repositories, uploaded archives, and registered web targets in the active project."
        badge="E01 · E06 · E14"
        actions={
          <Link
            to="/"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800 dark:bg-white dark:text-slate-900"
          >
            <Plus className="w-3.5 h-3.5" /> Register / Start Audit
          </Link>
        }
      />

      {data && data.capabilities.static !== 'AVAILABLE' && (
        <RestrictedCapabilityBanner
          title="Isolated Execution Gate Active"
          description="Static assessment execution is currently UNAVAILABLE in this environment. Repositories and targets remain inventory-only until isolated worker execution is enabled."
        />
      )}

      {isLoading && <LoadingState message="Loading authorized repositories and targets..." />}
      {error && <ErrorState message={(error as Error).message} onRetry={() => void refetch()} />}

      {data && (
        <>
          <MetricGrid>
            <MetricCard label="Repositories" value={data.repositories.length} hint="Authorized in active project" />
            <MetricCard label="Registered Targets" value={data.targets.length} hint="Live web / API hosts" />
            <MetricCard
              label="Verified Targets"
              value={data.targets.filter((t) => t.verified).length}
              tone="success"
              hint="Ownership DNS/HTTP verified"
            />
            <MetricCard
              label="Static Execution"
              value={String(data.capabilities.static || 'UNAVAILABLE')}
              tone={data.capabilities.static === 'AVAILABLE' ? 'success' : 'warning'}
              hint={`Dynamic: ${String(data.capabilities.dynamic || 'UNAVAILABLE')}`}
            />
          </MetricGrid>

          <SectionCard
            title="Source Repositories"
            subtitle="Connected GitHub repositories and uploaded source archives scoped to this project."
          >
            {data.repositories.length === 0 ? (
              <EmptyState
                title="No Repositories Connected Yet"
                description="Connect a GitHub repository or upload a source archive from New Audit to start scanning."
                action={
                  <Link
                    to="/"
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 text-white text-xs font-semibold hover:bg-indigo-700"
                  >
                    <Play className="w-3.5 h-3.5" /> Connect Repository
                  </Link>
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 pr-4 font-semibold">Repository</th>
                      <th className="py-2.5 px-3 font-semibold">Branch / Revision</th>
                      <th className="py-2.5 px-3 font-semibold">Languages</th>
                      <th className="py-2.5 px-3 font-semibold">Latest Assessment</th>
                      <th className="py-2.5 pl-3 font-semibold text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {data.repositories.map((repo) => (
                      <tr key={repo.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                        <td className="py-3 pr-4">
                          <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                            <FolderGit2 className="w-4 h-4 text-indigo-500 flex-shrink-0" />
                            <span>
                              {repo.github_owner}/{repo.github_repo}
                            </span>
                          </div>
                          <div className="text-[11px] font-mono text-slate-500 truncate max-w-xs">
                            {repo.canonical_url}
                          </div>
                        </td>
                        <td className="py-3 px-3 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          <div>{repo.default_branch}</div>
                          <div className="text-slate-400">
                            {repo.last_commit_sha ? repo.last_commit_sha.slice(0, 12) : 'unscanned'}
                          </div>
                        </td>
                        <td className="py-3 px-3 text-[11px] text-slate-600 dark:text-slate-400">
                          {(repo.detected_languages ?? []).length > 0 ? (repo.detected_languages ?? []).join(', ') : '—'}
                        </td>
                        <td className="py-3 px-3">
                          {repo.latest_audit_status ? (
                            <StatusBadge status={repo.latest_audit_status} />
                          ) : (
                            <span className="text-slate-400">Not scanned</span>
                          )}
                        </td>
                        <td className="py-3 pl-3 text-right whitespace-nowrap space-x-2">
                          {repo.latest_audit_id && (
                            <Link
                              to={`/audits/${repo.latest_audit_id}`}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 text-[11px] font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              View Audit <ExternalLink className="w-3 h-3" />
                            </Link>
                          )}
                          <Link
                            to="/"
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-900 text-white dark:bg-white dark:text-slate-900 text-[11px] font-medium"
                          >
                            New Scan
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>

          <SectionCard
            title="Registered Web & API Targets"
            subtitle="Active DAST and runtime probes remain blocked until target ownership verification succeeds."
          >
            {data.targets.length === 0 ? (
              <EmptyState
                title="No Web Targets Registered"
                description="Register an authorized website or API host on the New Audit page to run passive header/TLS checks or verified active probes."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <tr>
                      <th className="py-2.5 pr-4 font-semibold">Host / URL</th>
                      <th className="py-2.5 px-3 font-semibold">Verification</th>
                      <th className="py-2.5 px-3 font-semibold">Method</th>
                      <th className="py-2.5 pl-3 font-semibold">Registered</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {data.targets.map((t) => (
                      <tr key={t.id}>
                        <td className="py-3 pr-4">
                          <div className="flex items-center gap-2 font-medium text-slate-900 dark:text-white">
                            <Globe className="w-4 h-4 text-sky-500 flex-shrink-0" />
                            <span>{t.host}</span>
                          </div>
                          <div className="text-[11px] font-mono text-slate-500">{t.url}</div>
                        </td>
                        <td className="py-3 px-3">
                          <StatusBadge status={t.verified ? 'VERIFIED' : 'NOT_VERIFIED'} />
                        </td>
                        <td className="py-3 px-3 font-mono text-[11px] text-slate-500">
                          {t.verification_method || 'pending'}
                        </td>
                        <td className="py-3 pl-3 font-mono text-[11px] text-slate-500">
                          {t.created_at ? new Date(t.created_at).toLocaleString() : '—'}
                        </td>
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
