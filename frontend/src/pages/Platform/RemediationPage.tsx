import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { GitPullRequest, ShieldCheck } from 'lucide-react';
import { useOptionalWorkspace } from '../../auth/WorkspaceContext';
import { fetchRemediationApprovals } from '../../services/platformApi';
import { tenantQueryKey } from '../../services/queryKeys';

export const RemediationPage: React.FC = () => {
  const workspace = useOptionalWorkspace();
  const userId = workspace?.activeUserId ?? null;
  const orgId = workspace?.activeOrgId ?? '';
  const projectId = workspace?.activeProjectId ?? '';

  const { data, isLoading } = useQuery({
    queryKey: tenantQueryKey(userId, orgId, projectId, 'platform-remediation'),
    queryFn: ({ signal }) => fetchRemediationApprovals(orgId, projectId, signal),
    enabled: Boolean(orgId && projectId),
  });

  return (
    <div className="max-w-6xl mx-auto px-4 py-8 space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-white">Verified AI Remediation (Resolve)</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Isolated worktree patching, build/functional/security re-verification, and mandatory human approval queue.
        </p>
      </header>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-center justify-between text-xs">
        <span className="flex items-center gap-2 font-semibold">
          <GitPullRequest className="w-4 h-4 text-indigo-500" />
          Live GitHub Writes: {data?.live_github_writes ? 'Enabled' : 'Disabled (H-008/H-009 Human Gate)'}
        </span>
        <span className="flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400 font-medium">
          <ShieldCheck className="w-4 h-4" /> Anti-Self-Approval Enforced
        </span>
      </div>

      {!orgId || !projectId ? (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center text-sm text-slate-600 dark:text-slate-400">
          Select an organization and project in Workspace to review pending remediation approvals.
        </div>
      ) : isLoading ? (
        <p className="text-sm text-slate-500">Loading remediation approvals...</p>
      ) : data && data.items.length > 0 ? (
        <ul className="space-y-3">
          {data.items.map((item) => (
            <li key={item.approval_id} className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs">
              <p className="font-semibold">{item.summary}</p>
              <p className="text-slate-500 font-mono mt-1">
                Finding: {item.finding_id} · Proposer: {item.proposer_agent_id} · Status: {item.status}
              </p>
            </li>
          ))}
        </ul>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 p-8 text-center text-sm text-slate-600 dark:text-slate-400">
          No pending human remediation approvals in this project.
        </div>
      )}
    </div>
  );
};
