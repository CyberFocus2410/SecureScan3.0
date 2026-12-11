import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Building2, FolderKanban, KeyRound, LogOut, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { useWorkspace } from '../auth/WorkspaceContext';
import { fetchHealth } from '../services/api';

export const WorkspaceBar: React.FC = () => {
  const { status, principal, logout } = useAuth();
  const {
    organizations,
    projects,
    activeOrgId,
    activeProjectId,
    selectOrganization,
    selectProject,
    provisionPersonalWorkspace,
    provisioning,
  } = useWorkspace();
  const { data: health } = useQuery({
    queryKey: ['assessment-health'],
    queryFn: fetchHealth,
    refetchInterval: 30000,
    enabled: status === 'authenticated',
  });
  const executionReady = health?.assessment_execution?.status === 'READY';

  if (status !== 'authenticated' || !principal) {
    return null;
  }

  return (
    <div className="bg-slate-50 border-b border-slate-200">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-2 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center space-x-1.5">
            <Building2 className="w-3.5 h-3.5 text-slate-500" />
            <label htmlFor="workspace-org-select" className="sr-only">
              Active Organization
            </label>
            <select
              id="workspace-org-select"
              value={activeOrgId || ''}
              onChange={(e) => selectOrganization(e.target.value || null)}
              className="border border-slate-300 rounded-md bg-white px-2 py-1 text-xs text-slate-800"
            >
              {organizations.length === 0 && <option value="">No organizations</option>}
              {organizations.map((org) => (
                <option key={org.id} value={org.id}>
                  {org.name} ({org.role_key})
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center space-x-1.5">
            <FolderKanban className="w-3.5 h-3.5 text-slate-500" />
            <label htmlFor="workspace-project-select" className="sr-only">
              Active Project
            </label>
            <select
              id="workspace-project-select"
              value={activeProjectId || ''}
              onChange={(e) => selectProject(e.target.value || null)}
              disabled={!activeOrgId}
              className="border border-slate-300 rounded-md bg-white px-2 py-1 text-xs text-slate-800 disabled:bg-slate-100"
            >
              {projects.length === 0 && <option value="">No projects</option>}
              {projects.map((proj) => (
                <option key={proj.id} value={proj.id}>
                  {proj.name}
                </option>
              ))}
            </select>
          </div>

          {organizations.length === 0 && (
            <button
              type="button"
              disabled={provisioning}
              onClick={() => void provisionPersonalWorkspace()}
              className="px-2.5 py-1 rounded-md bg-emerald-600 text-white font-medium hover:bg-emerald-700 disabled:opacity-60"
            >
              {provisioning ? 'Provisioning...' : 'Create Personal Workspace'}
            </button>
          )}

          <Link
            to="/workspace"
            className="px-2 py-1 rounded-md bg-indigo-50 text-indigo-700 border border-indigo-200 font-medium hover:bg-indigo-100"
          >
            Workspace &amp; RBAC
          </Link>
        </div>

        <div className="flex items-center space-x-3 text-slate-600">
          {executionReady ? (
            <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-emerald-50 text-emerald-800 border border-emerald-200">
              <ShieldCheck className="w-3 h-3" />
              <span>Execution: Ready (Docker Sandbox)</span>
            </span>
          ) : (
            <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-amber-50 text-amber-800 border border-amber-200">
              <ShieldAlert className="w-3 h-3" />
              <span>Execution: Unavailable</span>
            </span>
          )}
          <span className="font-medium text-slate-800">{principal.subject || principal.user_id}</span>
          <Link to="/sessions" className="inline-flex items-center space-x-1 text-slate-600 hover:text-indigo-600">
            <KeyRound className="w-3.5 h-3.5" />
            <span>Sessions</span>
          </Link>
          <button
            type="button"
            onClick={() => void logout()}
            className="inline-flex items-center space-x-1 text-slate-600 hover:text-rose-600"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign out</span>
          </button>
        </div>
      </div>
    </div>
  );
};
