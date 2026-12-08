import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Building2,
  FolderKanban,
  Users,
  ShieldCheck,
  AlertTriangle,
  ArchiveRestore,
  Plus,
  UserMinus,
  CheckCircle2,
} from 'lucide-react';
import { useWorkspace } from '../../auth/WorkspaceContext';
import { LinkedIdentitiesSection } from '../../components/LinkedIdentitiesSection';
import {
  assignOrgMemberRole,
  assignProjectMemberRole,
  claimLegacyResource,
  createOrganization,
  createProject,
  fetchHealth,
  getOrgDashboard,
  listAudits,
  listOrgAuditLogs,
  listOrgMembers,
  listProjectMembers,
  listScopedRepositories,
  listTargets,
  revokeOrgMember,
} from '../../services/api';

const ORG_ROLES = ['org_owner', 'org_admin', 'security_engineer', 'developer', 'auditor', 'viewer'] as const;
const PROJECT_ROLES = ['org_admin', 'security_engineer', 'developer', 'auditor', 'viewer'] as const;

export const WorkspacePage: React.FC = () => {
  const queryClient = useQueryClient();
  const {
    organizations,
    projects,
    activeOrgId,
    activeProjectId,
    activeOrg,
    activeProject,
    selectOrganization,
    selectProject,
    refreshWorkspace,
    workspaceSignal,
  } = useWorkspace();

  const [orgName, setOrgName] = useState('');
  const [orgSlug, setOrgSlug] = useState('');
  const [projName, setProjName] = useState('');
  const [projSlug, setProjSlug] = useState('');
  const [memberUserId, setMemberUserId] = useState('');
  const [memberRole, setMemberRole] = useState<string>('viewer');
  const [projMemberUserId, setProjMemberUserId] = useState('');
  const [projMemberRole, setProjMemberRole] = useState<string>('viewer');
  const [confirmRevokeUser, setConfirmRevokeUser] = useState<string | null>(null);

  const [claimType, setClaimType] = useState<'repository' | 'target' | 'audit'>('audit');
  const [claimResourceId, setClaimResourceId] = useState('');
  const [claimLegacySession, setClaimLegacySession] = useState('');

  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const { data: health } = useQuery({
    queryKey: ['assessment-health'],
    queryFn: fetchHealth,
  });

  const { data: dashboard } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'dashboard'],
    queryFn: () => getOrgDashboard(activeOrgId!, activeProjectId, workspaceSignal),
    enabled: Boolean(activeOrgId),
  });

  const { data: orgMembers = [] } = useQuery({
    queryKey: ['tenant', activeOrgId, 'org-members'],
    queryFn: () => listOrgMembers(activeOrgId!, workspaceSignal),
    enabled: Boolean(activeOrgId),
  });

  const { data: projectMembers = [] } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'project-members'],
    queryFn: () => listProjectMembers(activeOrgId!, activeProjectId!, workspaceSignal),
    enabled: Boolean(activeOrgId && activeProjectId),
  });

  const { data: audits = [] } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'audits'],
    queryFn: () => listAudits({ organizationId: activeOrgId, projectId: activeProjectId, signal: workspaceSignal }),
    enabled: Boolean(activeOrgId),
  });

  const { data: targets = [] } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'targets'],
    queryFn: () => listTargets(workspaceSignal),
    enabled: Boolean(activeOrgId),
  });

  const { data: repositories = [] } = useQuery({
    queryKey: ['tenant', activeOrgId, activeProjectId, 'repositories'],
    queryFn: () => listScopedRepositories(activeOrgId!, activeProjectId, workspaceSignal),
    enabled: Boolean(activeOrgId),
    retry: false,
  });

  const { data: auditLogs = [], isError: auditLogsDenied } = useQuery({
    queryKey: ['tenant', activeOrgId, 'audit-logs'],
    queryFn: () => listOrgAuditLogs(activeOrgId!, 50, workspaceSignal),
    enabled: Boolean(activeOrgId),
    retry: false,
  });

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const created = await createOrganization(orgName.trim(), orgSlug.trim());
      setOrgName('');
      setOrgSlug('');
      await refreshWorkspace();
      selectOrganization(created.id);
      setStatusMessage(`Created organization "${created.name}".`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to create organization.');
    }
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrgId) return;
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const created = await createProject(activeOrgId, projName.trim(), projSlug.trim());
      setProjName('');
      setProjSlug('');
      await refreshWorkspace();
      selectProject(created.id);
      setStatusMessage(`Created project "${created.name}".`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to create project.');
    }
  };

  const handleAssignOrgMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrgId) return;
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await assignOrgMemberRole(activeOrgId, memberUserId.trim(), memberRole);
      setMemberUserId('');
      await queryClient.invalidateQueries({ queryKey: ['tenant', activeOrgId, 'org-members'] });
      setStatusMessage('Organization member role updated.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to assign organization role.');
    }
  };

  const handleRevokeOrgMember = async (userId: string) => {
    if (!activeOrgId) return;
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await revokeOrgMember(activeOrgId, userId);
      setConfirmRevokeUser(null);
      await queryClient.invalidateQueries({ queryKey: ['tenant', activeOrgId, 'org-members'] });
      setStatusMessage('Organization membership revoked.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to revoke organization membership.');
    }
  };

  const handleAssignProjectMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrgId || !activeProjectId) return;
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await assignProjectMemberRole(activeOrgId, activeProjectId, projMemberUserId.trim(), projMemberRole);
      setProjMemberUserId('');
      await queryClient.invalidateQueries({
        queryKey: ['tenant', activeOrgId, activeProjectId, 'project-members'],
      });
      setStatusMessage('Project member role updated.');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to assign project role.');
    }
  };

  const handleClaimLegacy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeOrgId || !activeProjectId) return;
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const res = await claimLegacyResource(
        activeOrgId,
        activeProjectId,
        claimType,
        claimResourceId.trim(),
        claimLegacySession.trim()
      );
      setClaimResourceId('');
      setClaimLegacySession('');
      await queryClient.invalidateQueries({ queryKey: ['tenant', activeOrgId] });
      setStatusMessage(
        `Claimed ${res.resource_type} ${res.resource_id} into project ${res.project_id}.`
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Legacy ownership claim failed.');
    }
  };

  const capabilities = health?.assessment_execution?.capabilities;

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Tenant Workspace &amp; RBAC Administration</h1>
          <p className="text-sm text-slate-500">
            Active scope: {activeOrg ? activeOrg.name : 'None'} / {activeProject ? activeProject.name : 'All Projects'}
          </p>
        </div>
        <div className="text-xs px-3 py-1.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-900">
          Assessment Capabilities: static={capabilities?.static ?? 'UNAVAILABLE'}, dast={capabilities?.dast ?? 'UNAVAILABLE'},
          sbom={capabilities?.sbom ?? 'UNAVAILABLE'}, dpdp={capabilities?.dpdp ?? 'UNAVAILABLE'}
        </div>
      </div>

      {statusMessage && (
        <div className="p-3.5 bg-emerald-50 border border-emerald-200 rounded-lg text-sm text-emerald-800 flex items-center space-x-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
          <span>{statusMessage}</span>
        </div>
      )}

      {errorMessage && (
        <div role="alert" className="p-3.5 bg-rose-50 border border-rose-200 rounded-lg text-sm text-rose-800 flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0" />
          <span>{errorMessage}</span>
        </div>
      )}

      {(!activeOrg || !activeProject) && (
        <div className="p-4 bg-indigo-50 border border-indigo-200 rounded-xl text-xs text-indigo-900 space-y-1">
          <p className="font-semibold">First-Time Workspace Setup</p>
          <p>
            1. Confirm your account · 2. Create or select a workspace organization · 3. Create a project · 4. Access
            the SecureScan dashboard. New accounts never inherit existing organization roles or historical data automatically.
          </p>
        </div>
      )}

      {dashboard && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="bg-white border border-slate-200 rounded-xl p-4">
            <div className="text-xs text-slate-500">Scoped Audits</div>
            <div className="text-2xl font-bold text-slate-900 mt-1">{dashboard.audits}</div>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-4">
            <div className="text-xs text-slate-500">Scoped Repositories</div>
            <div className="text-2xl font-bold text-slate-900 mt-1">{dashboard.repositories}</div>
          </div>
          <div className="bg-white border border-slate-200 rounded-xl p-4">
            <div className="text-xs text-slate-500">Scoped Targets</div>
            <div className="text-2xl font-bold text-slate-900 mt-1">{dashboard.targets}</div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-base font-semibold text-slate-900 flex items-center space-x-2">
            <Building2 className="w-4 h-4 text-indigo-600" />
            <span>Organizations ({organizations.length})</span>
          </h2>
          <div className="space-y-2">
            {organizations.map((org) => (
              <button
                key={org.id}
                type="button"
                onClick={() => selectOrganization(org.id)}
                className={`w-full text-left px-3 py-2 rounded-lg border text-sm flex items-center justify-between ${
                  org.id === activeOrgId
                    ? 'border-indigo-500 bg-indigo-50 text-indigo-900'
                    : 'border-slate-200 hover:bg-slate-50 text-slate-800'
                }`}
              >
                <span className="font-medium">{org.name}</span>
                <span className="text-xs px-2 py-0.5 rounded bg-white border border-slate-200">{org.role_key}</span>
              </button>
            ))}
          </div>
          <form onSubmit={handleCreateOrg} className="pt-2 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              type="text"
              required
              placeholder="Organization name"
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
            />
            <input
              type="text"
              required
              placeholder="slug (e.g. acme-sec)"
              value={orgSlug}
              onChange={(e) => setOrgSlug(e.target.value)}
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
            />
            <button
              type="submit"
              className="inline-flex items-center justify-center space-x-1 px-3 py-1.5 rounded-lg bg-indigo-600 text-white text-sm font-medium hover:bg-indigo-700"
            >
              <Plus className="w-4 h-4" />
              <span>Create Org</span>
            </button>
          </form>
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-base font-semibold text-slate-900 flex items-center space-x-2">
            <FolderKanban className="w-4 h-4 text-indigo-600" />
            <span>Projects ({projects.length})</span>
          </h2>
          <div className="space-y-2">
            {projects.map((proj) => (
              <button
                key={proj.id}
                type="button"
                onClick={() => selectProject(proj.id)}
                className={`w-full text-left px-3 py-2 rounded-lg border text-sm flex items-center justify-between ${
                  proj.id === activeProjectId
                    ? 'border-indigo-500 bg-indigo-50 text-indigo-900'
                    : 'border-slate-200 hover:bg-slate-50 text-slate-800'
                }`}
              >
                <span className="font-medium">{proj.name}</span>
                <span className="text-xs text-slate-500 font-mono">{proj.slug}</span>
              </button>
            ))}
          </div>
          <form onSubmit={handleCreateProject} className="pt-2 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              type="text"
              required
              placeholder="Project name"
              value={projName}
              onChange={(e) => setProjName(e.target.value)}
              disabled={!activeOrgId}
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm disabled:bg-slate-100"
            />
            <input
              type="text"
              required
              placeholder="slug (e.g. core-api)"
              value={projSlug}
              onChange={(e) => setProjSlug(e.target.value)}
              disabled={!activeOrgId}
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm disabled:bg-slate-100"
            />
            <button
              type="submit"
              disabled={!activeOrgId}
              className="inline-flex items-center justify-center space-x-1 px-3 py-1.5 rounded-lg bg-indigo-600 disabled:bg-indigo-300 text-white text-sm font-medium hover:bg-indigo-700"
            >
              <Plus className="w-4 h-4" />
              <span>Create Project</span>
            </button>
          </form>
        </section>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-base font-semibold text-slate-900 flex items-center space-x-2">
            <Users className="w-4 h-4 text-indigo-600" />
            <span>Organization Members &amp; Roles</span>
          </h2>
          <div className="divide-y divide-slate-100">
            {orgMembers.map((m) => (
              <div key={m.user_id} className="py-2.5 flex items-center justify-between text-sm">
                <div>
                  <span className="font-mono text-xs text-slate-800">{m.user_id}</span>
                  <span className="ml-2 px-2 py-0.5 text-xs rounded bg-slate-100 text-slate-700">{m.role_key}</span>
                </div>
                {confirmRevokeUser === m.user_id ? (
                  <div className="flex items-center space-x-2">
                    <button
                      type="button"
                      onClick={() => void handleRevokeOrgMember(m.user_id)}
                      className="text-xs px-2 py-1 rounded bg-rose-600 text-white"
                    >
                      Confirm Revoke
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmRevokeUser(null)}
                      className="text-xs px-2 py-1 rounded border border-slate-200"
                    >
                      Cancel
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmRevokeUser(m.user_id)}
                    className="inline-flex items-center space-x-1 text-xs text-rose-700 hover:text-rose-800"
                  >
                    <UserMinus className="w-3.5 h-3.5" />
                    <span>Revoke</span>
                  </button>
                )}
              </div>
            ))}
          </div>
          <form onSubmit={handleAssignOrgMember} className="pt-2 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              type="text"
              required
              placeholder="User ID"
              value={memberUserId}
              onChange={(e) => setMemberUserId(e.target.value)}
              disabled={!activeOrgId}
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
            />
            <select
              aria-label="Organization member role"
              value={memberRole}
              onChange={(e) => setMemberRole(e.target.value)}
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm bg-white"
            >
              {ORG_ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button
              type="submit"
              disabled={!activeOrgId}
              className="px-3 py-1.5 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800"
            >
              Assign Org Role
            </button>
          </form>
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-base font-semibold text-slate-900 flex items-center space-x-2">
            <ShieldCheck className="w-4 h-4 text-indigo-600" />
            <span>Project Members &amp; Roles</span>
          </h2>
          <div className="divide-y divide-slate-100">
            {projectMembers.map((m) => (
              <div key={m.user_id} className="py-2.5 flex items-center justify-between text-sm">
                <span className="font-mono text-xs text-slate-800">{m.user_id}</span>
                <span className="px-2 py-0.5 text-xs rounded bg-slate-100 text-slate-700">{m.role_key}</span>
              </div>
            ))}
          </div>
          <form onSubmit={handleAssignProjectMember} className="pt-2 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              type="text"
              required
              placeholder="User ID"
              value={projMemberUserId}
              onChange={(e) => setProjMemberUserId(e.target.value)}
              disabled={!activeOrgId || !activeProjectId}
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm disabled:bg-slate-100"
            />
            <select
              aria-label="Project member role"
              value={projMemberRole}
              onChange={(e) => setProjMemberRole(e.target.value)}
              disabled={!activeOrgId || !activeProjectId}
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm bg-white"
            >
              {PROJECT_ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button
              type="submit"
              disabled={!activeOrgId || !activeProjectId}
              className="px-3 py-1.5 rounded-lg bg-slate-900 disabled:bg-slate-300 text-white text-sm font-medium hover:bg-slate-800"
            >
              Assign Project Role
            </button>
          </form>
        </section>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <h2 className="text-base font-semibold text-slate-900">
            Tenant Audits ({audits.length}), Targets ({targets.length}) &amp; Repositories ({repositories.length})
          </h2>
          {audits.length === 0 && repositories.length === 0 ? (
            <p className="text-sm text-slate-500">No audits or repositories in the selected tenant scope.</p>
          ) : (
            <div className="divide-y divide-slate-100">
              {audits.slice(0, 10).map((a) => (
                <div key={a.id} className="py-2 flex items-center justify-between text-sm">
                  <Link to={`/audits/${a.id}`} className="font-mono text-xs text-indigo-600 hover:underline">
                    {a.id}
                  </Link>
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-100 text-slate-700">{a.status}</span>
                </div>
              ))}
              {repositories.slice(0, 10).map((r) => (
                <div key={r.id} className="py-2 flex items-center justify-between text-sm">
                  <span className="font-mono text-xs text-slate-700">
                    {r.github_owner}/{r.github_repo} ({r.default_branch})
                  </span>
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-100 text-slate-600">repo</span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <h2 className="text-base font-semibold text-slate-900">Authorization Audit Log ({auditLogs.length})</h2>
          {auditLogsDenied ? (
            <p className="text-sm text-slate-500">Audit log access requires organization auditor or admin permissions.</p>
          ) : auditLogs.length === 0 ? (
            <p className="text-sm text-slate-500">No authorization audit events recorded for this organization.</p>
          ) : (
            <div className="divide-y divide-slate-100 max-h-60 overflow-y-auto">
              {auditLogs.slice(0, 20).map((ev) => (
                <div key={ev.id} className="py-2 flex items-center justify-between text-xs">
                  <div>
                    <span className="font-semibold text-slate-800">{ev.decision}</span>{' '}
                    <span className="text-slate-600">{ev.permission}</span>{' '}
                    <span className="font-mono text-slate-500">{ev.reason_code}</span>
                  </div>
                  <span className="text-slate-400">{ev.created_at ?? ''}</span>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <h2 className="text-base font-semibold text-slate-900 flex items-center space-x-2">
            <ArchiveRestore className="w-4 h-4 text-indigo-600" />
            <span>Explicit Legacy Resource Ownership Claim</span>
          </h2>
          <p className="text-xs text-slate-500">
            Transition a historical pre-Phase 02.5 resource into the selected project using its original legacy session ID.
          </p>
          <form onSubmit={handleClaimLegacy} className="space-y-2.5">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <select
                aria-label="Legacy resource type"
                value={claimType}
                onChange={(e) => setClaimType(e.target.value as 'repository' | 'target' | 'audit')}
                className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm bg-white"
              >
                <option value="audit">audit</option>
                <option value="repository">repository</option>
                <option value="target">target</option>
              </select>
              <input
                type="text"
                required
                placeholder="Resource ID"
                value={claimResourceId}
                onChange={(e) => setClaimResourceId(e.target.value)}
                className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
              />
              <input
                type="text"
                required
                placeholder="Legacy Session ID"
                value={claimLegacySession}
                onChange={(e) => setClaimLegacySession(e.target.value)}
                className="border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
              />
            </div>
            <button
              type="submit"
              disabled={!activeOrgId || !activeProjectId}
              className="px-4 py-1.5 rounded-lg bg-indigo-600 disabled:bg-indigo-300 text-white text-sm font-medium hover:bg-indigo-700"
            >
              Claim Legacy Resource
            </button>
          </form>
        </section>
      </div>

      <LinkedIdentitiesSection />
    </div>
  );
};
