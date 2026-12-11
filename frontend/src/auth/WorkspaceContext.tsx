import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { listOrgProjects, listOrganizations } from '../services/api';
import { bootstrapPersonalWorkspace } from '../services/workspaceApi';
import { OrganizationSummary, ProjectSummary } from '../types/contracts';
import { useAuth } from './AuthContext';

interface WorkspaceContextValue {
  organizations: OrganizationSummary[];
  projects: ProjectSummary[];
  activeOrgId: string | null;
  activeProjectId: string | null;
  activeOrg: OrganizationSummary | null;
  activeProject: ProjectSummary | null;
  selectedAuditId: string | null;
  loading: boolean;
  provisioning: boolean;
  error: string | null;
  selectOrganization: (orgId: string | null) => void;
  selectProject: (projectId: string | null) => void;
  selectAudit: (auditId: string | null) => void;
  provisionPersonalWorkspace: () => Promise<void>;
  refreshWorkspace: () => Promise<void>;
  workspaceSignal: AbortSignal;
}

const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

export const WorkspaceProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { status } = useAuth();
  const queryClient = useQueryClient();

  const [organizations, setOrganizations] = useState<OrganizationSummary[]>([]);
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(null);
  const [activeProjectId, setActiveProjectId] = useState<string | null>(null);
  const [selectedAuditId, setSelectedAuditId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [provisioning, setProvisioning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const abortRef = useRef<AbortController>(new AbortController());
  const requestSeqRef = useRef(0);

  const resetAbort = useCallback(() => {
    abortRef.current.abort();
    abortRef.current = new AbortController();
    return abortRef.current.signal;
  }, []);

  const clearTenantQueries = useCallback(() => {
    queryClient.cancelQueries({ predicate: (q) => q.queryKey[0] === 'tenant' });
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] === 'tenant' });
  }, [queryClient]);

  const loadOrganizations = useCallback(async () => {
    if (status !== 'authenticated') {
      resetAbort();
      setOrganizations([]);
      setProjects([]);
      setActiveOrgId(null);
      setActiveProjectId(null);
      setSelectedAuditId(null);
      clearTenantQueries();
      return;
    }
    const seq = ++requestSeqRef.current;
    const signal = resetAbort();
    setLoading(true);
    setError(null);
    try {
      const orgs = await listOrganizations(signal);
      if (seq !== requestSeqRef.current) return;
      setOrganizations(orgs);
      setActiveOrgId((prev) => (prev && orgs.some((o) => o.id === prev) ? prev : orgs[0]?.id ?? null));
    } catch (err) {
      if (signal.aborted || seq !== requestSeqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load organizations.');
    } finally {
      if (seq === requestSeqRef.current) setLoading(false);
    }
  }, [status, resetAbort, clearTenantQueries]);

  useEffect(() => {
    void loadOrganizations();
  }, [loadOrganizations]);

  useEffect(() => {
    if (status !== 'authenticated' || !activeOrgId) {
      setProjects([]);
      setActiveProjectId(null);
      return;
    }
    const seq = ++requestSeqRef.current;
    const signal = resetAbort();
    setLoading(true);
    setError(null);
    listOrgProjects(activeOrgId, signal)
      .then((projs) => {
        if (seq !== requestSeqRef.current || signal.aborted) return;
        setProjects(projs);
        setActiveProjectId((prev) => (prev && projs.some((p) => p.id === prev) ? prev : projs[0]?.id ?? null));
      })
      .catch((err) => {
        if (signal.aborted || seq !== requestSeqRef.current) return;
        setProjects([]);
        setActiveProjectId(null);
        setError(err instanceof Error ? err.message : 'Failed to load projects.');
      })
      .finally(() => {
        if (seq === requestSeqRef.current) setLoading(false);
      });
  }, [status, activeOrgId, resetAbort]);

  const selectOrganization = useCallback(
    (orgId: string | null) => {
      resetAbort();
      clearTenantQueries();
      setProjects([]);
      setActiveProjectId(null);
      setSelectedAuditId(null);
      setActiveOrgId(orgId);
    },
    [resetAbort, clearTenantQueries]
  );

  const selectProject = useCallback(
    (projectId: string | null) => {
      resetAbort();
      clearTenantQueries();
      setSelectedAuditId(null);
      setActiveProjectId(projectId);
    },
    [resetAbort, clearTenantQueries]
  );

  const selectAudit = useCallback((auditId: string | null) => {
    setSelectedAuditId(auditId);
  }, []);

  const provisionPersonalWorkspace = useCallback(async () => {
    setProvisioning(true);
    setError(null);
    try {
      const res = await bootstrapPersonalWorkspace();
      await loadOrganizations();
      setActiveOrgId(res.organization_id);
      setActiveProjectId(res.project_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to provision personal workspace.');
    } finally {
      setProvisioning(false);
    }
  }, [loadOrganizations]);

  const activeOrg = organizations.find((o) => o.id === activeOrgId) ?? null;
  const activeProject = projects.find((p) => p.id === activeProjectId) ?? null;

  return (
    <WorkspaceContext.Provider
      value={{
        organizations,
        projects,
        activeOrgId,
        activeProjectId,
        activeOrg,
        activeProject,
        selectedAuditId,
        loading,
        provisioning,
        error,
        selectOrganization,
        selectProject,
        selectAudit,
        provisionPersonalWorkspace,
        refreshWorkspace: loadOrganizations,
        workspaceSignal: abortRef.current.signal,
      }}
    >
      {children}
    </WorkspaceContext.Provider>
  );
};

export function useOptionalWorkspace(): WorkspaceContextValue | null {
  return useContext(WorkspaceContext);
}

export function useWorkspace(): WorkspaceContextValue {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) throw new Error('useWorkspace must be used within WorkspaceProvider');
  return ctx;
}
