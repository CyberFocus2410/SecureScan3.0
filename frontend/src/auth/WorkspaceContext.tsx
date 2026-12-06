import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { listOrgProjects, listOrganizations } from '../services/api';
import { OrganizationSummary, ProjectSummary } from '../types/contracts';
import { useAuth } from './AuthContext';

interface WorkspaceContextValue {
  organizations: OrganizationSummary[];
  projects: ProjectSummary[];
  activeOrgId: string | null;
  activeProjectId: string | null;
  activeOrg: OrganizationSummary | null;
  activeProject: ProjectSummary | null;
  loading: boolean;
  error: string | null;
  selectOrganization: (orgId: string | null) => void;
  selectProject: (projectId: string | null) => void;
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
  const [loading, setLoading] = useState(false);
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
      setActiveOrgId(orgId);
    },
    [resetAbort, clearTenantQueries]
  );

  const selectProject = useCallback(
    (projectId: string | null) => {
      resetAbort();
      clearTenantQueries();
      setActiveProjectId(projectId);
    },
    [resetAbort, clearTenantQueries]
  );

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
        loading,
        error,
        selectOrganization,
        selectProject,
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
