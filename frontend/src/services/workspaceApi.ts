import { secureRequest } from './secureClient';
import type {
  BootstrapWorkspaceResponse,
  WorkspaceApplicationsResponse,
  WorkspaceAssessmentsResponse,
  WorkspaceDependenciesResponse,
  WorkspaceEngineeringResponse,
  WorkspaceFindingsResponse,
  WorkspaceIntegrationsResponse,
  WorkspacePerformanceResponse,
} from '../types/openapi.generated';

export type {
  BootstrapWorkspaceResponse,
  WorkspaceApplicationsResponse,
  WorkspaceAssessmentsResponse,
  WorkspaceDependenciesResponse,
  WorkspaceEngineeringResponse,
  WorkspaceFindingsResponse,
  WorkspaceIntegrationsResponse,
  WorkspacePerformanceResponse,
};

export function bootstrapPersonalWorkspace(): Promise<BootstrapWorkspaceResponse> {
  return secureRequest<BootstrapWorkspaceResponse>('/platform/workspace/bootstrap', {
    method: 'POST',
  });
}

export function fetchWorkspaceApplications(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<WorkspaceApplicationsResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<WorkspaceApplicationsResponse>(`/platform/workspace/applications?${qs.toString()}`, { signal });
}

export function fetchWorkspaceAssessments(
  organizationId: string,
  projectId: string,
  opts?: { status?: string; intensity?: string; limit?: number; offset?: number; signal?: AbortSignal },
): Promise<WorkspaceAssessmentsResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  if (opts?.status) qs.set('status', opts.status);
  if (opts?.intensity) qs.set('intensity', opts.intensity);
  if (opts?.limit) qs.set('limit', String(opts.limit));
  if (opts?.offset) qs.set('offset', String(opts.offset));
  return secureRequest<WorkspaceAssessmentsResponse>(`/platform/workspace/assessments?${qs.toString()}`, {
    signal: opts?.signal,
  });
}

export function fetchWorkspaceFindings(
  organizationId: string,
  projectId: string,
  opts?: {
    auditId?: string | null;
    severity?: string;
    category?: string;
    tool?: string;
    search?: string;
    limit?: number;
    offset?: number;
    signal?: AbortSignal;
  },
): Promise<WorkspaceFindingsResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  if (opts?.auditId) qs.set('audit_id', opts.auditId);
  if (opts?.severity) qs.set('severity', opts.severity);
  if (opts?.category) qs.set('category', opts.category);
  if (opts?.tool) qs.set('tool', opts.tool);
  if (opts?.search) qs.set('search', opts.search);
  if (opts?.limit) qs.set('limit', String(opts.limit));
  if (opts?.offset) qs.set('offset', String(opts.offset));
  return secureRequest<WorkspaceFindingsResponse>(`/platform/workspace/findings?${qs.toString()}`, {
    signal: opts?.signal,
  });
}

export function fetchWorkspaceDependencies(
  organizationId: string,
  projectId: string,
  opts?: { auditId?: string | null; signal?: AbortSignal },
): Promise<WorkspaceDependenciesResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  if (opts?.auditId) qs.set('audit_id', opts.auditId);
  return secureRequest<WorkspaceDependenciesResponse>(`/platform/workspace/dependencies?${qs.toString()}`, {
    signal: opts?.signal,
  });
}

export function fetchWorkspacePerformance(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<WorkspacePerformanceResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<WorkspacePerformanceResponse>(`/platform/workspace/performance?${qs.toString()}`, { signal });
}

export function fetchWorkspaceIntegrations(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<WorkspaceIntegrationsResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<WorkspaceIntegrationsResponse>(`/platform/workspace/integrations?${qs.toString()}`, { signal });
}

export function fetchWorkspaceEngineering(
  organizationId: string,
  projectId: string,
  opts?: { auditId?: string | null; signal?: AbortSignal },
): Promise<WorkspaceEngineeringResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  if (opts?.auditId) qs.set('audit_id', opts.auditId);
  return secureRequest<WorkspaceEngineeringResponse>(`/platform/workspace/engineering?${qs.toString()}`, {
    signal: opts?.signal,
  });
}
