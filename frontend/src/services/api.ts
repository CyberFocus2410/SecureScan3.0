/**
 * Typed API client for SecureScan 3.0 backend (Phase 02.6).
 * Uses centralized cookie + CSRF authenticated secureRequest().
 */
import {
  AttackSurfaceData,
  Audit,
  AuditEvent,
  AuditListItem,
  AuthenticatedPrincipalSummary,
  AuthProviderMetadata,
  CompareResult,
  ControlResult,
  DashboardStats,
  DPDPReadinessReport,
  Finding,
  LegacyClaimResponse,
  LinkedIdentityItem,
  OidcCallbackResponse,
  OidcLoginResponse,
  OrganizationDetail,
  OrganizationMember,
  OrganizationSummary,
  ProjectMember,
  ProjectSummary,
  RemediationAction,
  Repository,
  RiskIntelligenceData,
  ScanScope,
  ScannerRun,
  SecurityCoverageResponse,
  SessionStatus,
  Target,
  TargetVerification,
} from '../types/contracts';
import {
  clearSecurityClientState,
  resolveTrustedApiBaseUrl,
  secureRequest,
  setInMemoryCsrfToken,
} from './secureClient';

export { ApiError, clearSecurityClientState, getInMemoryCsrfToken, registerUnauthorizedHandler, setInMemoryCsrfToken } from './secureClient';

async function readListPages<T>(path: string, signal?: AbortSignal): Promise<T[]> {
  const limit = 100;
  const items: T[] = [];
  for (let offset = 0; ; offset += limit) {
    const pagePath = offset === 0 ? path : `${path}?limit=${limit}&offset=${offset}`;
    const page = await secureRequest<T[]>(pagePath, { signal });
    items.push(...page);
    if (page.length < limit) return items;
  }
}

export interface ToolHealthItem {
  category: string;
  status: string;
  active_engine: string;
  primary_tool: string;
  primary_version?: string | null;
  details: string;
}

export interface ToolHealthResponse {
  status: string;
  sandbox: {
    ready?: boolean;
    active_engine: string;
    environment: string;
    fail_closed_enforced: boolean;
    message?: string | null;
    backend?: string | null;
  };
  total_areas: number;
  primary_count: number;
  fallback_count: number;
  tools: ToolHealthItem[];
}

export async function fetchToolHealth(adminToken?: string): Promise<ToolHealthResponse> {
  return secureRequest<ToolHealthResponse>('/admin/tools', {
    extraHeaders: adminToken ? { Authorization: `Bearer ${adminToken}` } : undefined,
  });
}

export async function fetchHealth(signalOrCtx?: AbortSignal | { signal?: AbortSignal }): Promise<{
  control_plane: string;
  assessment_execution: { status: string; capabilities: Record<string, string>; message: string | null };
}> {
  const signal =
    signalOrCtx && 'aborted' in signalOrCtx
      ? signalOrCtx
      : (signalOrCtx as { signal?: AbortSignal } | undefined)?.signal;
  const res = await fetch(`${resolveTrustedApiBaseUrl()}/health`, { credentials: 'include', signal });
  if (!res.ok && res.status !== 503) throw new Error('Health check failed');
  return res.json();
}

// --- Authentication & Session Lifecycle ---

export async function fetchAuthProviders(): Promise<AuthProviderMetadata[]> {
  return secureRequest<AuthProviderMetadata[]>('/auth/providers');
}

export async function initiateProviderLogin(providerId: string): Promise<OidcLoginResponse> {
  return secureRequest<OidcLoginResponse>(`/auth/${encodeURIComponent(providerId)}/login`);
}

export async function completeProviderCallback(
  providerId: string,
  code: string,
  state: string,
  iss?: string | null,
): Promise<OidcCallbackResponse> {
  const params = new URLSearchParams({ code, state });
  if (iss) {
    params.set('iss', iss);
  }
  const res = await secureRequest<OidcCallbackResponse>(
    `/auth/${encodeURIComponent(providerId)}/callback?${params.toString()}`,
  );
  setInMemoryCsrfToken(res.csrf_token);
  return res;
}

export async function fetchLinkedIdentities(): Promise<LinkedIdentityItem[]> {
  return readListPages<LinkedIdentityItem>('/auth/identities');
}

export async function startLinkIdentity(providerId: string): Promise<OidcLoginResponse> {
  return secureRequest<OidcLoginResponse>(`/auth/identities/${encodeURIComponent(providerId)}/link`, {
    method: 'POST',
  });
}

export async function unlinkIdentity(identityId: string): Promise<{ unlinked: boolean; identity_id: string }> {
  return secureRequest<{ unlinked: boolean; identity_id: string }>(
    `/auth/identities/${encodeURIComponent(identityId)}/unlink`,
    { method: 'POST' },
  );
}

export async function initiateOidcLogin(): Promise<OidcLoginResponse> {
  return secureRequest<OidcLoginResponse>('/auth/oidc/login');
}

export async function completeOidcCallback(code: string, state: string): Promise<OidcCallbackResponse> {
  const params = new URLSearchParams({ code, state });
  const res = await secureRequest<OidcCallbackResponse>(`/auth/oidc/callback?${params.toString()}`);
  setInMemoryCsrfToken(res.csrf_token);
  return res;
}

export async function fetchCurrentPrincipal(signal?: AbortSignal): Promise<AuthenticatedPrincipalSummary> {
  return secureRequest<AuthenticatedPrincipalSummary>('/auth/me', { signal });
}

export async function fetchCurrentSession(signal?: AbortSignal): Promise<SessionStatus> {
  return secureRequest<SessionStatus>('/auth/session', { signal });
}

export async function listOwnSessions(signal?: AbortSignal): Promise<SessionStatus[]> {
  return readListPages<SessionStatus>('/auth/sessions', signal);
}

export async function renewSession(): Promise<{ session: SessionStatus; csrf_token: string }> {
  const res = await secureRequest<{ session: SessionStatus; csrf_token: string }>('/auth/session/renew', {
    method: 'POST',
  });
  setInMemoryCsrfToken(res.csrf_token);
  return res;
}

export async function refreshCsrfToken(): Promise<string> {
  const res = await secureRequest<{ csrf_token: string }>('/auth/csrf/refresh', {
    method: 'POST',
  });
  setInMemoryCsrfToken(res.csrf_token);
  return res.csrf_token;
}

export async function logoutSession(): Promise<{ revoked_count: number }> {
  try {
    return await secureRequest<{ revoked_count: number }>('/auth/logout', { method: 'POST' });
  } finally {
    clearSecurityClientState();
  }
}

export async function revokeOwnSession(sessionId: string): Promise<{ revoked_count: number }> {
  return secureRequest<{ revoked_count: number }>(`/auth/sessions/${encodeURIComponent(sessionId)}/revoke`, {
    method: 'POST',
  });
}

export async function revokeAllOwnSessions(): Promise<{ revoked_count: number }> {
  try {
    return await secureRequest<{ revoked_count: number }>('/auth/sessions/revoke-all', { method: 'POST' });
  } finally {
    clearSecurityClientState();
  }
}

// --- Organizations, Projects & RBAC ---

export async function listOrganizations(signal?: AbortSignal): Promise<OrganizationSummary[]> {
  return readListPages<OrganizationSummary>('/organizations', signal);
}

export async function createOrganization(name: string, slug: string): Promise<OrganizationDetail> {
  return secureRequest<OrganizationDetail>('/organizations', {
    method: 'POST',
    body: { name, slug },
  });
}

export async function getOrganizationDetail(orgId: string, signal?: AbortSignal): Promise<OrganizationDetail> {
  return secureRequest<OrganizationDetail>(`/organizations/${encodeURIComponent(orgId)}`, { signal });
}

export async function listOrgMembers(orgId: string, signal?: AbortSignal): Promise<OrganizationMember[]> {
  return secureRequest<OrganizationMember[]>(`/organizations/${encodeURIComponent(orgId)}/members`, { signal });
}

export async function assignOrgMemberRole(
  orgId: string,
  userId: string,
  roleKey: string
): Promise<OrganizationMember> {
  return secureRequest<OrganizationMember>(
    `/organizations/${encodeURIComponent(orgId)}/members/${encodeURIComponent(userId)}/role`,
    { method: 'POST', body: { role_key: roleKey } }
  );
}

export async function revokeOrgMember(orgId: string, userId: string): Promise<{ revoked: boolean }> {
  return secureRequest<{ revoked: boolean }>(
    `/organizations/${encodeURIComponent(orgId)}/members/${encodeURIComponent(userId)}/revoke`,
    { method: 'POST' }
  );
}

export async function listOrgProjects(orgId: string, signal?: AbortSignal): Promise<ProjectSummary[]> {
  return readListPages<ProjectSummary>(`/organizations/${encodeURIComponent(orgId)}/projects`, signal);
}

export async function createProject(orgId: string, name: string, slug: string): Promise<ProjectSummary> {
  return secureRequest<ProjectSummary>(`/organizations/${encodeURIComponent(orgId)}/projects`, {
    method: 'POST',
    body: { name, slug },
  });
}

export async function getProjectDetail(orgId: string, projectId: string, signal?: AbortSignal): Promise<ProjectSummary> {
  return secureRequest<ProjectSummary>(
    `/organizations/${encodeURIComponent(orgId)}/projects/${encodeURIComponent(projectId)}`,
    { signal }
  );
}

export async function listProjectMembers(
  orgId: string,
  projectId: string,
  signal?: AbortSignal
): Promise<ProjectMember[]> {
  return readListPages<ProjectMember>(
    `/organizations/${encodeURIComponent(orgId)}/projects/${encodeURIComponent(projectId)}/members`,
    signal
  );
}

export async function assignProjectMemberRole(
  orgId: string,
  projectId: string,
  userId: string,
  roleKey: string
): Promise<ProjectMember> {
  return secureRequest<ProjectMember>(
    `/organizations/${encodeURIComponent(orgId)}/projects/${encodeURIComponent(projectId)}/members/${encodeURIComponent(userId)}/role`,
    { method: 'POST', body: { role_key: roleKey } }
  );
}

export async function getOrgDashboard(
  orgId: string,
  projectId?: string | null,
  signal?: AbortSignal
): Promise<DashboardStats> {
  const qs = projectId ? `?project_id=${encodeURIComponent(projectId)}` : '';
  return secureRequest<DashboardStats>(`/organizations/${encodeURIComponent(orgId)}/dashboard${qs}`, { signal });
}

export async function claimLegacyResource(
  orgId: string,
  projectId: string,
  resourceType: 'repository' | 'target' | 'audit',
  resourceId: string,
  legacySessionId: string
): Promise<LegacyClaimResponse> {
  return secureRequest<LegacyClaimResponse>(
    `/organizations/${encodeURIComponent(orgId)}/projects/${encodeURIComponent(projectId)}/legacy/claim`,
    {
      method: 'POST',
      body: {
        resource_type: resourceType,
        resource_id: resourceId,
        legacy_session_id: legacySessionId,
      },
    }
  );
}

// --- Tenant-Scoped Resources ---

export async function submitRepository(
  githubUrl: string,
  branch = 'main',
  organizationId?: string,
  projectId?: string
): Promise<Repository> {
  return secureRequest<Repository>('/repositories', {
    method: 'POST',
    body: {
      github_url: githubUrl,
      branch,
      organization_id: organizationId,
      project_id: projectId,
    },
  });
}

export async function uploadRepositoryArchive(
  file: File,
  projectName?: string,
  organizationId?: string,
  projectId?: string
): Promise<Repository> {
  const formData = new FormData();
  formData.append('file', file);
  if (projectName) formData.append('project_name', projectName);
  if (organizationId) formData.append('organization_id', organizationId);
  if (projectId) formData.append('project_id', projectId);
  return secureRequest<Repository>('/repositories/upload', { method: 'POST', body: formData });
}

export async function uploadRepositoryFolder(
  files: File[],
  projectName?: string,
  organizationId?: string,
  projectId?: string
): Promise<Repository> {
  const formData = new FormData();
  if (projectName) formData.append('project_name', projectName);
  if (organizationId) formData.append('organization_id', organizationId);
  if (projectId) formData.append('project_id', projectId);
  for (const file of files) {
    const relPath = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    formData.append('files', file);
    formData.append('relative_paths', relPath);
  }
  return secureRequest<Repository>('/repositories/upload', { method: 'POST', body: formData });
}

export async function startAudit(
  repositoryId: string | undefined,
  scopes = ['SECURITY', 'DPDP'],
  commitSha?: string,
  targetId?: string,
  organizationId?: string,
  projectId?: string,
  intensity: 'QUICK' | 'STANDARD' | 'DEEP' = 'STANDARD'
): Promise<{ audit_id: string; status: string }> {
  return secureRequest<{ audit_id: string; status: string }>('/audits', {
    method: 'POST',
    body: {
      repository_id: repositoryId || undefined,
      scopes,
      commit_sha: commitSha,
      target_id: targetId,
      organization_id: organizationId,
      project_id: projectId,
      intensity,
    },
  });
}

export async function getAudit(auditId: string, signal?: AbortSignal): Promise<Audit> {
  return secureRequest<Audit>(`/audits/${encodeURIComponent(auditId)}`, { signal });
}

export async function getAuditEvents(auditId: string, signal?: AbortSignal): Promise<AuditEvent[]> {
  return secureRequest<AuditEvent[]>(`/audits/${encodeURIComponent(auditId)}/events`, { signal });
}

export async function getScannerRuns(auditId: string, signal?: AbortSignal): Promise<ScannerRun[]> {
  return secureRequest<ScannerRun[]>(`/audits/${encodeURIComponent(auditId)}/scanner-runs`, { signal });
}

export async function getFindings(
  auditId: string,
  signal?: AbortSignal
): Promise<{ items: Finding[]; total: number }> {
  return secureRequest<{ items: Finding[]; total: number }>(
    `/audits/${encodeURIComponent(auditId)}/security/findings`,
    { signal }
  );
}

export async function getSecurityCoverage(
  auditId: string,
  signal?: AbortSignal
): Promise<SecurityCoverageResponse> {
  const path = `/audits/${encodeURIComponent(auditId)}/security/coverage`;
  const result = await secureRequest<SecurityCoverageResponse>(path, { signal });
  while (result.controls.length < result.summary.total_controls) {
    const page = await secureRequest<SecurityCoverageResponse>(
      `${path}?offset=${result.controls.length}&limit=500`, { signal }
    );
    if (!page.controls.length) break;
    result.controls.push(...page.controls);
  }
  return result;
}

export async function getDPDPControls(auditId: string, signal?: AbortSignal): Promise<ControlResult[]> {
  return secureRequest<ControlResult[]>(`/audits/${encodeURIComponent(auditId)}/dpdp/controls`, { signal });
}

export async function submitDPDPProfile(auditId: string, answers: Record<string, unknown>): Promise<unknown> {
  return secureRequest(`/audits/${encodeURIComponent(auditId)}/dpdp/profile`, {
    method: 'POST',
    body: answers,
  });
}

export async function getLegalExposure(auditId: string, signal?: AbortSignal): Promise<{ items: unknown[] }> {
  return secureRequest<{ items: unknown[] }>(`/audits/${encodeURIComponent(auditId)}/legal-exposure`, { signal });
}

export async function getRemediations(auditId: string, signal?: AbortSignal): Promise<RemediationAction[]> {
  return secureRequest<RemediationAction[]>(`/audits/${encodeURIComponent(auditId)}/remediations`, { signal });
}

export async function requestReport(
  auditId: string,
  format: 'pdf' | 'json'
): Promise<{ report_id: string; status: string }> {
  return secureRequest<{ report_id: string; status: string }>(
    `/audits/${encodeURIComponent(auditId)}/reports`,
    { method: 'POST', body: { format } }
  );
}

export async function getReportStatus(
  reportId: string,
  signal?: AbortSignal
): Promise<{ status: string; download_url: string; evidence_status?: string }> {
  return secureRequest<{ status: string; download_url: string; evidence_status?: string }>(
    `/reports/${encodeURIComponent(reportId)}`,
    { signal }
  );
}

export async function downloadReportBlob(reportId: string, signal?: AbortSignal): Promise<Blob> {
  return secureRequest<Blob>(`/reports/${encodeURIComponent(reportId)}/download`, {
    responseType: 'blob',
    signal,
  });
}

export async function registerTarget(
  url: string,
  targetType = 'WEBSITE',
  name?: string,
  organizationId?: string,
  projectId?: string
): Promise<Target> {
  return secureRequest<Target>('/targets', {
    method: 'POST',
    body: { url, target_type: targetType, name, organization_id: organizationId, project_id: projectId },
  });
}

export async function listTargets(signal?: AbortSignal): Promise<Target[]> {
  return secureRequest<Target[]>('/targets', { signal });
}

export async function createVerificationChallenge(
  targetId: string,
  method = 'DNS_TXT'
): Promise<TargetVerification> {
  return secureRequest<TargetVerification>(`/targets/${encodeURIComponent(targetId)}/challenges`, {
    method: 'POST',
    body: { method },
  });
}

export async function verifyTarget(
  targetId: string,
  verificationId: string,
  proof?: string
): Promise<{ verified: boolean; status: string; message: string }> {
  return secureRequest<{ verified: boolean; status: string; message: string }>(
    `/targets/${encodeURIComponent(targetId)}/verify`,
    { method: 'POST', body: { verification_id: verificationId, proof } }
  );
}

export async function configureScope(targetId: string, scopeData: Partial<ScanScope>): Promise<ScanScope> {
  return secureRequest<ScanScope>(`/targets/${encodeURIComponent(targetId)}/scope`, {
    method: 'POST',
    body: scopeData,
  });
}

export async function recordConsent(targetId: string, userId: string): Promise<unknown> {
  return secureRequest(`/targets/${encodeURIComponent(targetId)}/consent`, {
    method: 'POST',
    body: { user_id: userId, terms_version: '2.0' },
  });
}

export async function listAudits(
  options?: { organizationId?: string | null; projectId?: string | null; q?: string; signal?: AbortSignal }
): Promise<AuditListItem[]> {
  const params = new URLSearchParams();
  if (options?.organizationId) params.set('organization_id', options.organizationId);
  if (options?.projectId) params.set('project_id', options.projectId);
  if (options?.q) params.set('q', options.q);
  const qs = params.toString() ? `?${params.toString()}` : '';
  return secureRequest<AuditListItem[]>(`/audits${qs}`, { signal: options?.signal });
}

export async function cancelAudit(auditId: string): Promise<unknown> {
  return secureRequest(`/audits/${encodeURIComponent(auditId)}/cancel`, { method: 'POST' });
}

export async function getRiskIntelligence(auditId: string, signal?: AbortSignal): Promise<RiskIntelligenceData> {
  return secureRequest<RiskIntelligenceData>(`/audits/${encodeURIComponent(auditId)}/risk-intelligence`, { signal });
}

export async function getAttackSurface(auditId: string, signal?: AbortSignal): Promise<AttackSurfaceData> {
  return secureRequest<AttackSurfaceData>(`/audits/${encodeURIComponent(auditId)}/attack-surface`, { signal });
}

export async function compareAudits(
  auditId: string,
  baseAuditId: string,
  signal?: AbortSignal,
  offset = 0
): Promise<CompareResult> {
  const params = new URLSearchParams({ base_audit_id: baseAuditId, limit: "100", offset: String(offset) });
  return secureRequest<CompareResult>(
    `/audits/${encodeURIComponent(auditId)}/compare?${params.toString()}`,
    { signal }
  );
}

export async function getFindingDetail(findingId: string, signal?: AbortSignal): Promise<Finding> {
  return secureRequest<Finding>(`/findings/${encodeURIComponent(findingId)}`, { signal });
}

export async function createFindingFixPr(
  findingId: string
): Promise<{ status: string; branch_name: string; pr_number?: number; pr_url?: string; is_draft: boolean; message: string }> {
  return secureRequest(`/findings/${encodeURIComponent(findingId)}/create-pr`, { method: 'POST' });
}

export async function getDpdpReadiness(auditId: string, signal?: AbortSignal): Promise<DPDPReadinessReport> {
  return secureRequest<DPDPReadinessReport>(`/audits/${encodeURIComponent(auditId)}/dpdp/readiness`, { signal });
}

export async function getSarifReport(auditId: string, signal?: AbortSignal): Promise<string> {
  return secureRequest<string>(`/audits/${encodeURIComponent(auditId)}/sarif`, { responseType: 'text', signal });
}

export async function getMarkdownReport(auditId: string, signal?: AbortSignal): Promise<string> {
  return secureRequest<string>(`/audits/${encodeURIComponent(auditId)}/markdown`, { responseType: 'text', signal });
}

export async function getFixPack(auditId: string, format = 'json', signal?: AbortSignal): Promise<unknown> {
  return secureRequest(`/audits/${encodeURIComponent(auditId)}/fix-pack?format=${encodeURIComponent(format)}`, {
    responseType: format === 'json' ? 'json' : 'text',
    signal,
  });
}

export async function getSbomCycloneDx(auditId: string, signal?: AbortSignal): Promise<unknown> {
  return secureRequest(`/audits/${encodeURIComponent(auditId)}/sbom/cyclonedx`, { signal });
}

export async function getSbomSpdx(auditId: string, signal?: AbortSignal): Promise<unknown> {
  return secureRequest(`/audits/${encodeURIComponent(auditId)}/sbom/spdx`, { signal });
}

export interface OrgAuditLogEntry {
  id: string;
  actor_user_id: string | null;
  principal_type: string;
  organization_id: string | null;
  project_id: string | null;
  permission: string;
  resource_type: string | null;
  resource_id: string | null;
  decision: string;
  reason_code: string;
  created_at: string | null;
}

export async function listOrgAuditLogs(
  orgId: string,
  limit = 50,
  signal?: AbortSignal
): Promise<OrgAuditLogEntry[]> {
  return secureRequest<OrgAuditLogEntry[]>(
    `/organizations/${encodeURIComponent(orgId)}/audit-logs?limit=${encodeURIComponent(String(limit))}`,
    { signal }
  );
}

export async function listScopedRepositories(
  orgId: string,
  projectId?: string | null,
  signal?: AbortSignal
): Promise<import('../types/openapi.generated').Repository[]> {
  const q = new URLSearchParams({ organization_id: orgId });
  if (projectId) q.set('project_id', projectId);
  return secureRequest<import('../types/openapi.generated').Repository[]>(
    `/repositories?${q.toString()}`,
    { signal }
  );
}

export type CapabilityState =
  | 'REGISTERED'
  | 'NOT_IMPLEMENTED'
  | 'READINESS_ONLY'
  | 'INSTALLED'
  | 'READY'
  | 'OPERATIONAL'
  | 'VERIFIED'
  | 'CREDENTIALS_REQUIRED'
  | 'CONFIGURATION_REQUIRED'
  | 'NOT_APPLICABLE'
  | 'BLOCKED'
  | 'ERROR';

export interface ToolCapabilityDimensions {
  registration: string;
  installation: string;
  implementation_completeness: string;
  infrastructure_readiness: string;
  credential_readiness: string;
  target_applicability: string;
  execution_status: string;
  verification_coverage: string;
}

export interface ToolCatalogItem {
  roadmap_number: number;
  id: string;
  display_name: string;
  engine_id?: string;
  version?: string;
  category: string;
  mode: string;
  tier: string;
  execution_backend?: string;
  network_policy?: string;
  offline_intel_dataset?: string | null;
  binary_name: string | null;
  image: string | null;
  required_env: string[];
  requires_verified_target: boolean;
  managed_by_core: boolean;
  capability_state?: CapabilityState;
  dimensions?: ToolCapabilityDimensions;
  verification_coverage?: string;
  limitations?: string[];
  status: 'LIVE' | 'NOT_VERIFIED' | 'NOT_IMPLEMENTED';
  reason: string;
}

export interface ToolCatalogResponse {
  total: number;
  counts: {
    LIVE: number;
    NOT_VERIFIED: number;
    NOT_IMPLEMENTED: number;
  };
  capability_counts?: Record<string, number>;
  categories: Record<
    string,
    {
      total: number;
      live: number;
      operational?: number;
      verified?: number;
      blocked?: number;
      credentials_required?: number;
      configuration_required?: number;
      readiness_only?: number;
      not_verified: number;
      not_implemented: number;
    }
  >;
  tools: ToolCatalogItem[];
}

export async function fetchToolCatalog(signal?: AbortSignal): Promise<ToolCatalogResponse> {
  return secureRequest<ToolCatalogResponse>('/tools/catalog', { signal });
}

// Backwards-compatible aliases for existing pages
export const submitDpdpProfile = submitDPDPProfile;
export const createTarget = registerTarget;
export const requestVerificationChallenge = createVerificationChallenge;
export const createReport = requestReport;
