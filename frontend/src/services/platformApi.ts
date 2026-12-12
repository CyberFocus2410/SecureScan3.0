import { secureRequest } from './secureClient';
import type {
  AtlasGraphResponse,
  CanonicalEvidenceItem,
  CanonicalEvidenceResponse,
  ComplianceSummaryResponse,
  EngineSummaryItem,
  EnginesResponse,
  ExportGenerateResponse,
  FinancialRiskSummaryResponse,
  MonitoringSummaryResponse,
  PlatformOverviewResponse,
  ReleaseGateEvaluationResponse,
  RemediationApprovalsResponse,
  SwarmSummaryResponse,
} from '../types/openapi.generated';

export type PlatformOverview = PlatformOverviewResponse;
export type {
  AtlasGraphResponse,
  CanonicalEvidenceItem,
  CanonicalEvidenceResponse,
  ComplianceSummaryResponse,
  EngineSummaryItem,
  EnginesResponse,
  ExportGenerateResponse,
  FinancialRiskSummaryResponse,
  MonitoringSummaryResponse,
  ReleaseGateEvaluationResponse,
  RemediationApprovalsResponse,
  SwarmSummaryResponse,
};

export function fetchPlatformOverview(): Promise<PlatformOverview> {
  return secureRequest<PlatformOverview>('/platform/overview');
}

export function fetchPlatformEngines(): Promise<EnginesResponse> {
  return secureRequest<EnginesResponse>('/platform/engines');
}

export function fetchPlatformSwarm(
  organizationId?: string | null,
  projectId?: string | null,
  signal?: AbortSignal,
): Promise<SwarmSummaryResponse> {
  const params = new URLSearchParams();
  if (organizationId && projectId) {
    params.set('organization_id', organizationId);
    params.set('project_id', projectId);
  }
  const qs = params.toString() ? `?${params.toString()}` : '';
  return secureRequest<SwarmSummaryResponse>(`/platform/swarm${qs}`, { signal });
}

export function fetchPlatformAtlas(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<AtlasGraphResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<AtlasGraphResponse>(`/platform/atlas?${qs.toString()}`, { signal });
}

export function fetchPlatformEvidence(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<CanonicalEvidenceResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<CanonicalEvidenceResponse>(`/platform/evidence?${qs.toString()}`, { signal });
}

export function fetchPlatformCompliance(asOf?: string, signal?: AbortSignal): Promise<ComplianceSummaryResponse> {
  const qs = asOf ? `?${new URLSearchParams({ as_of: asOf }).toString()}` : '';
  return secureRequest<ComplianceSummaryResponse>(`/platform/compliance${qs}`, { signal });
}

export function fetchPlatformFinancialRisk(signal?: AbortSignal): Promise<FinancialRiskSummaryResponse> {
  return secureRequest<FinancialRiskSummaryResponse>('/platform/financial-risk', { signal });
}

export function fetchPlatformReleaseGates(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<ReleaseGateEvaluationResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<ReleaseGateEvaluationResponse>(`/platform/release-gates?${qs.toString()}`, { signal });
}

export function generatePlatformExport(
  organizationId: string,
  projectId: string,
  format: 'sarif' | 'cyclonedx' | 'spdx' | 'json' | 'pdf',
): Promise<ExportGenerateResponse> {
  return secureRequest<ExportGenerateResponse>('/platform/exports', {
    method: 'POST',
    body: { organization_id: organizationId, project_id: projectId, format },
  });
}

export function fetchRemediationApprovals(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<RemediationApprovalsResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<RemediationApprovalsResponse>(`/platform/remediation/approvals?${qs.toString()}`, { signal });
}

export function fetchMonitoringSummary(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<MonitoringSummaryResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<MonitoringSummaryResponse>(`/platform/monitoring?${qs.toString()}`, { signal });
}

export interface SwarmProviderStatusItem {
  provider: string;
  disposition: string;
  configured: boolean;
  reachable: boolean;
  inference_verified: boolean;
  is_local: boolean;
  model_id?: string | null;
  available_models?: string[];
  reason: string;
  requires_remote_transfer_auth?: boolean;
}

export interface SwarmProvidersResponse {
  local_only_mode: boolean;
  silent_mock_fallback_allowed: boolean;
  providers: SwarmProviderStatusItem[];
}

export interface SwarmRunsListResponse {
  organization_id: string;
  project_id: string;
  total: number;
  limit: number;
  offset: number;
  runs: Array<{
    run_id: string;
    status: string;
    assessment_id?: string | null;
    execution_mode: string;
    plan_source?: string;
    provider: string;
    model_id: string;
    tasks_count: number;
    verifications_count: number;
    resource_usage?: Record<string, unknown>;
    created_at?: string | null;
  }>;
}

export function fetchSwarmProviders(signal?: AbortSignal): Promise<SwarmProvidersResponse> {
  return secureRequest<SwarmProvidersResponse>('/platform/swarm/providers', { signal });
}

export function fetchSwarmRuns(
  organizationId: string,
  projectId: string,
  signal?: AbortSignal,
): Promise<SwarmRunsListResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<SwarmRunsListResponse>(`/platform/swarm/runs?${qs.toString()}`, { signal });
}

export function fetchSwarmRunDetail(
  organizationId: string,
  projectId: string,
  runId: string,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<Record<string, unknown>>(`/platform/swarm/runs/${encodeURIComponent(runId)}?${qs.toString()}`, { signal });
}

export function startSwarmRun(body: {
  organization_id: string;
  project_id: string;
  assessment_id: string;
  execution_mode: 'model_driven' | 'deterministic_fixture';
  provider?: string;
  model_id?: string;
}): Promise<Record<string, unknown>> {
  return secureRequest<Record<string, unknown>>('/platform/swarm/runs', {
    method: 'POST',
    body,
  });
}

export function cancelSwarmRun(
  organizationId: string,
  projectId: string,
  runId: string,
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  return secureRequest<Record<string, unknown>>(`/platform/swarm/runs/${encodeURIComponent(runId)}/cancel?${qs.toString()}`, {
    method: 'POST',
  });
}

export interface AtlasSummaryResponse {
  organization_id: string;
  project_id: string;
  ontology_version: string;
  revision?: string | null;
  available_revisions: string[];
  total_nodes: number;
  total_edges: number;
  node_counts_by_type: Record<string, number>;
  edge_counts_by_label: Record<string, number>;
  non_promotion_notice: string;
  coverage_limitations: string[];
}

export function fetchAtlasSummary(
  organizationId: string,
  projectId: string,
  revision?: string | null,
  signal?: AbortSignal,
): Promise<AtlasSummaryResponse> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  if (revision) qs.set('revision', revision);
  return secureRequest<AtlasSummaryResponse>(`/platform/atlas/summary?${qs.toString()}`, { signal });
}

export function fetchAtlasNodeNeighborhood(
  organizationId: string,
  projectId: string,
  nodeId: string,
  depth = 1,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId, depth: String(depth) });
  return secureRequest<Record<string, unknown>>(`/platform/atlas/nodes/${encodeURIComponent(nodeId)}/neighborhood?${qs.toString()}`, { signal });
}

export function fetchAtlasRiskPaths(
  organizationId: string,
  projectId: string,
  revision?: string | null,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  if (revision) qs.set('revision', revision);
  return secureRequest<Record<string, unknown>>(`/platform/atlas/risk-paths?${qs.toString()}`, { signal });
}

export function fetchAtlasBlastRadius(
  organizationId: string,
  projectId: string,
  targetNodeKey: string,
  revision?: string | null,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId, target_node_key: targetNodeKey });
  if (revision) qs.set('revision', revision);
  return secureRequest<Record<string, unknown>>(`/platform/atlas/blast-radius?${qs.toString()}`, { signal });
}

export function fetchAtlasCompare(
  organizationId: string,
  projectId: string,
  baseRevision: string,
  targetRevision: string,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams({
    organization_id: organizationId,
    project_id: projectId,
    base_revision: baseRevision,
    target_revision: targetRevision,
  });
  return secureRequest<Record<string, unknown>>(`/platform/atlas/compare?${qs.toString()}`, { signal });
}

export function fetchAtlasExport(
  organizationId: string,
  projectId: string,
  revision?: string | null,
): Promise<Record<string, unknown>> {
  const qs = new URLSearchParams({ organization_id: organizationId, project_id: projectId });
  if (revision) qs.set('revision', revision);
  return secureRequest<Record<string, unknown>>(`/platform/atlas/export?${qs.toString()}`);
}
