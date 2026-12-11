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
