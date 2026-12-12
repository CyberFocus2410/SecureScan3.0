# SecureScan 3.0 — WP-03 API Integration Matrix

All new endpoints are mounted under `/api/v1/platform/workspace/*` (`backend/app/api/v1/workspace_views.py`, included via `backend/app/api/v1/platform.py`) and synchronized into `frontend/src/types/openapi.generated.ts`.

| Method & Path | Auth & RBAC Guard | CSRF / Origin | Request Parameters | Response Contract | Frontend Consumer(s) |
|---|---|---|---|---|---|
| `POST /api/v1/platform/workspace/bootstrap` | `get_authenticated_principal` (401 unauth) | `require_csrf_and_origin` (403 missing CSRF) | None | `BootstrapWorkspaceResponse` (`created`, `organization_id`, `organization_name`, `project_id`, `project_name`) | `WorkspaceContext`, `WorkspaceBar`, `WorkspaceRequiredState` |
| `GET /api/v1/platform/workspace/applications` | `get_authenticated_principal` + `PROJECT_READ` (404 default-deny) | Read-only | `organization_id`, `project_id` | `WorkspaceApplicationsResponse` (`repositories`, `targets`, `capabilities`) | `ApplicationsPage` |
| `GET /api/v1/platform/workspace/assessments` | `get_authenticated_principal` + `PROJECT_READ` (404 default-deny) | Read-only | `organization_id`, `project_id`, `status?`, `intensity?`, `limit`, `offset` | `WorkspaceAssessmentsResponse` (`total`, `items` with `intensity_coverage` & `scanner_runs`) | `AssessmentsPage` |
| `GET /api/v1/platform/workspace/findings` | `get_authenticated_principal` + `PROJECT_READ` (404 default-deny) | Read-only | `organization_id`, `project_id`, `audit_id?`, `severity?`, `category?`, `tool?`, `search?`, `limit`, `offset` | `WorkspaceFindingsResponse` (`total`, `severity_counts`, `items` with `evidence_digest`, `native_severity`, `source_revision`, `scanner_execution_ref`, `corroborating_evidence_count`, read-boundary redacted snippet) | `SecurityHubPage`, `CodeIntelligencePage`, `CredentialsPage`, `ApiIntelligencePage`, `DatabasePage`, `InfrastructurePage`, `AiSecurityPage` |
| `GET /api/v1/platform/workspace/dependencies` | `get_authenticated_principal` + `PROJECT_READ` (404 default-deny) | Read-only | `organization_id`, `project_id`, `audit_id?` | `WorkspaceDependenciesResponse` (`total_components`, `components`, `vulnerability_findings_count`, `license_findings_count`, `offline_intel`, `notice`) | `DependenciesPage` |
| `GET /api/v1/platform/workspace/performance` | `get_authenticated_principal` + `PROJECT_READ` (404 default-deny) | Read-only | `organization_id`, `project_id` | `WorkspacePerformanceResponse` (`total_runs`, `average_duration_ms`, `max_duration_ms`, `recent_runs`, `restricted_engines`, `scope_notice`) | `PerformancePage` |
| `GET /api/v1/platform/workspace/integrations` | `get_authenticated_principal` + `PROJECT_READ` (404 default-deny) | Read-only | `organization_id`, `project_id` | `WorkspaceIntegrationsResponse` (`isolation_backend`, `capabilities`, `integrations`) | `IntegrationsPage` |
| `GET /api/v1/platform/swarm` (extended) | `get_authenticated_principal` + optional `PROJECT_READ` (404 default-deny) | Read-only | `organization_id?`, `project_id?` | `SwarmSummaryResponse` (+ `persisted_tasks` labeled `execution_mode: "deterministic_mock"`) | `SwarmPage` |
| `GET /api/v1/findings/{finding_id}` (existing) | `authorize_finding_access` (`EVIDENCE_READ`, 404 default-deny) | Read-only | `finding_id` | `Finding` (with `evidence.raw_data` provenance & `evidence_digest`) | `FindingDetailPage` |

## OpenAPI Contract Verification
- Regenerated via `.venv\Scripts\python.exe scripts/generate_openapi_types.py` (`frontend/src/types/openapi.generated.ts`, 1,196 lines).
- Verified in sync via `pytest backend/tests/integration/test_phase026_openapi_contract.py backend/tests/security/test_route_inventory_default_deny.py -W error`.
