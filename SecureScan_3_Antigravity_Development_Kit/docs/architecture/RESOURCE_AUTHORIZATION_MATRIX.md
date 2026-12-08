# SecureScan 3.0 — Resource Authorization Matrix (Phase 02.5)

**Source of Truth:** `backend/app/authorization/resource_isolation.py`, `backend/app/api/v1/*.py`

---

| Resource | Parent / Ownership Source | Required Org/Project Permission | Access Paths Covered | Legacy Behavior / Transition |
|---|---|---|---|---|
| **Repositories** | `RepositoryModel(organization_id, project_id)` | `REPOSITORY_INGEST` (create), `REPOSITORY_READ` (get), `PROJECT_ADMIN` (claim) | `POST /repositories`, `GET /repositories/{id}`, `POST /repositories/upload` (denied `INV-01`) | `RepositoryAccessModel` when `organization_id IS NULL`; revoked upon `claim_legacy_repository` |
| **Targets & Child Configs** | `TargetModel(organization_id, project_id)` | `PROJECT_ADMIN` (create/verify/scope/consent/claim), `PROJECT_READ` (list/get) | `/api/v1/targets/*` | `TargetModel.session_id` when `organization_id IS NULL`; claimed via `claim_legacy_target` |
| **Audits, Events, Risk, Compare** | `AuditModel(organization_id, project_id)` + `RepositoryModel` / `TargetModel` consistency | `ASSESSMENT_EXECUTE` (`INV-01` denied), `ASSESSMENT_READ` (list/get/events/risk/compare), `PROJECT_ADMIN` (cancel/claim) | `/api/v1/audits/*`, `audit_worker.py` | `AuditModel.session_id` when `organization_id IS NULL`; claimed via `claim_legacy_audit` |
| **Findings, Scanner Runs, Evidence** | `FindingModel -> AuditModel`, `EvidenceModel -> AuditModel` | `ASSESSMENT_READ` (list/runs), `EVIDENCE_READ` (detail/explain), `REMEDIATION_APPROVE` (status/create-pr) | `/api/v1/audits/{id}/security/findings`, `/api/v1/findings/{id}*` | Inherited via `authorize_audit_access` / `authorize_finding_access` |
| **Security Controls & Remediations** | `ControlResultModel -> AuditModel`, `RemediationActionModel -> AuditModel` | `ASSESSMENT_READ` | `/api/v1/audits/{id}/security/*`, `/remediations` | Inherited via `authorize_audit_access` |
| **DPDP & Legal Exposure** | `ControlResultModel / DpdpProfileModel -> AuditModel` | `ASSESSMENT_READ` (controls/flows), `REPORT_READ` (legal/readiness), `PROJECT_ADMIN` (profile) | `/api/v1/audits/{id}/dpdp/*`, `/legal-exposure` | Inherited via `authorize_audit_access`; persisted-only restrictions preserved |
| **Reports, SBOM, SARIF, Fix Pack** | `ReportArtifactModel / SbomComponentModel -> AuditModel` | `REPORT_READ` (status/download/markdown), `EVIDENCE_EXPORT` (generate/SBOM/SARIF/fix-pack) | `/api/v1/reports/*`, `/api/v1/audits/{id}/sbom/*`, `/sarif`, `/markdown`, `/fix-pack` | Inherited via `authorize_report_access` / `authorize_audit_access`; original bytes preserved |
| **Dashboard Aggregates** | `OrganizationModel` + authorized `(organization_id, project_id)` pairs | `ASSESSMENT_READ` / `ORG_READ` | `GET /api/v1/organizations/{org_id}/dashboard` | Tenant-only (`404` for unauthorized) |
| **Admin Tools / CI Gate CLI** | `ADMIN_TOOLS_TOKEN` / local CLI `SessionLocal` | Operator bearer token (`admin.py`); local CLI (`ci_gate.py`) | `GET /api/v1/admin/tools`, `app.cli.ci_gate` | Unchanged (operator/local CLI boundary) |
