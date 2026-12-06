# Resource Ownership Traceability Matrix (Phase 02.1)

**Inspection Basis:** `backend/app/models/models.py`, `backend/app/core/session.py`, `backend/app/api/v1/*.py`, `backend/app/services/*.py`, `backend/app/workers/audit_worker.py`

---

## 1. Existing Authentication & Session Primitives

- **Operator authentication (`backend/app/api/v1/admin.py`):** `GET /api/v1/admin/tools` uses `HTTPBearer` compared via `secrets.compare_digest` against `settings.ADMIN_TOOLS_TOKEN` (fails closed `403` when unset).
- **Session capability (`backend/app/core/session.py`):** `get_session_id` validates `X-Session-ID` as a UUID string (or generates a new UUID4 when omitted).
- **Settings (`backend/app/core/config.py`):** No OIDC or JWT secret settings exist yet; `ADMIN_TOOLS_TOKEN` and `WEBHOOK_SECRET` are the only auth secrets.
- **Redis/RQ worker (`backend/app/workers/audit_worker.py`):** Enforces per-session concurrency/rate limits (`AuditModel.session_id == session_id`) and re-checks `RepositoryAccessModel` grant before claiming a `QUEUED` audit.

---

## 2. Ownership & Resource Traceability Matrix

| Resource Type | 1. Existing Owner Representation | 2. Current Access Boundary | 3. Relevant DB Tables | 4. Relevant API Entry Points | 5. Planned Org Ownership | 6. Planned Project Ownership | 7. Required Future Migration / Authz Change |
|---|---|---|---|---|---|---|---|
| **Operator Diagnostics** | `settings.ADMIN_TOOLS_TOKEN` | Constant-time bearer token check (`admin.py:15-20`) | None | `GET /api/v1/admin/tools` | Platform-level or org-admin scoped | N/A | Replace or supplement static token with `AuthenticatedPrincipal` + admin role in Phase `02.4`/`02.6` |
| **Repositories** | `RepositoryAccessModel(repository_id, session_id)` | `db.get(RepositoryAccessModel, (repo_id, session_id))` (`repositories.py:40,160`) | `repositories`, `repository_access` | `POST /repositories`, `POST /repositories/upload` (denied INV-01), `GET /repositories/{repo_id}` | `organization_id` (via owning project) | `project_id` | Add nullable `organization_id`/`project_id` in Phase `02.5`; enforce project RBAC + `repository:read`/`repository:ingest` |
| **Targets & Verifications** | `TargetModel.session_id` | `_get_target_for_session` (`targets.py:45-50`) | `targets`, `target_verifications`, `scan_scopes`, `consent_records`, `test_accounts`, `assets`, `endpoints` | `/api/v1/targets/*` | `organization_id` (via owning project) | `project_id` | Add nullable `organization_id`/`project_id` in Phase `02.5`; enforce project RBAC |
| **Audits & Events** | `AuditModel.session_id` + `RepositoryAccessModel` | `audit.session_id == session_id` (`audits.py:41,168,191,212,246,307,341`) + worker re-check (`audit_worker.py:148`) | `audits`, `audit_events`, `scanner_runs`, `tool_runs`, `scan_comparisons` | `/api/v1/audits/*` | `organization_id` (via owning project) | `project_id` | Add nullable `organization_id`/`project_id` in Phase `02.5`; bind worker jobs to principal/tenant context |
| **Findings & Evidence** | Inherited via `FindingModel.audit_id -> AuditModel.session_id` | `audit.session_id == session_id` (`findings.py:110,141,213,261,290`) | `findings`, `evidence`, `sbom_components` | `/api/v1/findings/*`, `/api/v1/audits/{id}/findings` | Inherited via `AuditModel` / `ProjectModel` | Inherited via `AuditModel` | Enforce `evidence:read` / `assessment:read` within owning project & org in Phase `02.4`/`02.5` |
| **Control Results & DPDP** | Inherited via `ControlResultModel.audit_id` / `DpdpProfileModel.audit_id` | `audit.session_id == session_id` (`security.py:29,64,120`, `dpdp.py:31,91,130,149,166`) | `control_results`, `dpdp_profiles` | `/api/v1/audits/{id}/security/*`, `/api/v1/audits/{id}/dpdp/*` | Inherited via `AuditModel` | Inherited via `AuditModel` | Enforce project-scoped RBAC in Phase `02.4`/`02.5`; preserve persisted-only DPDP reads |
| **Reports & Artifacts** | Inherited via `ReportArtifactModel.audit_id -> AuditModel.session_id` | `audit.session_id == session_id` (`reports.py:97`, `services/reports.py:29,89`) | `report_artifacts` | `POST /audits/{id}/reports`, `GET /reports/{id}`, `GET /reports/{id}/download`, SBOM/SARIF/MD/fix-pack exports | Inherited via `AuditModel` | Inherited via `AuditModel` | Enforce `report:read` / `evidence:export` with tenant/project isolation in Phase `02.4`/`02.5` |
