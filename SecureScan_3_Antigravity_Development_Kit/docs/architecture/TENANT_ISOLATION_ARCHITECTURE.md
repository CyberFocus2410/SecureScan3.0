# SecureScan 3.0 — Tenant Isolation Architecture (Phase 02.5)

**Phase:** `02.5 — Tenant and Project Isolation`  
**Branch:** `feature/phase02-platform-foundation`  
**Migration Head:** `014_resource_tenant_isolation`  
**Candidate SHA-256:** `d7721aa40c71bc28af242414b88a57b6bf30ec6613096b518b99730e0dc960a4`  
**Last Updated:** `2026-12-06`

---

## 1. Authoritative Ownership Model

- **Top-Level Tenant-Owned Resources:** `RepositoryModel` (`repositories`), `TargetModel` (`targets`), and `AuditModel` (`audits`) each carry nullable `(organization_id, project_id, claimed_by_user_id)` with:
  - Paired nullability `CheckConstraint`: `(organization_id IS NULL AND project_id IS NULL) OR (organization_id IS NOT NULL AND project_id IS NOT NULL)`.
  - Composite `ForeignKeyConstraint`: `(["project_id", "organization_id"], ["projects.id", "projects.organization_id"], ondelete="RESTRICT")`.
- **Child Resources:** `FindingModel`, `EvidenceModel`, `ScannerRunModel`, `ToolRunModel`, `ControlResultModel`, `RemediationActionModel`, `ReportArtifactModel`, `AuditEventModel`, `SbomComponentModel`, `ScanComparisonModel`, `TargetVerificationModel`, `ScanScopeModel`, `ConsentRecordModel`, `TestAccountModel`, `AssetModel`, and `EndpointModel` inherit ownership strictly through `AuditModel` or `TargetModel` without duplicating tenant columns.

---

## 2. Dual-Mode Access Boundary (`app/authorization/resource_isolation.py`)

1. **Tenant-Owned / Claimed Resources (`organization_id IS NOT NULL`):**
   - Strictly require a DB-verified `AuthenticatedPrincipal` (`get_optional_authenticated_principal` / `get_optional_mutation_principal`) and `require_authorized(..., not_found_on_deny=True)` (`404` non-disclosing on deny).
   - Legacy `X-Session-ID` headers are unconditionally denied (`404`) once a resource has tenant ownership.
2. **Historical Session-Scoped Resources (`organization_id IS NULL AND project_id IS NULL`):**
   - Preserve Phase 01 `X-Session-ID` / `RepositoryAccessModel` isolation **only when linked parent `RepositoryModel` and `TargetModel` also remain consistently legacy (`organization_id IS NULL`)**. Any legacy audit linked to a tenant-owned repository or target fails closed (`404`) and is excluded from legacy lists.
   - Authenticated OIDC principals **cannot** access unassigned historical resources without an explicit, authorized ownership claim (`404`). Missing ownership never implies public access.
3. **Worker Context (`app/workers/audit_worker.py`):**
   - Resolves authoritative `(audit.organization_id, audit.project_id)` from `AuditModel` and verifies active `OrganizationModel`, active `ProjectModel(id, organization_id)`, and matching `RepositoryModel` / `TargetModel` ownership before `INV-01` / execution.
