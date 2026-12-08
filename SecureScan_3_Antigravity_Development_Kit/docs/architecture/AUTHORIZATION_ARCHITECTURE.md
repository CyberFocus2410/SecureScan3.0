# SecureScan 3.0 — Authorization Architecture (Phase 02.4)

**Phase:** `02.4 — Centralized Authorization and RBAC Engine`  
**Status:** `IMPLEMENTATION_READY_FOR_REVIEW`  
**Branch:** `feature/phase02-platform-foundation`  
**Policy Revision:** `02.4`  
**Last Updated:** `2026-12-06`

---

## 1. Architectural Overview

SecureScan 3.0 Phase 02.4 introduces a **centralized, default-deny, fail-closed authorization and RBAC engine** under `backend/app/authorization/`:

- **Decision Engine (`app/authorization/engine.py`):** Evaluates every `AuthorizationRequest` against principal identity, active user state, DB-verified session state (for `HUMAN` principals), requested `Permission`, organization/project scope, active memberships, role permission sets, and execution capability gates (`INV-01`).
- **Scoped Policy Definitions (`app/authorization/permissions.py`):** Classifies roles into `HUMAN_ROLE_KEYS` (`org_owner`, `org_admin`, `security_lead`, `developer`, `viewer`) and `NON_HUMAN_ROLE_KEYS` (`service_account`, `agent_restricted`), and partitions permissions into `ORG_SCOPED_PERMISSIONS`, `PROJECT_SCOPED_PERMISSIONS`, `ORG_GOVERNANCE_PROJECT_PERMISSIONS`, and `EXECUTION_GATED_PERMISSIONS`.
- **Typed Contracts (`app/authorization/interfaces.py`):** Defines `AuthorizationRequest`, `AuthorizationDecision`, `AuthenticatedPrincipal`, `SessionReference`, `OrganizationContext`, `ProjectContext`, `ServicePrincipal`, and `AgentCapabilityReference`.
- **Governance & Anti-Escalation Service (`app/authorization/membership_service.py`):** Enforces single-step organization bootstrap, role assignment/revocation, final active `org_owner` protection, concurrency serialization (SQLite + PostgreSQL `FOR UPDATE`), and organization-scoped administrative session revocation.
- **FastAPI Dependencies & Endpoints (`app/authorization/deps.py`, `app/api/v1/authz.py`):** Provides `require_org_permission` and mounts `/api/v1/organizations` governance endpoints while preserving Phase 01 legacy routes untouched.
- **Audit Persistence (`app/models/platform.py` + `migrations/versions/013_authorization_foundation.py`):** Adds `AuthorizationAuditEventModel` (`authorization_audit_events`) for authorization denials, role changes, membership revocations, and admin session revocations.

---

## 2. Core Security Invariants

1. **Default Deny & Fail-Closed:** Unknown, empty, or wildcard (`admin:*`) permissions are rejected immediately. Any missing scope, inactive/revoked membership, disabled user, missing/revoked session, or `SQLAlchemyError` produces an explicit denial (`allowed=False`).
2. **Scoped Non-Propagation:** Organization membership grants `ORG_SCOPED_PERMISSIONS` (and `ORG_GOVERNANCE_PROJECT_PERMISSIONS` such as `PROJECT_READ` / `PROJECT_ADMIN`) at organization scope, **never** automatic operational `PROJECT_SCOPED_PERMISSIONS` (e.g., `REPOSITORY_INGEST`, `ASSESSMENT_READ`, `EVIDENCE_READ`, `EVIDENCE_EXPORT`, `REMEDIATION_PROPOSE`, `REMEDIATION_APPROVE`) on a project without an active `ProjectMembershipModel`.
3. **Cross-Tenant Isolation:** A `project_id` whose `ProjectModel.organization_id` does not match `organization_id` is denied (`PROJECT_NOT_IN_ORGANIZATION`), and API dependencies return `404` (`not_found_on_deny=True`) to avoid cross-tenant existence leakage.
4. **Execution Capability Separation (`INV-01`):** `ASSESSMENT_EXECUTE` is unconditionally denied inside `authorize()` (`EXECUTION_CAPABILITY_UNAVAILABLE`) while `execution_capabilities()` reports all engines `UNAVAILABLE`.
5. **Non-Human Separation:** `HUMAN` memberships cannot hold `service_account` or `agent_restricted`. `AGENT_PRINCIPAL` requires a non-empty `delegator_user_id` pointing to an `ACTIVE` `UserModel`, and its effective permissions are bounded by `delegator_effective_permissions ∩ AGENT_RESTRICTED ∩ delegated_permissions`. `SERVICE_PRINCIPAL` is bounded to `SERVICE_ACCOUNT` permissions and cannot hold admin/governance/approval permissions.
6. **Usable Owner & Cross-Tenant Revocation Boundaries (Phase 02.4A):** Final `org_owner` protection counts only `ACTIVE` `org_owner` memberships joined to `ACTIVE` `UserModel` rows (excluding `DISABLED`, `SUSPENDED`, `PENDING`). `admin_revoke_user_sessions_in_org` permits self-revocation and fails closed (`403`) on cross-user global session revocation.
