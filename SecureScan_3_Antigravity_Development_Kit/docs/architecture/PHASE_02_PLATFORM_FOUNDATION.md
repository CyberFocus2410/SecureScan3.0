# Phase 02 — Platform Foundation Architecture

**Status:** `IN_PROGRESS` (Milestone `02.1` active; `02.2`–`02.8` `NOT_STARTED`)  
**Branch:** `feature/phase02-platform-foundation`  
**Base Commit:** `9e0989bde418e4577536e1b9b7ca2e88643595d7`

---

## 1. Architectural Direction

SecureScan 3.0 retains its **modular monolith control plane** (`backend/app`) with separated execution workers. Phase 02 introduces multi-tenant identity, OIDC authentication, session lifecycle, RBAC, and tenant/project isolation incrementally across milestones `02.1`–`02.8` without breaking existing Phase 01 session-scoped behavior or weakening any Phase 01 execution-denial invariant.

## 2. Milestone Decomposition

| Milestone | Name | Key Deliverables |
|---|---|---|
| `02.1` | Database and identity foundation | Normalized `users`, `external_identities`, `organizations`, `organization_memberships`, `projects`, `project_memberships` models; Alembic `010_platform_foundation`; foundation persistence services; permission catalog & authz interfaces |
| `02.2` | Authentication and OIDC | OIDC provider integration, verified `issuer`+`subject` login flow, token validation |
| `02.3` | Session lifecycle and revocation | Server-side session issuance, refresh, expiration, and centralized revocation |
| `02.4` | Authorization and RBAC | Policy enforcement engine evaluating `AuthenticatedPrincipal` against `ROLE_PERMISSION_CATALOG` and resource context |
| `02.5` | Tenant and project isolation | Resource-level tenant/project scoping across repositories, targets, audits, findings, evidence, and artifacts |
| `02.6` | API and frontend integration | Authenticated `/api/v1` org/project/membership endpoints and frontend auth/tenant switcher |
| `02.7` | Security and integration verification | Cross-tenant/cross-project negative tests, revocation tests, RBAC bypass tests |
| `02.8` | Independent acceptance | Independent review gate for Phase 02 |

## 3. Core Trust Boundaries (Phase 02.1)

1. **Identity Separation:** Internal `UserModel.id` is decoupled from external authentication (`ExternalIdentityModel` keyed uniquely by `(issuer, subject)`). Unverified email strings are never used as identity keys or auto-link criteria.
2. **Organization-First Tenancy:** Every `ProjectModel` belongs to exactly one `OrganizationModel`.
3. **Database-Enforced Cross-Organization Integrity:** `ProjectMembershipModel` enforces composite foreign keys `(organization_id, project_id) -> projects(organization_id, id)` and `(organization_id, user_id) -> organization_memberships(organization_id, user_id)`. A user cannot hold a project membership in an organization they do not belong to, nor for a project belonging to another organization.
4. **Least Privilege & Capability Separation:** Identity != Authorization != Execution Capability. Human roles and future agent/service roles are strictly separated; Phase 01 unavailable assessment capabilities remain denied regardless of role assignment.
5. **Legacy Ownership Preservation:** Historical `session_id` and `repository_access` records are preserved without arbitrary tenant backfills.
