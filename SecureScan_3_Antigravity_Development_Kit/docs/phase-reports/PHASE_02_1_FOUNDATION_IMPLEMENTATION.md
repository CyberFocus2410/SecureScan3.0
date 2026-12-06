# Phase 02.1 — Foundation Implementation Report

**Milestone:** `02.1 — Database and identity foundation`  
**Disposition:** `PHASE_02_1_IMPLEMENTED_READY_FOR_REVIEW`  
**Branch:** `feature/phase02-platform-foundation`  
**Accepted Phase 01 Parent Commit:** `9e0989bde418e4577536e1b9b7ca2e88643595d7`  
**Migration Revision:** `010_platform_foundation` (from `009_sbom_component_scope`)  
**Candidate Manifest:** [PHASE_02_1_CANDIDATE_MANIFEST.md](../audit/PHASE_02_1_CANDIDATE_MANIFEST.md) (`9` paths, aggregate SHA-256 `8171121f6b8c2682fa9b8b563369801bd47fd48b60c037166b14463f6f0f92ac`)

---

## 1. Baseline & Branch Verification

- **Worktree:** `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes`
- **Accepted Parent Commit:** `9e0989bde418e4577536e1b9b7ca2e88643595d7` on `codex/phase01-blocker-fixes` (preserved unchanged).
- **Development Branch:** `feature/phase02-platform-foundation` created from `9e0989bde418e4577536e1b9b7ca2e88643595d7`.
- **Python Environment:** `.venv/Scripts/python.exe` (`Python 3.11.9`, `145` locked dependencies, `pip check` exit `0`).

---

## 2. Implemented Architecture & Source Changes

1. **Identity, Organization & Project ORM Models (`backend/app/models/platform.py`, `backend/app/models/__init__.py`):**
   - `UserModel` (`users`): UUID primary key, lifecycle `status` (`ACTIVE`, `DISABLED`, `SUSPENDED`, `PENDING`), normalized `email`, `email_verified`, `disabled_at`, `disabled_reason`, timestamps.
   - `ExternalIdentityModel` (`external_identities`): `user_id -> users.id` (`CASCADE`), `UniqueConstraint("issuer", "subject")`, non-empty check constraints.
   - `OrganizationModel` (`organizations`): UUID primary key, unique lowercase `slug`, `status`, `created_by_user_id`.
   - `OrganizationMembershipModel` (`organization_memberships`): `UniqueConstraint("organization_id", "user_id")`, `role_key`, `status`.
   - `ProjectModel` (`projects`): `organization_id -> organizations.id` (`CASCADE`), `UniqueConstraint("organization_id", "slug")`, `UniqueConstraint("organization_id", "id")`.
   - `ProjectMembershipModel` (`project_memberships`): `UniqueConstraint("project_id", "user_id")`, composite FKs `(organization_id, project_id) -> projects(organization_id, id)` and `(organization_id, user_id) -> organization_memberships(organization_id, user_id)` preventing cross-organization membership at the database level.
2. **Alembic Migration (`backend/migrations/versions/010_platform_foundation.py`):**
   - Upgrades cleanly from `009_sbom_component_scope` and from `base` on both SQLite and PostgreSQL 16.
   - Preserves all historical tables, rows, foreign keys, `evidence` indexes, and `sbom_components` scope/depth without arbitrary tenant backfills.
   - Rejects unsafe downgrade (`RuntimeError` with atomic rollback and PostgreSQL `ACCESS EXCLUSIVE` locking) if any of the 6 foundation tables contain records.
3. **Permission Catalog & Authz Interfaces (`backend/app/authorization/`):**
   - `permissions.py`: `PrincipalType`, `Permission` (17 domain permissions), `RoleKey`, and `ROLE_PERMISSION_CATALOG` with least-privilege defaults and strict `agent_restricted` / `service_worker` separation.
   - `interfaces.py`: `SessionReference`, `AuthenticatedPrincipal`, `OrganizationContext`, `ProjectContext`, `AuthorizationDecision`, `ServicePrincipal`, `AgentCapabilityReference`.
4. **Foundation Persistence Services (`backend/app/services/platform_foundation.py`):**
   - Transactional (`db.begin_nested()` savepoint-guarded) persistence for users, external identity links, organizations, org memberships, projects, project memberships, and `get_project_with_owner`. No unauthenticated HTTP endpoints or fabricated auth.
5. **Tracked Tests (`backend/tests/unit/test_platform_foundation.py`, `backend/tests/unit/test_migrations.py`):**
   - Covers identity creation/linking/disabled states, duplicate/FK rejections, cross-org composite FK enforcement, least-privilege agent separation, legacy row preservation, SQLite + PostgreSQL 16 migrations, and safe/unsafe downgrades.

---

## 3. Verification Summary

- **Full Safe Backend Suite (`run_baseline_review.py`):** `343 passed, 22 skipped` (exit `0`). All `22` controlled deferrals preserved; zero unexpected failures.
- **SQLite & Disposable PostgreSQL 16 Migrations:** `9 passed` on SQLite (exit `0`), `9 passed` on PostgreSQL 16 (exit `0`), direct PostgreSQL 16 composite FK check passed (exit `0`).
- **Hygiene:** `pip check` exit `0`, `198` `.py` files AST-checked (`0` errors), `git diff --check` exit `0`, untracked whitespace clean, cold `app.cli.ci_gate --help` exit `0`.

---

## 4. Remaining Phase 02 Milestones

- `02.2` Authentication and OIDC (`NOT_STARTED`)
- `02.3` Session lifecycle and revocation (`NOT_STARTED`)
- `02.4` Authorization and RBAC (`NOT_STARTED`)
- `02.5` Tenant and project isolation (`NOT_STARTED`)
- `02.6` API and frontend integration (`NOT_STARTED`)
- `02.7` Security and integration verification (`NOT_STARTED`)
- `02.8` Independent acceptance (`NOT_STARTED`)
