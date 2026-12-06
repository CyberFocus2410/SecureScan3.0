# Phase 02.5R Independent Tenant Isolation & Resource Ownership Review

**Milestone:** `02.5R — Independent Tenant Isolation and Resource Ownership Review`  
**Disposition:** `BLOCKED`  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `eea6636d4e704ebf54b27667c81bf0748215d08d`  
**Frozen Candidate SHA-256:** `c82727e450e8239b6ab4285552c326d0897ccd715949bcb47bad0851ba6a5a73`  
**Migration Head:** `014_resource_tenant_isolation`  
**Review Date:** `2026-12-06`

---

## 1. Executive Disposition: `BLOCKED`

The frozen Phase 02.5 candidate (`17` paths, SHA-256 `c82727e450e8239b6ab4285552c326d0897ccd715949bcb47bad0851ba6a5a73`) **cannot be approved for checkpoint commit**. Independent probing against both SQLite and disposable PostgreSQL 16 (`postgres:16-alpine`) demonstrated **one blocking security defect** under **TASK 01 / TASK 05** (partial ownership transition / parent-child consistency).

---

## 2. Demonstrated Blocking Finding

### Finding 1 — Partial Ownership Transition Exposes Claimed Repository Audits via Legacy `X-Session-ID` (TASK 01 & TASK 05)
- **Source Location:**
  - `backend/app/authorization/resource_isolation.py:269-297` (`authorize_audit_access`)
  - `backend/app/authorization/resource_isolation.py:373-436` (`claim_legacy_repository`)
  - `backend/app/api/v1/audits.py:55-60` (`list_session_audits`, legacy branch)
- **Minimal Reproduction:**
  1. Create a legacy `RepositoryModel` (`repo_leg`) with `RepositoryAccessModel(repo_leg.id, leg_sess)` and a linked legacy `AuditModel` (`aud_leg`, `repository_id=repo_leg.id`, `session_id=leg_sess`, `organization_id=None`).
  2. Claim `repo_leg` into `(OrgA, ProjA)` via `claim_legacy_repository(db, actor_principal=_p(u_oa.id), repository_id=repo_leg.id, legacy_session_id=leg_sess, organization_id=org_a.id, project_id=proj_a.id)`.
  3. Send an unauthenticated request `GET /api/v1/audits/{aud_leg.id}` with header `X-Session-ID: leg_sess`.
- **Observed Behavior (SQLite & PostgreSQL 16):** `authorize_audit_access()` sees `aud_leg.organization_id is None` and checks only `aud_leg.session_id == session_id` without checking whether `aud_leg.repository` (or `aud_leg.target`) has already been claimed into a tenant project. The request returns `200 OK` instead of failing closed.
- **Affected Security Boundary:** Partial ownership transitions, parent-child ownership consistency, and legacy credential lockout after claiming (`TASK 01`, `TASK 05`).
- **Required Correction:**
  1. In `authorize_audit_access()` when `audit.organization_id is None`, verify linked `RepositoryModel.organization_id is None` and (if `audit.target_id`) `TargetModel.organization_id is None`, failing closed (`404`) if any linked parent resource is already tenant-owned.
  2. In `list_session_audits()` (legacy branch), exclude audits whose linked `RepositoryModel` or `TargetModel` has `organization_id IS NOT NULL`.
  3. In `claim_legacy_repository()` (and `claim_legacy_target()`), atomically transition matching legacy child `AuditModel` rows (`session_id == legacy_session_id`, `organization_id IS NULL`) into `(organization_id, project_id)` within the same transaction (or fail closed if conflicting ownership exists).
