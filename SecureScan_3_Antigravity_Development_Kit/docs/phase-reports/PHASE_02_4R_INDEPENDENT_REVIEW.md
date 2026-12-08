# Phase 02.4R Independent RBAC & Privilege Escalation Security Review

**Milestone:** `02.4R — Independent RBAC and Privilege Escalation Security Review`  
**Disposition:** `BLOCKED`  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `2cd9b6340fd6a276857c80531f137049e11b2148`  
**Frozen Candidate SHA-256:** `fcefc53ed81c3967fd6b53edcaa991a9659f1f33ba761f8d6746b87b149d1bba`  
**Migration Head:** `013_authorization_foundation`  
**Review Date:** `2026-12-06`

---

## 1. Executive Disposition: `BLOCKED`

The frozen Phase 02.4 candidate (`14` paths, SHA-256 `fcefc53ed81c3967fd6b53edcaa991a9659f1f33ba761f8d6746b87b149d1bba`) **cannot be approved for checkpoint commit** in its current state. Independent security and concurrency probing against both SQLite and disposable PostgreSQL 16 (`postgres:16-alpine`) demonstrated **three concrete security defects** across TASK 03, TASK 05, and TASK 06.

---

## 2. Demonstrated Blocking Findings

### Finding 1 — Cross-Tenant Session Interference in `admin_revoke_user_sessions_in_org` (TASK 06)
- **Source Location:** `backend/app/authorization/membership_service.py:441-487` (`admin_revoke_user_sessions_in_org`) and `backend/app/api/v1/authz.py:152-173` (`POST /api/v1/organizations/{org_id}/users/{user_id}/sessions/revoke`)
- **Minimal Reproduction:** Create `u_multi` with active memberships in both `OrgA` and `OrgB` and an active `AuthenticatedSessionModel`. Have `OrgA` owner `u1` call `admin_revoke_user_sessions_in_org(db, actor_principal=_p(u1.id), organization_id=org_a.id, target_user_id=u_multi.id)`.
- **Observed Behavior (SQLite & PostgreSQL 16):** `admin_revoke_user_sessions_in_org` only checks that `target_user_id` has a membership row in `OrgA`, then calls `revoke_all_user_sessions(db, user_id=target_user_id, reason=reason)`, revoking `u_multi`'s **global** session (`revoked_count=1`, `active_after=0`) and terminating `u_multi`'s active access to `OrgB`.
- **Affected Security Boundary:** Cross-tenant isolation between `OrgA` and `OrgB` across distinct security domains (global sessions vs. organization memberships).
- **Required Correction:** Fail closed (`403`/`409`) when `actor_principal.user_id != target_user_id` and `target_user_id` holds active memberships in any other organization (or revoke only organization-scoped access in `organization_id` rather than revoking global sessions across other tenants), while preserving owner/user self-revocation.

### Finding 2 — `AGENT_PRINCIPAL` Authorization Bypass When `delegator_user_id` Is Omitted (TASK 05)
- **Source Location:** `backend/app/authorization/engine.py:221-268` (`authorize()`, line 237 `if request.delegator_user_id:`)
- **Minimal Reproduction:** Call `authorize(db, AuthorizationRequest(principal=AuthenticatedPrincipal(user_id="agent-forged", principal_type=PrincipalType.AGENT_PRINCIPAL, is_active=True), permission=Permission.REMEDIATION_PROPOSE, organization_id=org_b.id, delegated_permissions=frozenset({Permission.REMEDIATION_PROPOSE}), delegator_user_id=None))`.
- **Observed Behavior (SQLite & PostgreSQL 16):** Because `request.delegator_user_id` is `None`, line 237 skips `_effective_human_permissions()` and scope checks entirely and returns `AuthorizationDecision(allowed=True, reason_code="ALLOWED_AGENT_DELEGATED")` for any `organization_id` without verifying any delegator, organization, project, or delegation provenance.
- **Affected Security Boundary:** Bounded agent delegation (`delegator_effective ∩ agent_policy ∩ explicitly_delegated_permissions`) and tenant scope enforcement.
- **Required Correction:** Require non-empty `request.delegator_user_id`, verify `UserModel.status == "ACTIVE"` for the delegator, and unconditionally evaluate `_effective_human_permissions(db, user_id=request.delegator_user_id, ...)` (failing closed with `DELEGATOR_REQUIRED` when missing).

### Finding 3 — Disabled/Suspended Users Counted as Usable Final Organization Owners (TASK 03)
- **Source Location:** `backend/app/authorization/membership_service.py:211-223` (`assign_organization_role`) and `backend/app/authorization/membership_service.py:291-303` (`revoke_organization_membership`)
- **Minimal Reproduction:** Bootstrap `OrgA` with `u1` (`org_owner`), assign `u2` as `org_owner`, set `u2.status = "DISABLED"` in `users`, then call `revoke_organization_membership(db, actor_principal=_p(u1.id), organization_id=org_a.id, target_user_id=u1.id)`.
- **Observed Behavior (SQLite):** Because `owner_q` only filters `OrganizationMembershipModel.status == "ACTIVE"` without joining `UserModel` and requiring `UserModel.status == "ACTIVE"`, `owner_q.count()` returned `2`, allowing the sole active enabled owner `u1` to be revoked and leaving `OrgA` with zero usable owners.
- **Affected Security Boundary:** Final active organization owner protection and user lifecycle governance interaction.
- **Required Correction:** Join `UserModel` on `OrganizationMembershipModel.user_id == UserModel.id` and filter `UserModel.status == "ACTIVE"` in the active `org_owner` count checks in both `assign_organization_role` and `revoke_organization_membership` (applying row locking cleanly on PostgreSQL and SQLite).

---

## 3. Warning Delta Investigation (`17` -> `25`)

- **Observed Delta:** `+8` warnings (from `17` in Phase 02.3 to `25` in Phase 02.4).
- **Root Cause:** `backend/tests/integration/test_rbac_authorization.py` triggers `8` `DeprecationWarning` instances at `starlette/testclient.py:484` (`Setting per-request cookies=<...> is being deprecated`).
- **Impact:** Non-blocking test-client usage pattern (matches the existing `12` warnings from `test_session_lifecycle.py`). Not suppressed.
