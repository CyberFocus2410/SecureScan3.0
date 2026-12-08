# Phase 02.4A Security Remediation Report

**Milestone:** `02.4A — RBAC Security Remediation and Privilege Boundary Correction`  
**Disposition:** `PHASE_02_4A_READY_FOR_INDEPENDENT_CLOSURE`  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `2cd9b6340fd6a276857c80531f137049e11b2148`  
**Migration Head:** `013_authorization_foundation`  
**Corrected Candidate SHA-256:** `498b538a4b5792fa91cb33577cb86956390babad3f172978b0bf9e8b116aec22`  
**Previous Blocked Candidate SHA-256:** `fcefc53ed81c3967fd6b53edcaa991a9659f1f33ba761f8d6746b87b149d1bba`  
**Preserved Phase 02.4R Probe SHA-256:** `0e6b67b99e51a5c04868b6e39bfbca0ac8dbc4189d72707c09227539ea197b7a`  
**Date:** `2026-12-06`

---

## 1. Remediated Findings

### 1.1 Cross-Tenant Global Session Revocation (`TASK 02`)
- **Files Modified:** `backend/app/authorization/membership_service.py` (`admin_revoke_user_sessions_in_org`) and `docs/architecture/SESSION_REVOCATION_CONTRACT.md`
- **Correction:** `admin_revoke_user_sessions_in_org` now verifies caller `MEMBERSHIP_MANAGE` in `organization_id` and target membership in `organization_id` (`404` otherwise), permits **self-revocation** (`actor_principal.user_id == target_user_id`), and **fails closed (`403` `CROSS_USER_GLOBAL_SESSION_REVOCATION_FORBIDDEN`)** with a persisted `DENY` `AuthorizationAuditEventModel` on any cross-user global session revocation attempt (`actor_principal.user_id != target_user_id`). Organization-scoped access removal continues to use `revoke_organization_membership`, leaving unrelated organization sessions intact.

### 1.2 `AGENT_PRINCIPAL` Bounded Delegation & `INV-01` Gate (`TASK 03`)
- **Files Modified:** `backend/app/authorization/engine.py` (`authorize()`)
- **Correction:**
  - `authorize()` now requires a non-empty `request.delegator_user_id` (`DELEGATOR_REQUIRED` when missing), verifies `UserModel.status == "ACTIVE"` (`DELEGATOR_NOT_ACTIVE`), and unconditionally evaluates `_effective_human_permissions()` for the delegator in `(organization_id, project_id)` intersected with `RoleKey.AGENT_RESTRICTED` and `request.delegated_permissions`.
  - `authorize()` also unconditionally enforces `EXECUTION_GATED_PERMISSIONS` against `execution_capabilities()` (`EXECUTION_CAPABILITY_UNAVAILABLE`) so no role, service principal, or agent can bypass `INV-01`.

### 1.3 Final Usable Organization Owner Protection (`TASK 04`)
- **Files Modified:** `backend/app/authorization/membership_service.py` (`assign_organization_role` and `revoke_organization_membership`)
- **Correction:** Both final-owner protection queries now join `UserModel` (`OrganizationMembershipModel.user_id == UserModel.id`) and filter `UserModel.status == "ACTIVE"` in addition to `OrganizationMembershipModel.status == "ACTIVE"` and `role_key == "org_owner"`, excluding `DISABLED`, `SUSPENDED`, and `PENDING` user accounts while preserving org-row write locking on both SQLite and PostgreSQL 16.
- **Account Lifecycle Note:** Direct user-status disabling/suspension is governed outside Phase 02.4; if future emergency suspension disables the sole active owner, recovery governance must require explicit platform break-glass recovery rather than silent ownership transfer.
