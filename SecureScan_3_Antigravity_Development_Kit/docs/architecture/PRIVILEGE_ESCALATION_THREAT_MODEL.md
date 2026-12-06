# SecureScan 3.0 — Privilege Escalation Threat Model (Phase 02.4)

**Policy Revision:** `02.4`  
**Mitigations Verified By:** `backend/tests/integration/test_rbac_authorization.py`

---

## 1. Threat Matrix & Controls

| Threat ID | Threat Description | Implemented Control | Code / Test Reference |
|---|---|---|---|
| **TH-01** | Self-promotion / self-role modification | `actor_principal.user_id == target_user_id` rejected (`SELF_PROMOTION_FORBIDDEN`) in both org and project role assignment | `membership_service.py` (`assign_organization_role`, `assign_project_role`) |
| **TH-02** | Horizontal/vertical delegation escalation (`org_admin` creating `org_owner`) | `target_perms.issubset(actor_perms)` + explicit `actor_mem.role_key == "org_owner"` gate for `org_owner` assignment | `membership_service.py` (`DELEGATION_BOUNDARY_EXCEEDED`, `UNAUTHORIZED_OWNER_CREATION`) |
| **TH-03** | Assigning non-human role (`agent_restricted`, `service_account`) to human user | `_validate_human_role` rejects `NON_HUMAN_ROLE_KEYS` (`NON_HUMAN_ROLE_FORBIDDEN`) | `membership_service.py` |
| **TH-04** | Final active `org_owner` demotion or revocation (including disabled/suspended/pending secondary owners) | Org-level write lock (`UPDATE organizations` on SQLite after snapshot reset; `FOR UPDATE` on PostgreSQL) + active `org_owner` count joined with `UserModel.status == "ACTIVE"` (`LAST_ACTIVE_OWNER_PROTECTED`) | `membership_service.py`, `test_remediation_final_usable_owner_excludes_disabled_suspended_pending` |
| **TH-05** | Cross-organization / cross-project privilege leakage | Project must belong to `organization_id`; org membership does not propagate operational project permissions; `404` on deny (`not_found_on_deny=True`) | `engine.py`, `deps.py`, `test_scoped_rbac_default_deny_and_non_propagation` |
| **TH-06** | Delegated agent exceeding delegator, omitting delegator, or exceeding `AGENT_RESTRICTED` ceiling | `AGENT_PRINCIPAL` requires non-empty `ACTIVE` `delegator_user_id`; effective set = `delegator_perms ∩ AGENT_RESTRICTED ∩ delegated_permissions` | `engine.py`, `test_remediation_agent_delegation_requires_active_trusted_delegator` |
| **TH-07** | Revoked/disabled user or DB outage bypassing authorization | `authorize()` checks `UserModel.status == "ACTIVE"` + DB session validity and catches `SQLAlchemyError` to return `allowed=False` | `engine.py`, `test_agent_service_principals_and_db_fail_closed` |
| **TH-08** | Cross-org admin global session revocation | `admin_revoke_user_sessions_in_org` verifies `MEMBERSHIP_MANAGE` + target membership (`404` if outside org), permits self-revocation, and fails closed (`403` `CROSS_USER_GLOBAL_SESSION_REVOCATION_FORBIDDEN`) on cross-user global session revocation | `membership_service.py`, `authz.py`, `test_remediation_cross_tenant_session_revocation_blocked` |
