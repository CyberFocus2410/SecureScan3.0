# SecureScan 3.0 — Authorization Decision Contract (Phase 02.4)

**Policy Revision:** `02.4`  
**Source of Truth:** `backend/app/authorization/interfaces.py`, `backend/app/authorization/engine.py`

---

## 1. Request Contract (`AuthorizationRequest`)

- `principal`: `AuthenticatedPrincipal` (`user_id`, `principal_type`, `issuer`, `subject`, `session: SessionReference | None`, `is_active: bool`)
- `permission`: `Permission | str`
- `organization_id`: `str | None`
- `project_id`: `str | None`
- `resource_type`: `str | None`
- `resource_id`: `str | None`
- `delegated_permissions`: `frozenset[Permission] | None` (required/used for `AGENT_PRINCIPAL`)
- `delegator_user_id`: `str | None` (required for `AGENT_PRINCIPAL`)

---

## 2. Decision Contract (`AuthorizationDecision`)

- `allowed`: `bool` (strictly `False` on any validation, scope, membership, session, capability, or DB failure)
- `permission`: `Permission | None`
- `reason`: `str`
- `principal_id`: `str | None`
- `principal_type`: `PrincipalType | None`
- `organization_id`: `str | None`
- `project_id`: `str | None`
- `resource_type`: `str | None`
- `resource_id`: `str | None`
- `reason_code`: `str` (e.g. `ALLOWED`, `UNKNOWN_PERMISSION`, `PRINCIPAL_INACTIVE`, `USER_NOT_ACTIVE`, `SESSION_REQUIRED`, `SESSION_INVALID`, `ORG_SCOPE_REQUIRED`, `ORG_NOT_FOUND`, `ORG_MEMBERSHIP_REQUIRED`, `PROJECT_NOT_IN_ORGANIZATION`, `PROJECT_MEMBERSHIP_REQUIRED`, `PERMISSION_DENIED`, `EXECUTION_CAPABILITY_UNAVAILABLE`, `DELEGATION_REQUIRED`, `DELEGATION_EXCEEDED`, `AUTHORIZATION_STORE_ERROR`)
- `policy_revision`: `str` (`"02.4"`)
- `requires_execution_capability`: `bool`

---

## 3. Evaluation Order

1. Validate `permission` against `Permission` enum (reject unknown/empty/wildcard).
2. Verify `principal` presence, `principal.is_active`, and `UserModel.status == "ACTIVE"` (for human principals).
3. Verify `SessionReference` against `AuthenticatedSessionModel` (active, non-revoked, non-expired, matching `user_id`) for `HUMAN` principals.
4. Enforce `EXECUTION_GATED_PERMISSIONS` against `execution_capabilities()` (`INV-01`).
5. Validate `organization_id` (and `project_id` ownership under `organization_id`).
6. Dispatch by `PrincipalType`:
   - `HUMAN`: evaluate active `OrganizationMembershipModel` / `ProjectMembershipModel` (with no org->project operational propagation).
   - `SERVICE_PRINCIPAL`: bounded to `RoleKey.SERVICE_ACCOUNT`.
   - `AGENT_PRINCIPAL`: require non-empty `delegator_user_id`, verify `UserModel.status == "ACTIVE"` (`DELEGATOR_REQUIRED` / `DELEGATOR_NOT_ACTIVE`), compute delegator effective permissions in scope unconditionally, and intersect with `RoleKey.AGENT_RESTRICTED` and `delegated_permissions`.
7. Catch any `SQLAlchemyError` and fail closed (`AUTHORIZATION_STORE_ERROR`).
8. Optionally persist `AuthorizationAuditEventModel` when `record_audit=True` (and always on denials via `require_authorized` / governance mutations).
