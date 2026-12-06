# SecureScan 3.0 — Resource Ownership Transition Contract (Phase 02.5)

**Source of Truth:** `backend/app/authorization/resource_isolation.py` (`claim_legacy_repository`, `claim_legacy_target`, `claim_legacy_audit`)

---

1. **No Automatic Transfer:** OIDC authentication never automatically transfers `organization_id IS NULL` legacy resources, and no shared default organization exists.
2. **Mandatory Claim Preconditions:**
   - Authenticated `HUMAN_USER` principal with active `UserModel` and active `AuthenticatedSessionModel`.
   - `Permission.PROJECT_ADMIN` in the destination `(organization_id, project_id)`.
   - Valid `legacy_session_id` matching `RepositoryAccessModel` / `TargetModel.session_id` / `AuditModel.session_id`.
3. **Atomic Concurrency & Lockout Guarantees:**
   - Uses an atomic conditional `UPDATE ... WHERE id = :id AND organization_id IS NULL AND project_id IS NULL` (`rowcount == 1`), rejecting duplicate or concurrent claims with `409` (`ALREADY_CLAIMED`).
   - Validates and atomically transitions matching legacy child `AuditModel` rows (`session_id == legacy_session_id`, `organization_id IS NULL`) during `claim_legacy_repository` and `claim_legacy_target`, rolling back (`409` `CONFLICTING_LEGACY_SESSION` / `CONFLICTING_CHILD_OWNERSHIP`) on any conflicting session or tenant ownership.
   - Deletes `RepositoryAccessModel` grants for claimed repositories so legacy `X-Session-ID` capabilities can never bypass the new tenant boundary.
   - Preserves all historical `findings`, `evidence`, `sbom_components`, and `report_artifacts` bytes, and records an `AuthorizationAuditEventModel` (`CLAIM_LEGACY_*`).
