# Legacy Ownership Transition Strategy (Phase 02.1 → Phase 02.5)

**Status:** Preserved in `010_platform_foundation` (no historical records modified or backfilled).

---

## 1. Resource Ownership Categories

1. **Historical Session-Scoped Resources (`session_id` / `repository_access`):**
   - Existing `repositories`, `repository_access`, `targets`, and `audits` created under Phase 01 anonymous capability sessions.
   - Retain `session_id` ownership and existing session-scoped access checks unchanged during Phase 02.1.
2. **Verified Organization-Owned Resources:**
   - Resources created under an authenticated `OrganizationContext` (Phases `02.5`–`02.6`).
3. **Verified Project-Owned Resources:**
   - Resources explicitly bound to a `ProjectModel(id, organization_id)`.
4. **Unassigned or Ownership-Unverified Resources:**
   - Legacy records lacking verified `organization_id` / `project_id` after multi-tenancy rollout.
   - **Invariant:** `organization_id IS NULL` or `project_id IS NULL` MUST NEVER be interpreted as public, shared, or universal-tenant access.

---

## 2. Migration Rules

- **No Automatic Shared Organization:** Historical records are NOT transferred into a default or shared organization.
- **No Fabricated Owners:** Historical records are NOT assigned to synthetic users without verified ownership proof.
- **Explicit, Auditable Claiming (Future Phase 02.5):** When Phase 02.5 adds nullable `organization_id` / `project_id` foreign keys to `repositories`, `targets`, and `audits`, any transition from `session_id` to `(organization_id, project_id)` must require an explicit, authorized, and audit-logged claim operation by an authenticated user who presents valid proof of the legacy `session_id` capability and holds `project:admin` / `repository:ingest` in the destination project.
- **Tenant Isolation Claim Gate:** Full tenant isolation is NOT claimed in Phase 02.1; it will be claimed only after Phase 02.5/02.7 implements and verifies cross-tenant/cross-project negative tests across all resource consumers.
