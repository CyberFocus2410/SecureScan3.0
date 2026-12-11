# SecureScan 3.0 — WP-03R Independent Review Report

- **Branch:** `wo/wp03-functional-frontend`
- **Reviewed Candidate:** `803d0577065d51d5e00b95ec6e5c9dfc7e9b6385`
- **Accepted WP-02 Code:** `c11a20e758d7d812108dbf30a535a6f45e36a26d` (ancestry verified: exit `0`)
- **Accepted WP-02AR Record:** `a2b19e84db379a57639490bb7ea3f158834a3d30` (ancestry verified: exit `0`)
- **Manifest Integrity:** `52/52` candidate file SHA-256 hashes and byte sizes verified exact (`0` mismatches).
- **Disposition:** **`WP03_BLOCKED`** (3 empirically demonstrated mandatory defects; zero application source files modified during review).

---

## 1. Mandatory Blockers (Must Fix Before Acceptance)

### BLOCKER-01 (CRITICAL) — Privilege Escalation & Unauthorized Project Creation/Disclosure in `POST /api/v1/platform/workspace/bootstrap`
- **Location:** `backend/app/api/v1/workspace_views.py:260-301`
- **Defect:** `bootstrap_personal_workspace` queries the caller's first `OrganizationMembershipModel` regardless of `role_key`, then queries the first `ProjectModel` in that organization without verifying `ProjectMembershipModel`. If that organization has `0` projects, `bootstrap_personal_workspace` unconditionally calls `create_project(...)` and `add_project_membership(..., role_key="org_owner", status="ACTIVE")` without checking `Permission.PROJECT_CREATE` / `ORG_ADMIN`.
- **Empirical Reproduction (`wp03r_independent_verify.py`):**
  - Seeded `Victim Corp` owned by `u_owner` (`0` projects) and added `u_viewer` with `role_key="viewer"`.
  - `u_viewer` called `POST /api/v1/platform/workspace/bootstrap` -> HTTP `200 OK`:
    - `viewer_created_project_in_victim_org: 1` (`Default Project` created inside `Victim Corp`).
    - `viewer_project_roles_granted: [{"org_id": "eadb0991-...", "project_id": "76df5034-...", "role_key": "org_owner"}]`.
  - Additionally, if `Victim Corp` already has a project `P1` to which `u_viewer` has no `ProjectMembershipModel`, lines `272-277` return `P1.id` and `P1.name` without verifying project membership.
- **Required Correction:**
  1. Never create a project or grant `org_owner` inside an existing organization unless the caller is verified to hold `org_owner`/`org_admin` (or restrict bootstrap strictly to the user's own personal organization `slug=f"personal-{principal.user_id[:12].lower()}"` where `created_by_user_id == principal.user_id`).
  2. When returning an existing workspace (`created=False`), return ONLY a project for which the user holds an authorized active `ProjectMembershipModel` (or `org_owner` access); if the user is a non-owner member of another org without an accessible project, provision a separate personal workspace (`personal-<uid[:12]>`) instead of mutating or enumerating the other org.

### BLOCKER-02 (HIGH) — Concurrent Bootstrap Slug-Conflict Race Returns Unhandled `500 Internal Server Error`
- **Location:** `backend/app/api/v1/workspace_views.py:310-339`
- **Defect:** `bootstrap_personal_workspace` checks `existing_mem is None` and then calls `create_organization(slug=f"personal-{principal.user_id[:12].lower()}")` with no `FoundationConflictError` / `IntegrityError` handling.
- **Empirical Reproduction (`wp03r_extended_verify.py`):**
  - Simulated concurrent TX1 committing `personal-<uid[:12]>` after TX2 observed `existing_mem is None`.
  - TX2 returned HTTP **`500 Internal Server Error`** (`{"error":{"code":"ERR_INTERNAL_SERVER_ERROR",...}}`) with uncaught `app.services.platform_foundation.FoundationConflictError: Organization slug 'personal-...' already exists`.
- **Required Correction:**
  - Catch `FoundationConflictError` / `IntegrityError` around personal org/project creation, roll back the failed nested transaction, re-query the committed personal organization + default project (verifying `created_by_user_id == principal.user_id` or active membership), and return `200 OK` with `created=False`.

### BLOCKER-03 (HIGH) — Non-Tenant-Prefixed React Query Cache Keys Survive Project Switching & Logout
- **Location:** `frontend/src/auth/WorkspaceContext.tsx:51-54` and 5 tenant-data consumers:
  - `frontend/src/pages/Platform/AtlasPage.tsx:13` (`['platform-atlas', orgId, projectId]`)
  - `frontend/src/pages/Platform/MonitoringPage.tsx:13` (`['platform-monitoring', orgId, projectId]`)
  - `frontend/src/pages/Platform/ReleaseGatesPage.tsx:19,25` (`['platform-release-gates', orgId, projectId]`, `['platform-evidence', orgId, projectId]`)
  - `frontend/src/pages/Platform/RemediationPage.tsx:13` (`['platform-remediation', orgId, projectId]`)
  - `frontend/src/components/HistoricalEvidenceNotice.tsx:6` (`['audit-evidence', auditId]`)
- **Defect:** `WorkspaceContext.clearTenantQueries()` only cancels/removes queries matching `q.queryKey[0] === 'tenant'`, and never calls `queryClient.clear()` on logout / unauthenticated transition. Consequently, sensitive tenant Atlas graphs, monitoring alerts, release gate evaluations, canonical evidence, and remediation proposals persist in React Query memory across project switches and user sessions, and their fetchers (`fetchPlatformAtlas`, `fetchMonitoringSummary`, `fetchPlatformReleaseGates`, `fetchPlatformEvidence`, `fetchRemediationApprovals`) do not accept/propagate `AbortSignal`.
- **Required Correction:**
  - Prefix all 6 tenant-scoped query keys above with `'tenant'`, pass React Query `signal` through to their API fetchers, and call `queryClient.clear()` when `status !== 'authenticated'` / on logout.

---

## 2. Non-Blocking Findings (Minor)

- **MINOR-01:** `docs/WP03_CANDIDATE_MANIFEST.md:4` records `2b19e84db379a57639490bb7ea3f158834a3d30` instead of `a2b19e84db379a57639490bb7ea3f158834a3d30` (missing leading `a`). All 52 file SHA-256 hashes and byte sizes are exact.
- **MINOR-02:** `backend/app/api/v1/workspace_views.py:614` sets `corroborating_evidence_count=len(evs)` (counting `EvidenceModel` rows), which under-reports corroborating entries stored in `raw_data["corroborating_evidence"]` on a deduplicated finding.

---

## 3. Independently Verified Passing Controls
- **All 13 Subsystem Routes:** Verified live in Chromium (`wp03r_browser_verify.mjs`): zero `DomainSubsystemPage` placeholders remain, zero uncaught page errors, truthful restricted-capability banners (`E02`–`E05`, `E17`–`E21`, `H-013`, `H-014`, WP-05 Swarm).
- **Workspace Read API Isolation:** Cross-tenant `audit_id` injection on `/findings` and `/dependencies` returned `0` items; mismatched `org_id`/`project_id` returned `404`; `limit=999` returned `422`; revoked session on `/bootstrap` returned `401`.
- **Evidence Digest Correction (`normalization.py:bridge_by_rule_loc`):** Independently verified with `LICENSE` and `package.json` at line 1 under `scancode.license.agpl-3.0`: both persisted distinct 64-char SHA-256 digests matching `normalize_execution_result_to_evidence()` (`535adb7f...` and `1e681992...`, `digest_matches: true`).
- **Delayed-Response Project Switch (`SecurityHubPage`):** Alpha request delayed `1800ms` while switching to Beta -> `betaVisible: true`, `alphaLeakedIntoBeta: false`.
- **Preserved Baselines & Deferrals:** Existing `1015 collected, 993 passed, 22 deferred, 0 failed, 0 warnings` baseline, `H-013`, `H-014`, 105-tool taxonomy, and inactive future engines are preserved unchanged.
