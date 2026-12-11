# SecureScan 3.0 — WP-03 Authorization & Tenant Isolation Verification

## 1. Default-Deny Enforcement
Every new route added in WP-03 (`backend/app/api/v1/workspace_views.py`) passes `backend/tests/security/test_route_inventory_default_deny.py`:
- All 7 `/api/v1/platform/workspace/*` routes require `get_authenticated_principal` (unauthenticated requests return `401`).
- `POST /api/v1/platform/workspace/bootstrap` additionally requires `require_csrf_and_origin` (missing/invalid `X-CSRF-Token` or `Origin` returns `403`).
- All 6 `GET /api/v1/platform/workspace/*` routes and `GET /api/v1/platform/swarm?organization_id=...&project_id=...` enforce `require_authorized(Permission.PROJECT_READ, not_found_on_deny=True)` -> cross-tenant callers receive **`404 Not Found`** (never `403` existence leak).

## 2. Personal Workspace Provisioning Safety (`POST /api/v1/platform/workspace/bootstrap`)
Verified by `backend/tests/unit/test_wp03_workspace_and_evidence.py::test_workspace_bootstrap_and_tenant_isolated_subsystem_apis`:
- **Idempotent:** First call creates a dedicated personal `OrganizationModel` (`slug=personal-<user_id[:12]>`) + `OrganizationMembershipModel(role_key="org_owner", status="ACTIVE")` + `Default Project` + `ProjectMembershipModel(role_key="org_owner", status="ACTIVE")` (`created=True`). Second call returns the exact same `organization_id` and `project_id` (`created=False`, zero duplicate rows).
- **Zero Cross-Tenant or Legacy Leakage:** User B bootstrapping creates a separate personal organization (`org_b != org_a`). User B receives `404` on all 6 `/platform/workspace/*` endpoints, `/platform/swarm?organization_id=org_a&project_id=proj_a`, and `/api/v1/findings/{finding_a_id}`. Legacy/unassigned resources are never claimed or exposed.
- **Direct Evidence Access:** Because bootstrap grants both organization and project membership (`add_project_membership`), User A receives `200 OK` on `GET /api/v1/findings/{finding_a_id}` (`Permission.EVIDENCE_READ`), while User B receives `404`.

## 3. Read-Boundary Secret Redaction & XSS Prevention
- **Backend Read Boundary:** `GET /api/v1/platform/workspace/findings` passes every snippet through `redact_secrets()` before serialization. Verified by seeding `AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'` and asserting the raw key is absent from the HTTP response.
- **Frontend Rendering Boundary:** `EvidenceCodeBlock` and all 13 subsystem pages render untrusted strings strictly as React text nodes (no `dangerouslySetInnerHTML`). Verified by `frontend/tests/wp03-subsystems.test.tsx` injecting `<script>alert("xss")</script><img src=x onerror=alert(1)>` and asserting HTML-escaped output (`&lt;script&gt;` / `&#x3C;script&#x3E;`) with zero raw `<script>` tags.
- **Browser Storage & Cache Isolation:** Zero writes to `localStorage` or `sessionStorage` (`wp03-subsystems.test.tsx`, `phase026-security.test.tsx`). `WorkspaceContext` aborts in-flight `AbortController` signals and removes all `['tenant', ...]` React Query cache entries on org switch, project switch, and logout.

## 4. WP-02AR Minor Evidence Integrity Follow-Up Closed
- Fixed `bridge_by_rule_loc` in `backend/app/services/normalization.py` to key by `(rule_id, file_path, start_line, end_line)` rather than `(rule_id, start_line, end_line)`.
- Verified by `backend/tests/unit/test_wp03_workspace_and_evidence.py::test_multifile_sameline_samerule_evidence_digests_are_distinct_and_exact`: two distinct files (`LICENSE`, `package.json`) with findings at line 1 under the same rule (`scancode.license.agpl-3.0`) persist two distinct, exact 64-character SHA-256 `evidence_digest` values with matching `source_revision` and `scanner_execution_ref`.
