# WP-05A Authorization Verification (BLOCKER-02 Remediation)

**Work Package:** WP-05A (Task 04)  
**Target Modules:** `backend/app/swarm/intelligence.py` (`_require_swarm_execute_auth`), `backend/app/api/v1/platform.py` (`POST /platform/swarm/runs`, `POST /platform/swarm/runs/{run_id}/cancel`)  
**Regression Suite:** `backend/tests/unit/test_wp05a_swarm_remediation.py`, `backend/tests/security/test_route_inventory_default_deny.py`

## 1. Root Cause Corrected
In WP-05, both `plan_and_execute_swarm_run()` and `cancel_swarm_run()` checked only `Permission.PROJECT_READ`, permitting read-only `viewer` and `auditor` accounts to launch and cancel Swarm runs (`HTTP 200` in WP-05R).

## 2. Centralized RBAC Enforcement
- Added `_require_swarm_execute_auth()` in `backend/app/swarm/intelligence.py`, invoked on both `plan_and_execute_swarm_run()` and `cancel_swarm_run()`.
- Enforces two checks via the centralized authorization engine (`app/authorization/engine.py`):
  1. `require_authorized(..., Permission.PROJECT_READ, not_found_on_deny=True)` — validates active user, active non-revoked session, and tenant/project membership (denying cross-tenant principals with `404`).
  2. `_effective_human_permissions(..., perm=Permission.ASSESSMENT_EXECUTE)` — grants only roles with `Permission.ASSESSMENT_EXECUTE` in `ROLE_PERMISSION_CATALOG` (`org_owner`, `security_engineer`) and denies `viewer`, `auditor`, `developer`, and non-human principals (`ToolPermissionDeniedError` -> `HTTP 403`).
- Enforced at both the HTTP API boundary (`backend/app/api/v1/platform.py`) and the direct service boundary (`backend/app/swarm/intelligence.py`), while preserving `Permission.EVIDENCE_READ` for `GET /platform/swarm/runs` and `GET /platform/swarm/runs/{run_id}`.

## 3. Verification Evidence
- **Preserved `wp05r_independent_verify.py` (`blocker02_viewer_can_start_cancel`):**
  - `viewer_start_run_status: 403` (was `200` in WP-05)
- **Tracked Test (`test_wp05r_blocker02_repro_viewer_and_auditor_denied_start_and_cancel_api_and_service`):**
  - `viewer` & `auditor` denied on direct service `plan_and_execute_swarm_run()` (`SWARM_EXECUTE_PERMISSION_DENIED`)
  - `viewer` & `auditor` denied on `POST /api/v1/platform/swarm/runs` (`403`), zero persisted runs created
  - Cross-tenant principal denied (`404`)
  - `org_owner` permitted (`200`) on start and cancel
  - `viewer` denied on direct service `cancel_swarm_run()` and `POST /api/v1/platform/swarm/runs/{run_id}/cancel` (`403`)
- **Route Inventory Default-Deny (`test_route_inventory_default_deny.py`):** Unauthenticated and missing-CSRF requests denied across all mutating routes.
