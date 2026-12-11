# SecureScan 3.0 — WP-03A Workspace Authorization Verification

**Test Suite:** `backend/tests/unit/test_wp03a_bootstrap_authz_and_concurrency.py` + preserved `wp03r_independent_verify.py` (all passed with `-W error`).

| Scenario | Persisted DB & HTTP Verification | Result |
|---|---|---|
| Viewer in `Victim Corp` (0 projects) calls `POST /bootstrap` | Returns `200` with isolated `created=True` personal org (`org_id != victim_id`); `Victim Corp` still has `0` projects; viewer remains `viewer` with `0` project memberships in `Victim Corp` | PASS |
| Viewer in `Secret Org` (has `Classified Project`, no project membership) calls `POST /bootstrap` | Returns isolated personal workspace; `Classified Project` ID and name are NOT disclosed | PASS |
| Developer with active `ProjectMembershipModel(role_key="developer")` calls `POST /bootstrap` | Returns existing authorized project with `created=False`; org & project roles remain `developer` (zero elevation) | PASS |
| Unrelated attacker pre-squats `slug="personal-<alice.id>"` | Alice receives separate isolated personal org (`org_id != squatted_id`); second call is idempotent (`created=False`); zero membership in squatted org | PASS |
| Disabled user (`status="DISABLED"`) calls `POST /bootstrap` | HTTP `403`, `0` orgs/projects created | PASS |
| Revoked session calls `POST /bootstrap` | HTTP `401`, `0` orgs/projects created | PASS |
| Missing or invalid `X-CSRF-Token` calls `POST /bootstrap` | HTTP `403`, `0` orgs/projects created | PASS |
| Simulated `create_project` failure mid-bootstrap | Nested savepoint rolls back completely: `0` orgs, `0` org memberships, `0` projects, `0` project memberships | PASS |
| Preserved WP-03R BLOCKER-01 reproduction (`wp03r_independent_verify.py`) | `viewer_created_project_in_victim_org: 0`; `revoked_session_status: 401`; `cross_audit_findings_total: 0`; `org_project_mismatch_status: 404` | PASS |
