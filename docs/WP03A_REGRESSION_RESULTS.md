# WP-03A Regression & Verification Results

- **Branch:** `wo/wp03-functional-frontend`
- **Execution Date:** 2026-12-11
- **Baseline Delta:** `+8` new tracked WP-03A backend tests (`1015` -> `1023` collected; `993` -> `1001` passed; `22` controlled deferrals preserved; `0` failed; `0` warnings) + new tracked frontend cache-isolation suite (`frontend/tests/wp03a-cache-isolation.test.tsx`).

---

## Executed Verification Commands & Outcomes

| Check | Command | Exit Code | Result |
|---|---|---:|---|
| **Complete Safe Backend Baseline** | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py <scratch>/wp03a_baseline_clean.json backend/tests -W default` | `0` | **1023 collected, 1001 passed, 22 skipped (Class B/C controlled deferrals), 0 failed, 0 warnings** (`955.47s`) |
| **Focused WP-03A / WP-03 / WP-02A / WP-01B / OpenAPI / Route-Inventory (`-W error`)** | `.venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp03a_bootstrap_authz_and_concurrency.py backend/tests/unit/test_wp03_workspace_and_evidence.py backend/tests/security/test_route_inventory_default_deny.py backend/tests/integration/test_phase026_openapi_contract.py backend/tests/unit/test_wp02a_integrity_remediation.py backend/tests/unit/test_wp01b_egress_policy.py -W error -q` | `0` | **32 passed, 0 failed, 0 warnings** (`76.66s`) |
| **Disposable PostgreSQL 16 Synchronized Concurrent Bootstrap** | `.venv\Scripts\python.exe <scratch>/wp03a_pg16_concurrency.py` (`postgres:16.6-alpine`, `Barrier(2)`) | `0` | Both requests HTTP `200`, `created=[False, True]`, identical org/project, DB counts `orgs=1, projects=1, org_memberships=1, proj_memberships=1` (`39s`) |
| **Preserved WP-03R Blocker Reproductions** | `.venv\Scripts\python.exe <scratch>/wp03r_independent_verify.py; <scratch>/wp03r_extended_verify.py` | `0` | `viewer_created_project_in_victim_org: 0`; `bootstrap_race.status: 200`; `cross_audit_findings_total: 0`; `org_project_mismatch_status: 404` |
| **Frontend Security + Subsystem + Cache Tests, TypeScript & Vite Build** | `Set-Location frontend; npm.cmd test; npx.cmd tsc --noEmit; npm.cmd run build` | `0` | `PHASE026_FRONTEND_SECURITY_TESTS_PASSED` + `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED` + `WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`; `tsc --noEmit` (`0` errors); Vite built `1684` modules (`27.22s`) |
| **Multi-User Delayed-Response Browser E2E (Playwright Chromium `1440x900`)** | `Set-Location frontend; node <scratch>/wp03a_browser_cache_e2e.mjs` | `0` | `betaVisible: true`, `alphaLeakedIntoBeta: false`, `all17PagesRenderedCleanly: true`, `navAfterLogout: 0`, `userALeakedToB: false`, `pageErrors: []` (`43s`) |
