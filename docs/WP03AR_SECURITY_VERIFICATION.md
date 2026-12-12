# SecureScan 3.0 — WP-03AR Security Verification Log

**Candidate:** `f7a9b9c606e89706787783f3c9538c9316ea288b`  
**Execution Date:** 2026-12-11

| Check | Command | Exit Code | Result |
|---|---|---:|---|
| **Git Integrity & Ancestry** | `git rev-parse HEAD; git status --short; git merge-base --is-ancestor d0744336... HEAD; git merge-base --is-ancestor a2b19e84... HEAD` | `0` | `f7a9b9c606e89706787783f3c9538c9316ea288b`, clean working tree, both ancestors verified |
| **Manifest Hashes (`26/26`), MINOR-01 & Preserved WP-03R Reproductions** | `.venv\Scripts\python.exe <scratch>/wp03ar_manifest_and_repro.py` | `0` | `26/26` SHA-256 exact (`0` mismatches); `minor01_base_sha_fixed: true`; `viewer_created_project_in_victim: 0`; `revoked_status: 401`; `race_status: 200`; `cross_audit_findings_total: 0`; `org_project_mismatch_status: 404` |
| **WP-03A Authz, Concurrency, Corroboration, WP-03, Route-Inventory & OpenAPI (`-W error`)** | `.venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp03a_bootstrap_authz_and_concurrency.py backend/tests/unit/test_wp03_workspace_and_evidence.py backend/tests/security/test_route_inventory_default_deny.py backend/tests/integration/test_phase026_openapi_contract.py -W error -q` | `0` | **16 passed, 0 failed, 0 warnings** (`46.25s`) |
| **Disposable PostgreSQL 16 Synchronized Concurrent Bootstrap** | `.venv\Scripts\python.exe <scratch>/wp03a_pg16_concurrency.py` (`postgres:16.6-alpine`, `Barrier(2)`) | `0` | Both threads HTTP `200`, `created=[False, True]`, identical org (`1c315706-...`) & project (`382e7b5a-...`), persisted counts `orgs=1, projects=1, org_memberships=1, proj_memberships=1` (`34s`) |
| **Frontend Cache-Isolation, Subsystem & Security Tests + Multi-User Delayed-Response Browser E2E** | `Set-Location frontend; npm.cmd test; node <scratch>/wp03a_browser_cache_e2e.mjs` | `0` | `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`, `WP03_FRONTEND_SUBSYSTEM_TESTS_PASSED`, `WP03A_FRONTEND_CACHE_ISOLATION_TESTS_PASSED`; browser E2E `betaVisible: true`, `alphaLeakedIntoBeta: false`, `all17PagesRenderedCleanly: true`, `navAfterLogout: 0`, `userALeakedToB: false`, `pageErrors: []` (`1m11s`) |
| **Reused Complete Safe Backend Baseline (matching `f7a9b9c6`)** | Recorded in `docs/WP03A_REGRESSION_RESULTS.md` (`run_baseline_review.py -W default`) | `0` | **1023 collected, 1001 passed, 22 skipped (Class B/C controlled deferrals), 0 failed, 0 warnings** |
