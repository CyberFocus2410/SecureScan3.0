# WP-03A Execution Checklist — Consolidated Workspace Authorization & Frontend Security Remediation

- **Branch:** `wo/wp03-functional-frontend`
- **Reviewed Application:** `803d0577065d51d5e00b95ec6e5c9dfc7e9b6385`
- **Independent Review Checkpoint:** `d0744336fec733f2f59b2adcc41a267fc6e34965` (`WP03_BLOCKED`)
- **Accepted WP-02 Checkpoint:** `a2b19e84db379a57639490bb7ea3f158834a3d30`
- **Final Baseline:** 1023 collected, 1001 passed, 22 controlled deferrals, 0 failed, 0 warnings.
- **Disposition:** `WP03A_READY_FOR_INDEPENDENT_CLOSURE`

## Task Checklist

- [x] **TASK 00 — Establish baseline** (`wo/wp03-functional-frontend` @ `d0744336fec733f2f59b2adcc41a267fc6e34965`; checklist created; WP-03R reproductions preserved)
- [x] **TASK 01 — Correct workspace bootstrap authorization (BLOCKER-01)** (centralized `PROJECT_READ` check via `_find_authorized_project`; isolated personal workspace provisioning via `created_by_user_id` + `org_owner`; slug-collision isolation)
- [x] **TASK 02 — Correct concurrent workspace provisioning (BLOCKER-02)** (atomic `with db.begin_nested():` savepoint + `(FoundationConflictError, IntegrityError)` rollback/re-query verified on SQLite and disposable PostgreSQL 16)
- [x] **TASK 03 — Correct frontend cache security (BLOCKER-03)** (`frontend/src/services/queryKeys.ts`, all 6 query families prefixed with `'tenant'` + `AbortSignal` propagation, `WorkspaceContext` `queryClient.clear()` on logout/unauthenticated/user change)
- [x] **TASK 04 — Correct MINOR-01 & MINOR-02** (`WP03_CANDIDATE_MANIFEST.md` base SHA fixed; `_compute_corroborating_evidence_count` deduplicates across `EvidenceModel` + `raw_data["corroborating_evidence"]`)
- [x] **TASK 05 — Add bootstrap authorization regression tests** (7 individually identifiable authz/rollback/CSRF/slug-collision tests in `test_wp03a_bootstrap_authz_and_concurrency.py`)
- [x] **TASK 06 — Add concurrent bootstrap regression tests** (`threading.Barrier(2)` on SQLite + disposable PostgreSQL 16 `postgres:16.6-alpine`)
- [x] **TASK 07 — Add frontend cache & delayed-response browser regressions** (`frontend/tests/wp03a-cache-isolation.test.tsx` + `wp03a_browser_cache_e2e.mjs`)
- [x] **TASK 08 — Preserve verified frontend functionality** (all 13 subsystem routes + 4 upgraded platform pages verified live)
- [x] **TASK 09 — Execute consolidated verification** (`1023` collected, `1001` passed, `22` deferred, `0` failed, `0` warnings; `32/32 -W error`; PG16 concurrency; FE `test=0 tsc=0 build=0`; Playwright E2E)
- [x] **TASK 10 — Deliverables, ledger updates & local commit**
