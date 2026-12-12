# SecureScan 3.0 — WP-01A Regression Results

**Branch:** `wo/wp01-execution-infra`
**Previous WP-01 Baseline:** `968` collected (`946 passed, 22 controlled deferrals, 0 unexpected failures, 0 warnings`)
**WP-01A Updated Baseline:** `986` collected (**`964 passed, 22 controlled deferrals, 0 failed, 0 warnings`**)

## 1. Executed Test & Verification Matrix

| Suite / Command | Collected / Scope | Result | Warnings | Notes |
|---|---|---|---|---|
| `backend/tests/run_baseline_review.py tmp/wp01a_baseline.json backend/tests -W default` | Full safe backend baseline (`986` items: `968` prior + `18` new WP-01A tests) | **964 passed, 22 skipped (Class B/C deferrals), 0 failed** | **0** | Exit code `0`; all 22 Class B/C deferrals preserved intact. |
| Focused `-W error` security, lifecycle, auth, RBAC, tenant, evidence & OpenAPI suite | `136` tests across `test_wp01a_*`, `test_wp01_*`, `test_phase015_blockers`, `test_phase017_invariants`, `test_sandbox_escape`, `test_execution_denial`, `test_hardening_backup_restore`, `test_rbac_authorization`, `test_tenant_isolation`, `test_session_lifecycle`, `test_evidence_engine`, `test_phase026_openapi_contract` | **136 passed, 0 failed, 0 skipped** | **0 (`-W error`)** | Exit code `0` (`551.30s`). |
| `backend/tests/unit/test_wp01a_security_remediations.py` + `backend/tests/integration/test_wp01a_lifecycle_and_recovery.py` (`-W error`) | `18` new WP-01A unit & integration tests | **18 passed, 0 failed** | **0 (`-W error`)** | Covers Bubblewrap probe, API readiness, SSRF redirects, proxy ignore, static `--network=none`, egress proxy fail-closed, `ExecutionContext` labels across threads, peer-safe cleanup, crashed `IMPORTING`/`SCANNING` recovery, fencing, duplicate delivery, Redis auth config validation. |
| `backend/tests/unit/test_live_dpdp_and_combined_audit.py` (`-W error`) | `2` tests (updated mock seam from direct `httpx.Client` to `safe_fetch_response`) | **2 passed, 0 failed** | **0 (`-W error`)** | Verified live DPDP signal extraction + SSRF refusal intact. |
| Frontend security tests + production TypeScript/Vite build | `cd frontend && npm run test -- --run && npm run build` | **`PHASE026_FRONTEND_SECURITY_TESTS_PASSED` & build succeeded** | **0** | Exit code `0`. |
| Compose validation (`compose.yaml`, `infrastructure/compose.yaml`) | `docker compose -f compose.yaml config -q` & `docker compose -f infrastructure/compose.yaml config -q` | **Both exit `0`** | **0** | Verified syntax, `--requirepass ${REDIS_PASSWORD:?...}`, API socket isolation, no `SYS_ADMIN`. |
| Hygenic diff check | `git diff --check` | **Exit `0`** | **0** | No whitespace/merge-conflict errors. |
