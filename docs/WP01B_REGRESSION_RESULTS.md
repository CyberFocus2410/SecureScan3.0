# SecureScan 3.0 — WP-01B Regression & Live Egress Verification Results

**Branch:** `wo/wp01-execution-infra`
**Previous WP-01A Baseline:** `986` collected (`964 passed, 22 controlled deferrals, 0 failed, 0 warnings`)
**WP-01B Updated Baseline:** `994` collected (**`972 passed, 22 controlled deferrals, 0 failed, 0 warnings`**)

## 1. Test & Verification Summary

| Verification Run | Command / Scope | Observed Outcome | Warnings |
|---|---|---|---|
| **Complete Safe Backend Baseline (`task-7010`)** | `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"; .venv\Scripts\python.exe backend/tests/run_baseline_review.py tmp/wp01b_baseline.json backend/tests -W default` | **`994` collected: `972 passed, 22 skipped` (Class B/C controlled deferrals preserved), `0 failed`, exit `0` (`733.34s`)** | **0** |
| **WP-01B + WP-01A + WP-01 + Sandbox Security (`-W error`, `task-6994`)** | `.venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp01b_egress_policy.py backend/tests/unit/test_wp01a_security_remediations.py backend/tests/integration/test_wp01a_lifecycle_and_recovery.py backend/tests/unit/test_tool_framework.py backend/tests/unit/test_wp01_lifecycle_and_hardening.py backend/tests/integration/test_wp01_production_execution.py backend/tests/security/test_sandbox_escape.py backend/tests/security/test_execution_denial.py backend/tests/unit/test_strix_adapters.py -W error --tb=short -v` | **`67 passed, 0 failed, 0 skipped` (`140.37s`)** (includes all 8 tests in `test_wp01b_egress_policy.py` covering Task 03 items 1–10) | **0 (`-W error`)** |
| **Live `--internal` Docker Egress + Offline Execution (`task-7005`)** | Controlled local Docker harness (`wp01b_live_egress_test.py`) with production role, synthetic HTTP target, dual-homed proxy container, `--internal` net (`Internal=true`), non-internal bridge net, missing net, and offline `gitleaks` | `bridge_rejected: true`, `non_internal_rejected: true`, `missing_net_rejected: true`, `unavailable_proxy_rejected: true`, live container output **`DIRECT_RC=101 PROXY_BODY=WP01B_PROXY_OK`** (`ENETUNREACH` direct TCP bypass blocked; proxy-mediated fetch succeeded), offline **`gitleaks version` `8.21.2` (`rc=0`)** | **0** |
| **Compose Configuration Validation** | `docker compose -f compose.yaml config -q` & `docker compose -f infrastructure/compose.yaml config -q` (with `REDIS_PASSWORD`/`POSTGRES_PASSWORD` set) | **Both exit `0`** | **0** |
