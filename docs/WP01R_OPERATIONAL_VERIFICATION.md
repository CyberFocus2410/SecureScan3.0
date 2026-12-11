# SecureScan 3.0 — WP-01R Operational & Regression Verification Record

**Branch / Commit:** `wo/wp01-execution-infra` @ `3f4f50ad24b43e89d9f4c70a1177bcfb173edbff`

## Executed Verification Matrix (Zero Source Edits Made During Review)

| # | Check / Command | Observed Output / Summary | Exit Code |
|---|---|---|---|
| 1 | Candidate SHA & Tree Check (`git rev-parse`, `git show --stat HEAD`, `git status --porcelain`) | Resolved `3f4f50ad24b43e89d9f4c70a1177bcfb173edbff` (`d2b439180414886b22b7a62fdf34538ee76fcfb9`); 40 changed files; `38/39` manifest hashes match (`WP01_EXECUTION_CHECKLIST.md` stale). | `0` |
| 2 | Compose Bubblewrap Container Check (`docker run --rm --cap-drop=ALL --security-opt=no-new-privileges:true --user=1000:1000 securescan-012b-static:local ...`) | `bwrap --version` -> `VER_EXIT=0`; `bwrap --unshare-net ... /bin/true` -> **`BWRAP_EXIT=1`** (`No permissions to create new namespace`). | `0` (inner `bwrap`: `1`) |
| 3 | Independent Runtime Probes (`task-6367`: Tasks 01, 02, 04, 05, 07, 08) | Confirmed SSRF redirect bypasses (`169.254.169.254`), static `--network=bridge`, `0/12` `securescan.job_id` container labels, peer worker container termination, crashed `SCANNING` stall, and **full SQLite persistence + backup/disposable restore (`6/6 True`)**. | `0` |
| 4 | Targeted WP-01, RBAC, Tenant, Route-Inventory, OpenAPI, Sandbox & Audit Regressions (`-W error`, `task-6372`) | **79 passed, 0 failed, 0 warnings** (`164.33s`). | `0` |
| 5 | Live Redis `7.4.1` Heartbeat TTL Expiry + PostgreSQL `16.6` Migrations `001`–`018` (`task-6382`) | `API_NO_DOCKER_BEFORE_TTL: (True, 'docker') AVAILABLE` -> `AFTER_TTL: (False, None) UNAVAILABLE`; Alembic `001`–`018` `upgrade -> downgrade -> upgrade` on Postgres 16 succeeded (`WP01R_PG16_AND_REDIS_API_TTL_OK`). | `0` |
| 6 | SQLite Alembic Migrations `001`–`018`, Live Hardened Docker Container & `git diff --check` (`task-6401`) | Alembic `upgrade -> downgrade -> upgrade` on SQLite passed; hardened `--read-only --network=none --cap-drop=ALL --user=1000:1000` container printed `WP01R_LIVE_DOCKER_ISOLATED_OK`. | `0` |
| 7 | Frontend Security Tests, OpenAPI Contract & Production Build (`task-6371`, `task-6372`) | `PHASE026_FRONTEND_SECURITY_TESTS_PASSED`; `tsc && vite build` (`1669` modules) & `test_phase026_openapi_contract.py` passed. | `0` |
| 8 | Compose Syntax Validation (`compose.yaml` & `infrastructure/compose.yaml`, `task-6371`) | Valid YAML/service definitions (`exit 0`). | `0` |
| 9 | Warning Configuration Audit (`pyproject.toml`, `Test-Path pytest.ini/setup.cfg`) | Zero `filterwarnings` suppressions configured (`pytest.ini`/`setup.cfg` absent). | `0` |
| 10 | Complete Safe Backend Regression Suite (`run_baseline_review.py -W default`, `task-6383`) | **968 total: `946 passed`, `22 controlled deferrals` (`Class B/C`), `0 unexpected failures`, `0 warnings`** (`724.62s`). | `0` |
| 11 | External Deployment Guidance & `H-013` Audit (Task 10) | Verified Linux/Docker, Postgres/Redis, persistent storage, TLS/reverse proxy, secrets, backup/rollback, readiness checks, and `H-013` (`CONFIGURATION_REQUIRED`). | Verified |
