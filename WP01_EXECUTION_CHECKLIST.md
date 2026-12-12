# WP-01 Execution Checklist & Verified Infrastructure Inventory

**Work Package:** WP-01 — Production Execution Infrastructure and Operational Reliability  
**Base Commit:** `d2b4391` (`wo/c9b642e7-fixpack`)  
**Working Branch:** `wo/wp01-execution-infra`  
**Inventory Verified:** 2026-12-11 (prior to WP-01 edits)

---

## 1. Verified Baseline & Repository Inventory (Task 01)

| Subsystem / Layer | Verified Location(s) | Current Pre-WP01 State & Gaps Found |
|---|---|---|
| **Git State** | Branch `wo/c9b642e7-fixpack`, Commit `d2b4391` (branched cleanly to `wo/wp01-execution-infra`) | `1` commit ahead of prompt-reported `dfb0e79` (included `SECURESCAN_BUILD_AND_STATUS_REPORT.md` + Fix Pack fixes). Working tree clean before WP-01. |
| **Control Plane API** | `backend/app/main.py`, `backend/app/api/v1/*.py` (13 routers) | FastAPI app with CORS, rate limit, security headers, default-deny RBAC/CSRF (`test_route_inventory_default_deny.py`). `render.yaml` & `backend.Dockerfile` exist. |
| **Worker Orchestrator** | `backend/app/workers/audit_worker.py`, `platform_synthesis.py` | Monolithic `execute_scan_pipeline` running concurrent core/extended scanners (`tool_catalog.py`), DAST, DPDP, Swarm synthesis. Previously no dedicated RQ supervisor daemon with heartbeat/reaper wiring. |
| **Queue & Scheduler** | `backend/app/api/v1/audits.py`, `backend/app/execution/{scheduler,leases,quotas,receipts,credentials,runner}.py` | `start_audit` enqueues `execute_import_pipeline` onto RQ (`settings.RQ_QUEUE_NAME`) with `BackgroundTasks` fallback in `development` ONLY; fails `503` in `production` if Redis down. `ExecutionScheduler` / `LeaseManager` / `TeardownLedger` / `TenantQuotaManager` exist in `backend/app/execution/` (tested in `WO-03`), needing live integration with `audit_worker` & supervisor. |
| **Sandbox Backends** | `backend/app/sandbox/{base,docker,bubblewrap,hosted_container,subprocess_dev}.py`, `backend/app/scanners/runner.py` | `DockerSandbox` enforces `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=1000:1000`, `--network=none` default. `HostedContainerSandbox.is_available()` returns `False`; `SubprocessDevSandbox` fails closed in `production`. **Gap:** `render.env.example` & `DEPLOYMENT.md` still advertised `SANDBOX_BACKEND=hosted-container` + `SANDBOX_ALLOW_HOSTED_SUBPROCESS=true`; `assessment_execution.py` checked only `DockerSandbox` on API host rather than worker isolation beacon when API has no Docker socket. |
| **Sandbox & Sidecar Images** | `infrastructure/docker/sandbox-tools.Dockerfile`, `sandbox-wave1-2.Dockerfile`, `sidecar-{iac-image-dast,lang,ai-mobile-cloud,browser,sast-heavy}.Dockerfile`, `scripts/build_sidecars.ps1` | Core `securescan-012b-static:local` + 7 dedicated local sidecar images built locally (`95 LIVE / 10 credential-gated / 0 not implemented` in `tool_catalog.py`). Missing Linux `scripts/build_sidecars.sh` parity & non-root/volume/heartbeat compose hardening. |
| **Capability Gates** | `backend/app/core/assessment_execution.py`, `backend/app/api/v1/health.py`, `backend/app/execution/engine_registry.py` | `execution_capabilities()` gates on `EXECUTION_ENABLED`, `DAST_ENABLED`, `RUNTIME_DB_ENABLED`, plus sandbox availability. **Gap:** Needed explicit rejection of `SANDBOX_ALLOW_HOSTED_SUBPROCESS` / `hosted-container` in `execution_capabilities()` and separated API vs Worker capability verification. |
| **Repository Ingestion** | `backend/app/services/github_import.py`, `backend/app/services/repo_upload.py`, `backend/app/api/v1/repositories.py` | GitHub shallow `--depth=1`, `--no-recurse-submodules`, `core.hooksPath=/dev/null`, no userinfo/redirects, Zip-Slip/symlink/decompression-ratio/byte-cap checks enforced. **Gap:** Upload/worktree storage directories (`uploads/<repo_id>`, `audits/<audit_id>`) were not tenant-prefixed and needed strict `storage_paths.py` tenant containment + cleanup guarantees. |
| **Storage & Persistence** | `backend/migrations/versions/001`–`018`, `backend/app/services/reports.py`, `compose.yaml`, `infrastructure/compose.yaml` | 18 Alembic migrations verified. Compose lacked AOF Redis durability, persistent named volumes for `worktrees`/`evidence`/`reports` shared cleanly between `api` & `worker`, `SECURESCAN_PROCESS_ROLE` split, and worker healthcheck. |
| **Observability** | `backend/app/api/v1/health.py`, `backend/app/api/v1/admin.py`, `backend/app/services/tool_doctor.py`, `backend/app/monitoring/telemetry.py` | `/api/v1/live` and `/api/v1/health` exist; `/api/v1/admin/tools` bearer-protected (`ADMIN_TOOLS_TOKEN`). **Gap:** Needed queue depth, active/stale leases, worker heartbeat status, scanner image availability, failure/cancel metrics, and orphan container reporting on `/api/v1/admin/operations`. |

---

## 2. WP-01 Implementation Checklist (Tasks 01–13)

- [x] **Task 01:** Repository & infrastructure inventory verified; `WP01_EXECUTION_CHECKLIST.md` created.
- [x] **Task 02:** Production execution policy fails closed on missing isolation and forbids `SANDBOX_ALLOW_HOSTED_SUBPROCESS` / `hosted-container`; capability tests pass.
- [x] **Task 03:** Control plane (`api`) & worker plane (`worker` supervisor via RQ) separated cleanly with no Docker socket mounted in `api`.
- [x] **Task 04:** Container hardening verified (`--read-only`, `--cap-drop=ALL`, `--user=1000:1000`, limits, managed labels, orphan reaper, network bounds).
- [x] **Task 05:** Repository & archive ingestion hardened with tenant-scoped storage paths and strict cap/symlink/cleanup guarantees.
- [x] **Task 06:** Execution lifecycle wired across queue admission, `LeaseManager`, `TenantQuotaManager`, `TeardownLedger`, heartbeats, bounded retries, cooperative cancellation, and terminal state guarantees.
- [x] **Task 07:** Durable PostgreSQL, AOF Redis, and tenant-aware evidence/report volumes configured + backup/restore verified.
- [x] **Task 08:** Production configuration validation enforced; deployment `.env` / Render / Compose templates scrubbed of unisolated fallback recommendations.
- [x] **Task 09:** Reproducible Compose deployment topology + `scripts/build_sidecars.sh` + operational scripts validated locally (`CONFIGURATION_REQUIRED` for unprovisioned external cloud VM).
- [x] **Task 10:** Structured operational observability added across `/api/v1/health`, `/api/v1/live`, worker heartbeats, and bearer-protected `/api/v1/admin/operations`.
- [x] **Task 11:** All 18 required WP-01 security & reliability tests added and passing.
- [x] **Task 12:** Full Task 12 verification matrix executed cleanly (`946 passed, 22 controlled deferrals, 0 failed, 0 warnings`; Postgres 16 + SQLite migrations; live Redis beacon; frontend tests/build; Compose config).
- [x] **Task 13:** All 9 WP-01 documentation deliverables written & `autonomy/PROGRESS.md` updated.
