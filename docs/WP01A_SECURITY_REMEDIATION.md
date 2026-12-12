# SecureScan 3.0 — WP-01A Consolidated Security Remediation Report

**Branch:** `wo/wp01-execution-infra`
**Preserved Checkpoints:**
- Reviewed Implementation: `3f4f50ad24b43e89d9f4c70a1177bcfb173edbff` (`3f4f50a`)
- Independent Review Record: `5e9f1d8593f4fca42bcd7030af75721e536375ea` (`5e9f1d8`)

## 1. Resolution of WP-01R Blocking Findings

### Blocker #1 — False Sandbox Readiness (`BubblewrapSandbox` + Worker Compose)
- **Root Cause:** `BubblewrapSandbox.is_available()` checked `bwrap --version` alone, which exits `0` inside unprivileged `cap_drop: ["ALL"]` / `no-new-privileges:true` containers even when kernel/user-namespace creation is denied; additionally Compose/worker images pinned `SANDBOX_BACKEND=bubblewrap`.
- **Fix:**
  - `backend/app/sandbox/bubblewrap.py`: Replaced version-only probing with a bounded functional sandbox probe (`bwrap --unshare-net --unshare-pid --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --chdir / true`). Verified live inside `securescan-012b-static:local`: `bwrap --version` returns `0` (`bubblewrap 0.8.0`) while the functional probe fails (`exit=1`: `bwrap: No permissions to create new namespace...`), causing `is_available()` to return `False` cleanly.
  - `compose.yaml`, `infrastructure/compose.yaml`, `worker.Dockerfile`, `static-worker.Dockerfile`: Switched worker default to `SANDBOX_BACKEND=auto` with zero `CAP_SYS_ADMIN` or privileged flags, keeping Docker/socket access strictly off the `api` container.
  - `backend/app/workers/worker_beacon.py` & `WorkerSupervisor.shutdown()`: Added `clear_worker_heartbeat(worker_id)` so graceful shutdown immediately clears Redis worker readiness.

### Blocker #2 — Outbound HTTP Redirect Bypass & Unrestricted Scanner Bridge Networking
- **Root Cause:** Crawler, DAST pipeline script fetcher, DB runtime probes, `httpx_probe`, `wave2_tools`, and `EpssKevAttackEnricher` opened direct HTTP clients or allowed `follow_redirects=True` without per-hop SSRF/DNS revalidation or `trust_env=False`. Meanwhile `execute_sandboxed_command(..., allow_network=True)` translated any `allow_network=True` into `--network=bridge`, and static SCA tools declared `allow_network=True`.
- **Fix:**
  - `backend/app/core/safe_fetch.py`: Added `safe_fetch_response(..., max_redirects=0, hop_validator=None, return_redirect=False, reject_compressed=True)` with `trust_env=False`, `follow_redirects=False`, DNS destination pinning (`resolve_and_pin_destination`), per-hop `hop_validator`, loop detection, and bounded payload size.
  - `backend/app/dast/crawler.py`, `backend/app/dast/pipeline.py`, `backend/app/scanners/database_runtime.py`, `backend/app/scanners/httpx_probe.py`, `backend/app/scanners/wave2_tools.py`, `backend/app/dast/backend_tester.py`, `backend/app/dpdp/live_site_audit.py`: Migrated all application outbound fetches to `safe_fetch_response` / `_PinnedSafeClient`.
  - `backend/app/scanners/wave4_integrations.py`: Routed `EpssKevAttackEnricher._fetch_epss` / `_fetch_cisa_kev` through `safe_fetch_bytes` pinned to `api.first.org` / `www.cisa.gov` and gated on `settings.THREAT_INTEL_EGRESS_ENABLED` (`False` by default).
  - `backend/app/scanners/runner.py` & `backend/app/core/config.py`: Replaced unrestricted `--network=bridge` with `resolve_scanner_network_policy()`, keeping `--network=none` for static scans and failing closed (`ScannerNetworkPolicyError` -> `NOT_VERIFIED` / `NETWORK_POLICY_BLOCKED` in `_CliScannerBase` and `NucleiAdapter`) unless `SCANNER_NETWORK_POLICY_MODE=egress_proxy` and a valid `SCANNER_EGRESS_PROXY_URL` + `SCANNER_EGRESS_DOCKER_NETWORK` (`securescan-egress`) are configured.
  - `osv.py`, `extended_tools.py` (`TrivyAdapter`, `GrypeAdapter`, `PipAuditAdapter`), `wave1_tools.py` (`NpmAuditAdapter`, `YarnAuditAdapter`, `CargoAuditAdapter`, `GovulncheckAdapter`, `GuardDogAdapter`, `PinactAdapter`), `wave3_sidecars.py` (`BundlerAuditAdapter`): Flipped to `allow_network = False`.

### Blocker #3 — Container Ownership Metadata, Peer-Safe Cleanup & Crashed Assessment Recovery
- **Root Cause:** `execute_scan_pipeline` did not pass `job_id`/`worker_id`/`lease_id`/`attempt` into containers across `ThreadPoolExecutor`, `reconcile_startup()` deleted every `securescan.managed=true` container indiscriminately (killing active peers), duplicate queue delivery swallowed `LeaseConflictError`, fenced workers could overwrite status, and crashed `IMPORTING`/`SCANNING` audits remained orphaned in DB.
- **Fix:**
  - `backend/app/execution/context.py`: Added validated `ExecutionContext` dataclass and ContextVar helpers (`bind_execution_context`, `get_current_execution_context`, `derive_job_execution_context`).
  - `backend/app/execution/leases.py`: Added `attempt` tracking to `JobLease`, `active_lease_map()`, and `reap_stale_leases_detailed()` (correctly marking `cancel_requested` expired leases `CANCELLED` rather than re-queueing).
  - `backend/app/sandbox/docker.py`: Propagates `securescan.job_id`, `securescan.worker_id`, `securescan.lease_id`, `securescan.attempt`; implements `list_managed_containers_with_metadata()`, scoped `cleanup_job_containers()`, and peer/lease-safe `cleanup_orphaned_containers(active_leases=..., own_worker_id=...)`.
  - `backend/app/workers/audit_worker.py` & `supervisor.py`: Copies `ContextVar` across both `ThreadPoolExecutor` pools (`contextvars.copy_context().run`), enforces `_StaleLeaseFencedError` separation + duplicate-lease abort without touching active worker containers, scopes container cleanup to own `(worker_id, lease_id, attempt)`, and implements `recover_abandoned_assessments()` (re-queueing within `max_retries`, marking exhausted audits `FAILED` with `execution_receipt.json`, preserving cancelled audits, and skipping active peer leases).

## 2. Resolution of WP-01R Nonblocking Debt
1. **API Readiness Fallback Removed:** `backend/app/core/assessment_execution.py` no longer falls back to local Docker on `SECURESCAN_PROCESS_ROLE=api` in production; live Redis worker telemetry is required.
2. **Authenticated Production Redis:** `config.py`, `compose.yaml`, `infrastructure/compose.yaml`, `.env.example`, and `render.env.example` enforce `--requirepass ${REDIS_PASSWORD:?...}` and `validate_production_settings()` checks password presence in production.
3. **Production Host Subprocess Restrictions:** `e18_lighthouse.py`, `e19_axe_core.py`, and `trufflehog.py` block unisolated host subprocess fallbacks when `is_production_environment()` is true and pass hardened git flags (`-c core.hooksPath=/dev/null -c core.fsmonitor=false -c diff.external=`).
4. **PostgreSQL 16 Containerized Backup/Restore Fallback:** `scripts/backup_restore.py` uses containerized `postgres:16.6-alpine` `pg_dump`/`pg_restore` when host PostgreSQL binaries are absent, passing credentials solely via `PGPASSWORD` env.
5. **Candidate Manifest Generation:** `docs/WP01A_CANDIDATE_MANIFEST.md` generated programmatically after all edits/tests completed.
