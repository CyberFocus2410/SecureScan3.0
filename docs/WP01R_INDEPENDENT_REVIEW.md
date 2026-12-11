# SecureScan 3.0 — WP-01R Independent Execution Infrastructure & Production Readiness Review

**Disposition:** `WP01_BLOCKED`  
**External Public Deployment:** `CONFIGURATION_REQUIRED` (`HANDOFF.md` `H-013`)  
**Branch Reviewed:** `wo/wp01-execution-infra`  
**Full Candidate Commit SHA:** `3f4f50ad24b43e89d9f4c70a1177bcfb173edbff` (`3f4f50a`)  
**Full Parent Commit SHA:** `d2b439180414886b22b7a62fdf34538ee76fcfb9` (`d2b4391`)  
**Review Date:** 2026-12-11  
**Policy:** Read-only code inspection and controlled local probes/test runs; zero modifications made to application source files.

---

## 1. Executive Verdict

While WP-01 introduced substantive improvements—including separated `SECURESCAN_PROCESS_ROLE` gating, production config validation (`validate_production_settings`), tenant-scoped storage path enforcement (`storage_paths.py`), Redis heartbeat beacons, and SQLite/PostgreSQL 16 migration parity—independent runtime verification **blocked** acceptance (`WP01_BLOCKED`) due to **three concrete defects** across sandbox verification inside Compose (`Task 03`), SSRF redirect/network policy enforcement (`Task 04`), and per-job container cancellation & crash recovery (`Task 05`).

Regression baselines themselves passed (`946 passed, 22 controlled deferrals, 0 failed, 0 warnings` out of `968` total; `0` suppressed warnings in `pyproject.toml`), and Tasks 01, 02, 06, 07, 08, and 10 passed with minor nonblocking maintenance notes.

---

## 2. Actual Candidate Inventory (`3f4f50ad24b43e89d9f4c70a1177bcfb173edbff`)

- `git show --stat --format=fuller 3f4f50a`: **40 files changed, 2468 insertions(+), 56 deletions(-)**.
- Clean candidate tree verified prior to review (`git status --porcelain` empty).
- Candidate manifest check (`docs/WP01_CANDIDATE_MANIFEST.md`): `39` SHA-256 rows present; **`38/39` matched**, **`1` mismatch** (`WP01_EXECUTION_CHECKLIST.md`: recorded `bdb423ea209cc64fbd3278fe95fc5abac4231c90eabd7f6a4386db8498a0d321`, actual `337a25cc0d5f2388863f55dc280137e32078517541728e7823e5cda45738f662`; `WP01_CANDIDATE_MANIFEST.md` itself is omitted as self-file).

---

## 3. Concrete Blocking Findings (Consolidated Remediation Report)

### Blocker #1 — Compose Worker Advertises Verified Bubblewrap Isolation While `bwrap` Namespace Execution Fails at Runtime (Tasks 02, 03)
- **Source Locations:**
  - `backend/app/sandbox/bubblewrap.py:41-47` (`BubblewrapSandbox.is_available()`)
  - `compose.yaml` (`worker` service: `SANDBOX_BACKEND: bubblewrap`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`)
  - `infrastructure/compose.yaml` (`worker` service)
  - `infrastructure/docker/static-worker.Dockerfile:10,45` & `infrastructure/docker/worker.Dockerfile:7,39` (`USER securescan`)
- **Controlled Reproduction:**
  ```bash
  docker run --rm --cap-drop=ALL --security-opt=no-new-privileges:true --user=1000:1000 \
    securescan-012b-static:local sh -c \
    'bwrap --version; echo VER_EXIT=$?; bwrap --unshare-net --unshare-pid --unshare-ipc --unshare-uts --die-with-parent --new-session --ro-bind / / --tmpfs /tmp --proc /proc --dev /dev /bin/true; echo BWRAP_EXIT=$?'
  ```
- **Observed Behavior:**
  - `bwrap --version` prints `bubblewrap 0.8.0` and exits `VER_EXIT=0` -> `BubblewrapSandbox.is_available()` returns `True`, causing `WorkerSupervisor.publish_heartbeat()` to publish `isolation_verified: True, sandbox_backend: "bubblewrap"`.
  - Actual sandbox command immediately fails with **`BWRAP_EXIT=1`**: `bwrap: No permissions to create new namespace, likely because the kernel does not allow non-privileged user namespaces.`
- **Required Correction:**
  1. `BubblewrapSandbox.is_available()` must test actual namespace creation (`bwrap --unshare-net --unshare-pid --ro-bind / / --tmpfs /tmp --proc /proc --dev /dev /bin/true`) rather than `--version`.
  2. Update `compose.yaml` / `infrastructure/compose.yaml` worker configuration to use a functionally verified isolated runtime (for example, bare-metal/VM systemd Bubblewrap worker or a dedicated Docker-sandboxed worker topology with explicit isolation boundary checks) so Compose `worker` never falsely advertises readiness when sandboxing fails.

### Blocker #2 — Unvalidated HTTP Redirect Following (SSRF Bypass) & Static SCA Scanners Using Raw `--network=bridge` (Task 04)
- **Source Locations:**
  - `backend/app/dast/crawler.py:113-137` (`httpx.Client(timeout=self.timeout, follow_redirects=True, ...)`)
  - `backend/app/scanners/database_runtime.py:161` (`httpx.Client(timeout=3.0, follow_redirects=True)`) and line `206` (`httpx.Client(timeout=3.0)`)
  - `backend/app/dast/pipeline.py:176` (`httpx.Client(timeout=3.0)` for external scripts without `is_safe_url`/`follow_redirects=False`/`trust_env=False`)
  - `backend/app/scanners/runner.py:203-204` (`if allow_network: merged_limits["network"] = "bridge"`)
  - Static SCA adapters passing `allow_network=True`: `backend/app/scanners/osv.py:92`; `backend/app/scanners/extended_tools.py:510` (`TrivyAdapter`), `630` (`GrypeAdapter`), `1042` (`PipAuditAdapter`); `backend/app/scanners/wave1_tools.py:1201, 1275, 1346, 1397, 1540, 2027` (`NpmAudit`, `YarnAudit`, `CargoAudit`, `Govulncheck`, `GuardDog`, `SocketCli`).
- **Controlled Reproduction (`task-6367`):**
  - Local HTTP server on `127.0.0.1` returning `302 Found -> Location: http://169.254.169.254/latest/meta-data/`:
    - `ScopedCrawler.crawl()` recorded attempted GET to `http://169.254.169.254/latest/meta-data/` and stored page `('http://169.254.169.254/latest/meta-data/', 200, 'AWS_META_SECRET_REACHED')`.
    - `DatabaseRuntimeScanner._probe_admin_uis()` issued GET across the redirect to `http://169.254.169.254/latest/meta-data/` and produced `6` false-positive admin-UI findings.
  - `execute_sandboxed_command(["trivy", ...], ..., allow_network=TrivyAdapter.allow_network)` constructed `docker run ... --network=bridge`.
- **Required Correction:**
  1. Disable automatic redirects (`follow_redirects=False`, `trust_env=False`) across `dast/crawler.py`, `scanners/database_runtime.py`, and `dast/pipeline.py`, enforcing explicit per-hop `resolve_and_pin_destination()` / `is_safe_url()` + `allowed_hosts` validation.
  2. Enforce `--network=none` by default on static repository scanners (`osv`, `trivy`, `grype`, `pip-audit`, `npm-audit`, `yarn-audit`, `cargo-audit`, `govulncheck`, `guarddog`, `socket`) using offline cached DBs, or fail closed when no controlled egress-proxy/firewall enforcement is verified (never treat bare `--network=bridge` as sufficient egress isolation).

### Blocker #3 — Cancellation Cannot Terminate Scanner Containers (Missing `securescan.job_id`), Orphan Cleanup Kills Peer Workers' Active Containers, and Crashed `SCANNING` Audits Stall Permanently (Task 05)
- **Source Locations:**
  - `backend/app/workers/audit_worker.py:185-205` (`_cleanup_job_containers(audit_id)` filtering `label=securescan.job_id={audit_id}`) vs `audit_worker.py:458` & `backend/app/scanners/runner.py:179-213` (missing `job_id` propagation to container `limits_override`)
  - `backend/app/workers/supervisor.py:92` & `backend/app/sandbox/docker.py:178-184` (`cleanup_orphaned_containers()` deletes all `securescan.managed=true` containers unconditionally)
  - `backend/app/workers/audit_worker.py:284` (`AuditModel` claim requires `status="QUEUED"`) vs `backend/app/execution/leases.py:118` (`reap_stale_leases()` resets only SQLite `execution_jobs.state="QUEUED"`).
- **Controlled Reproduction (`task-6367`):**
  1. `execute_scan_pipeline("audit-t5-label")` launched `12` sandboxed scanner invocations with **`0` having `securescan.job_id`** (`CONTAINER INVOCATIONS HAVING securescan.job_id: []`).
  2. `WorkerSupervisor(worker_id="worker-2-restarting").reconcile_startup()` deleted active peer container `['securescan-job-worker1-active']`.
  3. Re-delivering `execute_scan_pipeline("audit-t5-stuck")` for a simulated crashed audit stuck in `status="SCANNING"` left `STUCK SCANNING AUDIT AFTER REDELIVERY STATUS: SCANNING`.
- **Required Correction:**
  1. Pass `audit_id` (e.g., via `contextvar` or scanner context into `execute_sandboxed_command`) so every launched container gets `--label securescan.job_id=<audit_id>`, enabling `_cleanup_job_containers(audit_id)` to kill active scan containers immediately upon cancellation/failure.
  2. Tag containers with `securescan.worker_id` and reap only containers owned by the restarting `worker_id` or expired `securescan.job_id` leases (never active containers of healthy peer workers).
  3. Reconcile `AuditModel` status (`IMPORTING`/`SCANNING`/`NORMALIZING` -> `QUEUED` if retries remain, or `FAILED` if retries exhausted) during `reap_stale_leases()` / worker recovery.

---

## 4. Nonblocking Maintenance Debt

1. **`docs/WP01_CANDIDATE_MANIFEST.md:49`:** Stale SHA-256 recorded for `WP01_EXECUTION_CHECKLIST.md` (`bdb423ea...` vs `337a25cc...`).
2. **`backend/app/core/assessment_execution.py:59`:** In `SECURESCAN_PROCESS_ROLE=api`, checking `if local_ok` before `has_verified_isolated_worker()` leaves API reporting `AVAILABLE` after all worker Redis heartbeats expire if Docker Desktop/Engine happens to be reachable locally (`task-6371`: `AFTER_TTL: (False, None) AVAILABLE`), whereas an API host without Docker (`task-6382`) transitions cleanly to `UNAVAILABLE`.
3. **`compose.yaml` / `worker_beacon.py`:** Compose binds Redis on `127.0.0.1:6379` without ACL/`--requirepass`; any process with write access to Redis could write `securescan:worker:heartbeat:*` to spoof API readiness display (though workers independently revalidate local isolation before running any scan).
4. **Host Subprocess Fallbacks & Outbound Calls (`trufflehog.py:207`, `wave4_integrations.py:671,692`, `e18_lighthouse.py:358`, `e19_axe_core.py:334`):** `trufflehog` `_scan_git_history` should include `-c core.hooksPath=/dev/null`; `EpssKevAttackEnricher` should route through `safe_fetch_bytes`; Lighthouse/Axe host fallbacks should require sandboxed execution in production.
5. **`scripts/backup_restore.py` PostgreSQL Client Dependency:** PostgreSQL 16 migrations (`001`–`018`) passed end-to-end (`task-6382`), and SQLite backup/restore passed (`task-6367`); live `pg_dump`/`pg_restore` CLI backup requires running inside a host/container with PostgreSQL client binaries on PATH.

---

## 5. Outstanding External Infrastructure

- **`CONFIGURATION_REQUIRED` (`HANDOFF.md` `H-013`):** External cloud Docker-capable Linux VM / gVisor/microVM host, public DNS, TLS termination, and managed production secrets (`POSTGRES_PASSWORD`, `ADMIN_TOOLS_TOKEN`, `WEBHOOK_SECRET`, Redis auth) remain unprovisioned until operator infrastructure setup and Blocker-01..03 remediation.
