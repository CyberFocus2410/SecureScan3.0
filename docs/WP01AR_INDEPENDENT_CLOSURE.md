# SecureScan 3.0 — WP-01AR Targeted Independent Closure Report

**Disposition:** `WP01_BLOCKED`
**External Public Deployment:** `CONFIGURATION_REQUIRED` (`HANDOFF.md` `H-013`)
**Branch:** `wo/wp01-execution-infra`
**Reviewed Remediation Commit:** `e8103e85a438de5f3de5ed871a3a5539182acceb` (`e8103e8`)
**Preserved Checkpoints:**
- `5e9f1d8593f4fca42bcd7030af75721e536375ea` (`WP-01R` independent review)
- `3f4f50ad24b43e89d9f4c70a1177bcfb173edbff` (`WP-01` implementation)
**Policy:** Read-only review of application source (`0` application source changes made during WP-01AR).

---

## 1. Executive Verdict

WP-01A (`e8103e85a438de5f3de5ed871a3a5539182acceb`) **successfully closed** WP-01R Blocker #1 (Bubblewrap functional probe, Compose fail-closed worker, local Docker worker readiness, API heartbeat dependency with TTL/shutdown invalidation), Blocker #2a (HTTP redirect SSRF across crawler/DAST/DB/DPDP/threat-intel and `--network=none` on all static SCA adapters), Blocker #3 (container `ExecutionContext` labels across threads, peer-safe orphan cleanup, job-scoped container cleanup, crashed `IMPORTING`/`SCANNING` recovery, fencing, duplicate delivery), and all 5 WP-01R production debt items (Redis `--requirepass`, production host CLI refusal, API Docker fallback removal, manifest hash accuracy `51/51`, PG16 backup/restore drill).

However, **one mandatory Task 02 security defect remains open** in `resolve_scanner_network_policy()` / `DockerSandbox.build_container_cmd()` when `SCANNER_NETWORK_POLICY_MODE="egress_proxy"` is enabled: **configuring a proxy URL alone is accepted as valid network isolation**, allowing `--network=bridge` in production (`DIRECT_ROUTE=0` direct TCP socket bypass observed inside live container) and failing at Docker daemon runtime (`exit=125`, `FAILED`) rather than failing closed (`ScannerNetworkPolicyError` -> `NOT_VERIFIED`) when the configured Docker network is not `--internal`.

Accordingly, WP-01AR returns **`WP01_BLOCKED`** (`WP-02` remains NOT started) with only this single unresolved defect.

---

## 2. Unresolved Mandatory Security Defect

### Defect #1 — Egress-Proxy Policy Accepts Proxy URL Alone Without Verifying `--internal` Network Enforcement, Allowing Direct TCP Bypass in Production (`Task 02`)
- **Affected Files:**
  - `backend/app/scanners/runner.py:195-218` (`resolve_scanner_network_policy`)
  - `backend/app/sandbox/docker.py:86-93` (`DockerSandbox.build_container_cmd`)
- **Failure Against Task 02 Requirements:**
  1. `"Configuring a proxy URL alone cannot establish verified network isolation."`
     - `resolve_scanner_network_policy(allow_network=True)` checks only `mode == "egress_proxy"` and `proxy_url.startswith(("http://", "https://"))`. It never checks whether `SCANNER_EGRESS_DOCKER_NETWORK` exists in Docker with `Internal=true` (`docker network inspect --format '{{.Internal}}'`).
  2. `"Direct connections cannot bypass configured egress restrictions."`
     - `DockerSandbox.build_container_cmd()` adds `settings.SCANNER_EGRESS_DOCKER_NETWORK` verbatim into `allowed_networks` even when `ENVIRONMENT=production`, permitting `SCANNER_EGRESS_DOCKER_NETWORK="bridge"` alongside `SCANNER_EGRESS_PROXY_URL`. `HTTP_PROXY`/`HTTPS_PROXY` env vars are advisory and do not block direct sockets.
  3. `"Unavailable network-dependent coverage produces honest NOT_VERIFIED or BLOCKED outcomes."`
     - When `SCANNER_EGRESS_DOCKER_NETWORK="securescan-egress"` (default) does not exist in Docker, `resolve_scanner_network_policy()` approves launch and `docker run --network=securescan-egress` crashes with exit code `125` (`FAILED` / `CLI_EXIT_ERROR`) instead of failing closed as `ScannerNetworkPolicyError` (`NOT_VERIFIED`).
- **Observed Live Reproduction (`task-6917`):**
  - Config: `ENVIRONMENT=production`, `EXECUTION_ENABLED=True`, `SCANNER_NETWORK_POLICY_MODE=egress_proxy`, `SCANNER_EGRESS_PROXY_URL=http://unverified-proxy:3128`:
    - With `SCANNER_EGRESS_DOCKER_NETWORK="bridge"`: `execute_sandboxed_command(..., allow_network=True)` exited `0` (`attack1_bridge_with_proxy_only_rc: 0`) and printed `HTTP_PROXY= http://unverified-proxy:3128` + **`DIRECT_ROUTE= 0`** (direct TCP `socket.connect_ex` succeeded bypassing the proxy).
    - With `SCANNER_EGRESS_DOCKER_NETWORK="securescan-egress"`: container launch failed with daemon error `exit=125` (`docker: Error response from daemon: failed to set up container networking: network securescan-egress not found`).
- **Required Fix:**
  1. Never allow `"bridge"` (or any non-`--internal` network) in `DockerSandbox.build_container_cmd()` for production or `egress_proxy` mode.
  2. In `resolve_scanner_network_policy()`, require runtime verification that `SCANNER_EGRESS_DOCKER_NETWORK` exists and has `Internal == true` (plus reachable configured proxy on the internal/dual-homed boundary) before permitting `allow_network=True` container execution; otherwise raise `ScannerNetworkPolicyError` (`NOT_VERIFIED` / `NETWORK_POLICY_BLOCKED`).
  3. Keep `dynamic` / containerized network scanners explicitly `UNAVAILABLE` / `NOT_VERIFIED` when operational `--internal` egress enforcement is not present (including aligning `execution_capabilities()["dynamic"]` or documented scope limitations).

---

## 3. Independently Verified & Closed Areas

- **Candidate Integrity & Regression Baseline (`Task 00`, `Task 05`):**
  - Verified `wo/wp01-execution-infra` at `e8103e85a438de5f3de5ed871a3a5539182acceb`, preserving `5e9f1d8` and `3f4f50a`.
  - Verified `51/51` `docs/WP01A_CANDIDATE_MANIFEST.md` SHA-256 digests (`0` mismatches).
  - Re-ran focused WP-01A/WP-01/sandbox `-W error` tests (`task-6931`: **51 passed in 91.94s**, `0` warnings) alongside prior WP-01A full baseline (`986` collected: **964 passed, 22 controlled deferrals preserved, 0 failed, 0 warnings**).
- **Sandbox Readiness & Local vs Compose Worker (`Task 01`):**
  - Live container `bwrap` check (`task-6904` / `task-6937`): `bwrap --version` exits `0`, functional `--unshare-net --unshare-pid` probe exits `1` (`No permissions to create new namespace`).
  - Built Compose `worker` (`task-6925`): `WorkerSupervisor().probe_local_isolation()` returned `isolation_verified: false, sandbox_backend: "unavailable"`; `WorkerSupervisor().serve()` with `EXECUTION_ENABLED=true` refused to start (`RuntimeError`). Compose worker capability is accurately **UNAVAILABLE**.
  - Local Docker worker (`task-6904`): benign repository scan (`aud-benign`) ran `61` scanner records with `12/12` Docker containers carrying `--network=none --read-only --cap-drop=ALL`, `securescan.job_id`, `securescan.worker_id`, `securescan.lease_id`, `securescan.attempt`, writing `execution_receipt.json` & `teardown_ledger.jsonl` with `0` leftover containers.
  - Redis heartbeat (`task-6930` / `task-6937`): unauthenticated URL denied, `5s` TTL expiration invalidated API readiness (`AVAILABLE` -> `UNAVAILABLE` after `5.8s`), and `shutdown()` cleared heartbeat immediately.
- **SSRF Redirects & Static Network Denial (`Task 02a`):**
  - Live HTTP redirect probe (`task-6904`): `302 -> http://169.254.169.254/latest/meta-data/` blocked (`metadata_endpoint_hits: []`) across `safe_fetch_response`, `ScopedCrawler` (`0` pages), and `DatabaseRuntimeScanner`; multi-hop validated redirect returned `200 SAFE_HOP_OK`. All static SCA adapters (`osv`, `trivy`, `grype`, `pip-audit`, `npm-audit`, `yarn-audit`, `cargo-audit`, `govulncheck`, `guarddog`, `pinact`, `bundler-audit`) keep `allow_network=False` (`--network=none`).
- **Lifecycle, Multi-Worker Cleanup & Crash Recovery (`Task 03`):**
  - Live two-container cleanup (`task-6937`): active peer container `securescan-wp01a-peer-e2f566` preserved while expired stale container `securescan-wp01a-stale-d15ab6` was removed. Crashed `IMPORTING`/`SCANNING` recovery, bounded retries, cancellation preservation, duplicate delivery refusal, and stale lease fencing all verified (`task-6931`).
- **Production Debt & PG16 Backup/Restore (`Task 04`):**
  - Live `postgres:16.6-alpine` Alembic `001`->`018` + `scripts/backup_restore.py backup` + disposable `pg-dst` restore (`task-6937`) verified `audits=1` and matching SHA-256 evidence/report digests (`12b3f7b69ea6ab7c46b6bb0fc2685cc1ce2a5193d455060e0e4ef30b852ba09a`, `35d17fe5462cd6a27f0cb62b5192d960c6b776702f16c564bc18606ab9861b6f`).
