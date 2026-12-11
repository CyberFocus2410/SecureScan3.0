# SecureScan 3.0 — Production Execution Architecture (WP-01A Updated)

## 1. Architectural Separation: Control Plane vs. Execution Plane

SecureScan 3.0 enforces a strict process and trust-boundary split between the untrusted public HTTP API and the isolated assessment execution infrastructure:

| Plane | Service / Process | Role Setting | Trust Boundary & Capabilities |
|---|---|---|---|
| **Frontend Edge** | `web` (Nginx / Vercel) | — | Serves compiled Vite SPA/PWA assets and forwards `/api/*` traffic with HSTS/CSP headers. |
| **Control Plane API** | `api` (`uvicorn app.main:app`) | `SECURESCAN_PROCESS_ROLE=api` | Handles auth (OIDC/Session/CSRF), RBAC/tenant isolation (`organization_id`, `project_id`), upload archive ingestion (`extract_zip_safely`), RQ job enqueueing, and read/report retrieval. **Never mounts `/var/run/docker.sock` and never runs untrusted repo scanners.** |
| **Queue & Telemetry Bus** | `redis` (`redis:7.4.1-alpine`, AOF enabled) | — | Stores RQ job queue (`securescan_audits`), ephemeral worker capability beacons (`securescan:worker:heartbeat:*`), and cooperative cancellation signals (`securescan:audit:cancel:*`). |
| **Relational Metadata Store** | `postgres` (`postgres:16.6-alpine`) | — | Durable storage for organizations, projects, repositories, audits, canonical findings, evidence links, SBOM components, DPDP/security controls, and report artifact metadata (Alembic migrations `001`–`018`). |
| **Worker Supervisor** | `worker` (`python -m app.workers.supervisor`) | `SECURESCAN_PROCESS_ROLE=worker` | Runs under `SANDBOX_BACKEND=auto` (or `docker`), reaps expired job leases, recovers crashed `IMPORTING`/`SCANNING` audits within retry bounds, performs peer-safe orphan cleanup (`active_lease_map`), publishes/clears Redis heartbeats (`clear_worker_heartbeat` on shutdown), propagates `ExecutionContext` across worker threads, and enforces lease fencing before terminal persistence. |
| **Sidecar / Sandbox Images** | `securescan-012b-static:local`, `securescan-{iac-heavy,image,dast-heavy,lang,ai,mobile,cloud,dast-browser,sast-heavy,zap}:local` | Inside worker isolation boundary | Disposable `--rm` non-root containers executing tool CLIs over read-only mounted (`/repo:ro`) worktrees with zero host secret mounts. |

## 2. Fail-Closed Capability Model (`backend/app/core/assessment_execution.py`)

- **API control plane (`ENVIRONMENT=production`, `SECURESCAN_PROCESS_ROLE=api`):** `execution_capabilities()` strictly checks `EXECUTION_ENABLED=true`, `SANDBOX_ALLOW_HOSTED_SUBPROCESS=false`, and live Redis worker telemetry (`has_verified_isolated_worker()`), never falling back to local Docker binaries on the API host. If no verified worker heartbeat is active, `/api/v1/health` keeps `control_plane: "READY"` while reporting `assessment_execution.status: "UNAVAILABLE"`, and mutation/audit routes fail closed with HTTP `503`.
- **Worker plane (`SECURESCAN_PROCESS_ROLE=worker` / `all`):** `_worker_execution_capabilities()` passes `require_local_sandbox=True` to verify functional isolation before publishing heartbeats or claiming jobs. Worker shutdown removes the Redis heartbeat immediately (`clear_worker_heartbeat`).
- **Forbidden production fallbacks & network/auth validation:** `validate_production_settings()` enforces `DEBUG=false`, `SANDBOX_ALLOW_HOSTED_SUBPROCESS=false`, `OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=false`, authenticated Redis (`REDIS_PASSWORD` / password in `REDIS_URL`), and valid `SCANNER_NETWORK_POLICY_MODE` (`deny` or `egress_proxy` with `SCANNER_EGRESS_PROXY_URL`). Unisolated host CLI fallbacks (`lighthouse`, `axe-core`, host `trufflehog` git history) refuse execution in production.

## 3. Storage Partitioning & Lifecycle (`backend/app/core/storage_paths.py`)

| Artifact Class | Canonical Tenant Path | Lifecycle & Access Rules |
|---|---|---|
| Uploaded Archives / Folders | `<WORKTREE_STORAGE_DIR>/uploads/org_<org>__proj_<proj>/<repo_id>` | Validated for Zip-Slip, symlinks, FIFOs, file count, decompression ratio, and byte bounds (`repo_upload.py`); traversal outside root raises `ValueError`. |
| Active Scan Worktree | `<WORKTREE_STORAGE_DIR>/audits/org_<org>__proj_<proj>/<audit_id>` | Ephemeral copy created by worker (`symlinks=False`); always purged via `purge_worktree()` inside `execute_scan_pipeline` `finally:`. |
| Receipts & Teardown Ledger | `<EVIDENCE_STORAGE_DIR>/org_<org>__proj_<proj>/<audit_id>/` | Persistent `execution_receipt.json` (inputs/outputs SHA-256 digests, exit state, redacted error note) and append-only hash-chained `teardown_ledger.jsonl`. |
| Report Artifacts | `<REPORTS_STORAGE_DIR>/org_<org>__proj_<proj>/<audit_id>/<report_id>.{json,pdf}` | Served solely through RBAC/tenant-authorized API endpoints (`authorize_audit_access`) with strict `Path.relative_to()` containment and 24-hour expiry checks. No public directory indexing. |
