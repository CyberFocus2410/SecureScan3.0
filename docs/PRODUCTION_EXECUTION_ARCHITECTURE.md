# SecureScan 3.0 — Production Execution Architecture (WP-01)

## 1. Architectural Separation: Control Plane vs. Execution Plane

SecureScan 3.0 enforces a strict process and trust-boundary split between the untrusted public HTTP API and the isolated assessment execution infrastructure:

| Plane | Service / Process | Role Setting | Trust Boundary & Capabilities |
|---|---|---|---|
| **Frontend Edge** | `web` (Nginx / Vercel) | — | Serves compiled Vite SPA/PWA assets and forwards `/api/*` traffic with HSTS/CSP headers. |
| **Control Plane API** | `api` (`uvicorn app.main:app`) | `SECURESCAN_PROCESS_ROLE=api` | Handles auth (OIDC/Session/CSRF), RBAC/tenant isolation (`organization_id`, `project_id`), upload archive ingestion (`extract_zip_safely`), RQ job enqueueing, and read/report retrieval. **Never mounts `/var/run/docker.sock` and never runs untrusted repo scanners.** |
| **Queue & Telemetry Bus** | `redis` (`redis:7.4.1-alpine`, AOF enabled) | — | Stores RQ job queue (`securescan_audits`), ephemeral worker capability beacons (`securescan:worker:heartbeat:*`), and cooperative cancellation signals (`securescan:audit:cancel:*`). |
| **Relational Metadata Store** | `postgres` (`postgres:16.6-alpine`) | — | Durable storage for organizations, projects, repositories, audits, canonical findings, evidence links, SBOM components, DPDP/security controls, and report artifact metadata (Alembic migrations `001`–`018`). |
| **Worker Supervisor** | `worker` (`python -m app.workers.supervisor`) | `SECURESCAN_PROCESS_ROLE=worker` | Reaps expired job leases and orphaned containers on startup, publishes signed/typed Redis isolation heartbeats, consumes RQ jobs, executes hardened containers (`DockerSandbox`) or `BubblewrapSandbox`, writes tenant-scoped `ExecutionReceipt` + `TeardownLedger` records, and purges ephemeral worktrees reliably. |
| **Sidecar / Sandbox Images** | `securescan-012b-static:local`, `securescan-{iac-heavy,image,dast-heavy,lang,ai,mobile,cloud,dast-browser,sast-heavy,zap}:local` | Inside worker isolation boundary | Disposable `--rm` non-root containers executing tool CLIs over read-only mounted (`/repo:ro`) worktrees with zero host secret mounts. |

## 2. Fail-Closed Capability Model (`backend/app/core/assessment_execution.py`)

- **API control plane (`ENVIRONMENT=production`, `SECURESCAN_PROCESS_ROLE=api`):** `execution_capabilities()` checks BOTH `EXECUTION_ENABLED=true`, valid `SANDBOX_BACKEND in {"docker", "bubblewrap", "auto"}`, `SANDBOX_ALLOW_HOSTED_SUBPROCESS=false`, AND `has_verified_isolated_worker()` (at least one live non-expired Redis worker heartbeat reporting `isolation_verified=true` and `sandbox_backend in {"docker", "bubblewrap"}`). If no isolated worker is active, `/api/v1/health` keeps `control_plane: "READY"` while reporting `assessment_execution.status: "UNAVAILABLE"`, and `/api/v1/repositories*` / `/api/v1/audits` fail closed with HTTP `503`.
- **Worker plane (`SECURESCAN_PROCESS_ROLE=worker` / `all`):** `_worker_execution_capabilities()` passes `require_local_sandbox=True` so the worker independently verifies local Docker/Bubblewrap isolation before claiming or running every audit job.
- **Forbidden production fallbacks:** `validate_production_settings()` and `get_sandbox_engine()` explicitly reject `SANDBOX_ALLOW_HOSTED_SUBPROCESS=true`, `SANDBOX_BACKEND=hosted-container`, `SANDBOX_BACKEND=subprocess-dev`, `DEBUG=true`, `OIDC_ALLOW_INSECURE_HTTP_LOCALHOST=true`, or missing `REDIS_URL` with `EXECUTION_ENABLED=true`.

## 3. Storage Partitioning & Lifecycle (`backend/app/core/storage_paths.py`)

| Artifact Class | Canonical Tenant Path | Lifecycle & Access Rules |
|---|---|---|
| Uploaded Archives / Folders | `<WORKTREE_STORAGE_DIR>/uploads/org_<org>__proj_<proj>/<repo_id>` | Validated for Zip-Slip, symlinks, FIFOs, file count, decompression ratio, and byte bounds (`repo_upload.py`); traversal outside root raises `ValueError`. |
| Active Scan Worktree | `<WORKTREE_STORAGE_DIR>/audits/org_<org>__proj_<proj>/<audit_id>` | Ephemeral copy created by worker (`symlinks=False`); always purged via `purge_worktree()` inside `execute_scan_pipeline` `finally:`. |
| Receipts & Teardown Ledger | `<EVIDENCE_STORAGE_DIR>/org_<org>__proj_<proj>/<audit_id>/` | Persistent `execution_receipt.json` (inputs/outputs SHA-256 digests, exit state, redacted error note) and append-only hash-chained `teardown_ledger.jsonl`. |
| Report Artifacts | `<REPORTS_STORAGE_DIR>/org_<org>__proj_<proj>/<audit_id>/<report_id>.{json,pdf}` | Served solely through RBAC/tenant-authorized API endpoints (`authorize_audit_access`) with strict `Path.relative_to()` containment and 24-hour expiry checks. No public directory indexing. |
