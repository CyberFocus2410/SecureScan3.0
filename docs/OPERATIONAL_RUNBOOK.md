# SecureScan 3.0 — Operational Runbook (WP-01A Updated)

## 1. Telemetry & Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/v1/live` | Public | Fast process liveness probe (`{"status": "OK"}`). Does not wait on external services. |
| `GET /api/v1/health` | Public (no secrets) | Reports control-plane readiness (`database`, `redis`, `worker`), `assessment_execution` readiness (`capabilities`, `isolation_backend`), and safe `telemetry` (`process_role`, `queue_depth`, `active_worker_heartbeats`). Returns `503` in production if mandatory DB/Redis/RQ worker dependencies fail. |
| `GET /api/v1/admin/operations` | Bearer `ADMIN_TOOLS_TOKEN` (`401` missing / `403` invalid) | Operator diagnostics: `production_config_violations`, `queue.backlog_depth`, `workers.heartbeats` (per-worker `sandbox_backend`, `isolation_verified`, `active_jobs`, `sandbox_images_available`), `sandbox` readiness (`local_images`, `managed_containers`), and `jobs` counts (`by_status`, `failed_count`, `cancelled_count`, `avg_duration_seconds_24h`, `scheduler_states`). |
| `GET /api/v1/admin/tools` | Bearer `ADMIN_TOOLS_TOKEN` (`403` missing/invalid) | Runs CLI/tool self-diagnostics across core tool categories. |

## 2. Common Failure Modes & Response

1. **`assessment_execution.status == "UNAVAILABLE"` while `control_plane == "READY"`**
   - Check `/api/v1/admin/operations`: verify `workers.count >= 1`, `isolation_verified: true`, and `production_config_violations == []`.
   - Confirm `EXECUTION_ENABLED=true` and `SANDBOX_ALLOW_HOSTED_SUBPROCESS=false` across both `api` and `worker`.
   - Start/restart worker supervisor: `python -m app.workers.supervisor`.
2. **Stuck Jobs, Crashed `IMPORTING`/`SCANNING` Audits, or Orphaned Containers After Worker Crash**
   - `WorkerSupervisor.reconcile_startup()` reaps expired leases (`LeaseManager.reap_stale_leases()`), invokes `recover_abandoned_assessments()` (re-queueing `IMPORTING`/`SCANNING`/`NORMALIZING` audits within `max_retries`, failing exhausted retries with `execution_receipt.json`, and preserving `CANCELLED` audits), and runs peer-safe `cleanup_orphaned_containers(active_leases=..., own_worker_id=...)` so active peer containers are never terminated.
   - Manual cleanup if required: `docker ps -a --filter label=securescan.managed=true` then remove only containers whose `securescan.job_id`/`securescan.lease_id` has no live lease.
3. **Cooperative Cancellation of In-Progress Audit**
   - Queued jobs: `POST /api/v1/audits/{audit_id}/cancel` cancels immediately (`FAILED` / `CANCELLED`).
   - Running jobs: `POST /api/v1/audits/{audit_id}/cancel?cooperative=true` flags `cancel_requested=True` in DB + Redis + `ExecutionScheduler`; worker aborts cleanly between stages, removes tagged job containers, purges the tenant worktree, and leaves status `FAILED` (`current_stage="CANCELLED"`).
4. **High Queue Backlog / Repeated Timeouts**
   - Inspect `queue.backlog_depth` and `jobs.failed_count` via `/api/v1/admin/operations`.
   - Scale additional isolated workers pointing at the same `REDIS_URL`, `DATABASE_URL`, and shared storage volumes, or inspect per-audit `execution_receipt.json` inside `EVIDENCE_STORAGE_DIR/org_<org>__proj_<proj>/<audit_id>/`.
