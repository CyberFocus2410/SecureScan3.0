# WP-05B Production Lease Verification (Tasks 01, 02, 05)

**Branch:** `wo/wp05-autonomous-ai-swarm`  
**Target Modules:**
- `backend/app/models/persistence.py` (`SwarmExecutionLeaseModel`)
- `backend/migrations/versions/019_swarm_execution_leases.py`
- `backend/app/swarm/fencing.py` (`SwarmExecutionLeaseHandle`, `SwarmFencedPersistence`, `SwarmLeaseFencingError`, `default_worker_id`)
- `backend/app/swarm/intelligence.py` (`plan_and_execute_swarm_run`, `cancel_swarm_run`)
- `backend/app/api/v1/platform.py` (`POST /api/v1/platform/swarm/runs`)

## 1. Mandatory Authoritative Lease Architecture
- Added `swarm_execution_leases` table (`SwarmExecutionLeaseModel`, Alembic revision `019_swarm_execution_leases`, reversible up/down verified on SQLite and PostgreSQL 16) with:
  - `UNIQUE(run_id)` enforcing exclusive single-owner execution per Swarm run;
  - `FK(run_id) -> swarm_tasks.id ON DELETE CASCADE` and composite `FK(project_id, organization_id) -> projects(id, organization_id)`;
  - `worker_id`, `lease_token` (unique UUID hex), `attempt >= 1`, `state IN ('active', 'revoked', 'released', 'expired')`, `expires_at`, `revoked_at`.
- Removed permissive `lease_valid: bool = True` default bypass from `plan_and_execute_swarm_run()`.
- Every production Swarm run initiated via `POST /api/v1/platform/swarm/runs` or `plan_and_execute_swarm_run()` acquires an authoritative persisted `SwarmExecutionLeaseHandle` before A01 planning or any provider/tool invocation (`require_existing_lease=True, lease_handle=None` fails closed with `SwarmLeaseFencingError`).

## 2. Transactional Fenced Persistence
- Every current-run mutation (`fenced_update_plan`, `fenced_persist_step`, `fenced_finalize_run`) executes inside a short database transaction (never held open during slow LLM inference) that conditionally touches BOTH `swarm_execution_leases` (`WHERE run_id=:id AND lease_token=:tok AND attempt=:att AND state='active' AND expires_at > :now`) AND `swarm_tasks` (`WHERE id=:id AND status='running'`), asserting `rowcount == 1` on both before committing.
- Zero-row updates immediately roll back and raise `SwarmLeaseFencingError`.

## 3. Exclusive Single-Owner Concurrency Verification
- **SQLite (`test_concurrent_exclusive_lease_acquisition_only_one_worker_wins`):** 4 synchronized threads (`threading.Barrier(4)`) competing for `acquire_lease_for_existing_run` -> **exactly `1` winner**.
- **PostgreSQL 16 (`pg16_concurrent_lease_winners`):** 4 synchronized threads against live `postgres:16-alpine` -> **exactly `1` winner**.
- **Distributed Scope Honesty (Task 05):** `SwarmResourceGovernor` uses process-local `threading.Lock`; distributed multi-worker fan-out for a single Swarm run is intentionally unsupported and prevented by `UNIQUE(run_id)` single-owner leases.
