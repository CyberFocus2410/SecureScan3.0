# WP-05A Lease Fencing Verification (BLOCKER-04 Remediation)

**Work Package:** WP-05A (Tasks 08–09)  
**Target Module:** `backend/app/swarm/intelligence.py` (`plan_and_execute_swarm_run`)  
**Regression Suite:** `backend/tests/unit/test_wp05a_swarm_remediation.py`, `backend/tests/unit/test_wp05_autonomous_swarm.py`

## 1. Root Cause Corrected
In WP-05, `plan_and_execute_swarm_run()` accepted only an immutable boolean `lease_valid: bool = True` checked once at entry. A worker whose lease was revoked mid-run continued executing provider calls and committing `agent_task`, `swarm_memory`, `swarm_event`, and terminal `swarm_run` completion records.

## 2. Authoritative Mid-Run Lease Re-Validation
- Extended `plan_and_execute_swarm_run()` with `lease_validator: Callable[[], bool] | None = None` alongside the existing `lease_valid` parameter.
- Introduced `_assert_lease(stage)` checked immediately before:
  1. Initial admission and plan generation (including A01 model planning).
  2. Initial `swarm_run` persistence.
  3. Every specialist step's provider call and tool dispatch.
  4. Every `agent_task`, `swarm_memory`, and `swarm_event` commit.
  5. Final run completion commit.
- On mid-run revocation, `_assert_lease()` rolls back uncommitted state (`db.rollback()`), avoids overwriting any terminal run state, and raises `PermissionError("LEASE_FENCING_VIOLATION: ...")` (mapped to `HTTP 409 Conflict` at the API boundary).

## 3. Verification Evidence
- `test_wp05r_blocker04_repro_mid_run_lease_revocation_discards_late_writes`: Revokes `lease_validator` mid-run after initial checks, verifies `PermissionError("LEASE_FENCING_VIOLATION")` is raised, and confirms zero `swarm_run` rows were falsely marked `completed`.
- `test_end_to_end_swarm_run_idempotency_stale_lease_cancel_and_api_rbac`: Preserves initial `lease_valid=False` rejection, idempotency, and durable cancellation.
