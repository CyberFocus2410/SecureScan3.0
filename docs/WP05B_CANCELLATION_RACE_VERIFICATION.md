# WP-05B Cancellation Race & Terminal-State Verification (Tasks 03, 04, 06, 07)

**Branch:** `wo/wp05-autonomous-ai-swarm`  
**Preserved Reproduction:** `wp05ar_independent_closure.py` (`task04_concurrent_cancel_overwrite`)  
**Tracked Tests:** `backend/tests/unit/test_wp05b_fencing_and_factual_verification.py`

## 1. Irreversible Terminal Transitions & Atomic Cancellation
- `SwarmFencedPersistence.atomic_cancel_run()` transitions ONLY `status IN ('pending', 'running')` to `'cancelled'` and atomically revokes active `swarm_execution_leases` (`state='revoked'`, `revoked_at=now`) in the same transaction.
- Already-terminal runs (`'completed'` or `'failed'`) cannot be overwritten to `'cancelled'` (`cancelled: False`, `reason: "TERMINAL_STATE_IMMUTABLE"`).
- `SwarmFencedPersistence.fenced_finalize_run()` transitions ONLY `status='running'` with an active unexpired matching lease (`lease_token` + `attempt`) to `'completed'`/`'failed'` and sets `lease.state='released'`.
- On `SwarmLeaseFencingError` after in-flight inference returns, `plan_and_execute_swarm_run()` rolls back uncommitted state, refuses to persist late observations/reports or dispatch follow-up steps, and records legitimate consumed token/cost usage via `fenced_record_cancelled_accounting()` (`WHERE status='cancelled'`) without reopening the cancelled run.

## 2. Independent Reproduction Results (SQLite & PostgreSQL 16)

| Environment | Test / Script | `cancelled_mid_run` | `final_persisted_status` | `lease_state` | `cancelled_state_overwritten_by_completed` |
|---|---|---|---|---|---|
| **SQLite** | Preserved `wp05ar_independent_closure.py` | `true` | **`cancelled`** | `revoked` | **`false`** |
| **SQLite** | `test_cancellation_during_specialist_inference_preserves_cancelled_state_and_accounting` | `true` | **`cancelled`** | `revoked` | **`false`** (resource accounting preserved; `2` provider calls total) |
| **PostgreSQL 16** | Live `postgres:16-alpine` disposable container (`019_swarm_execution_leases`) | `true` | **`cancelled`** | `revoked` | **`false`** (`pg16_fenced: true`) |
