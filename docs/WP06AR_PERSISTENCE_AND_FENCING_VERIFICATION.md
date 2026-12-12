# WP-06AR Persistence and Transactional Fencing Verification

**Candidate:** `e482301ba629190b9b04c51b54983e7012cc747d`  
**Alembic Head:** `019_swarm_execution_leases` (unchanged)

---

## 1. SQLite Independent Closure Results (`wp06ar_independent_closure.py`, exit `0`)

```json
{
  "v1_count_before": 8,
  "v1_count_after_v2": 8,
  "v1_exact_ids_preserved_after_v2": true,
  "v1_exact_ids_preserved_after_repeat": true,
  "v2_count": 8,
  "historical_rev1_destroyed_by_production_synthesis": false,
  "cross_session_cancel_fenced": true,
  "cancelled_rev_nodes_persisted": 0,
  "omitted_lease_rejected": true
}
```

---

## 2. Live Disposable PostgreSQL 16 Verification (`postgres:16.6-alpine`, exit `0`)

- Full Alembic chain `001_initial_tables -> 019_swarm_execution_leases` applied cleanly on fresh PostgreSQL 16.6.
- Production `materialize_platform_3_0_artifacts()` executed for `pg-rev-1`, `pg-rev-2`, and a cross-session cancelled `pg-rev-cancel`:
```json
{
  "pg16_rev1_before": 4,
  "pg16_rev1_after": 4,
  "pg16_rev2_after": 4,
  "pg16_cancel_fenced": true,
  "pg16_cancelled_nodes": 0
}
```
- Disposable container removed cleanly via `docker rm -f`.

---

## 3. Production Call Chain Verified

- `audit_worker.py:1067-1087` -> constructs `_synthesis_lease_check()` wrapping `_assert_valid_lease_fence(db, audit_id, lease_mgr, sched_job, lease)` and passes `lease_check` + `execution_context` into `materialize_platform_3_0_artifacts()`.
- `platform_synthesis.py:115-167` -> validates live DB `AuditModel` ownership/status and invokes `persist_atlas_with_fence(..., commit=False)`.
- `intelligence.py:545-670` -> rejects `lease_check is None`, enforces pre-write and pre-flush/commit fence checks, and persists immutable `@rev:<revision>` snapshots.
