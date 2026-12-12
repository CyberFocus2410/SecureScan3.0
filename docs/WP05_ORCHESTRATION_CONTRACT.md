# WP-05 — Adaptive Orchestration & Run Lifecycle Contract

**Module:** `backend/app/swarm/intelligence.py`

## 1. Adaptive A01 Planning (`build_adaptive_plan`)
- Inspects `PreparedAgentContext` (persisted findings, engines, Atlas nodes, engineering summary).
- Schedules only relevant specialist agents (e.g., `A02` only if Atlas nodes exist, `A05` only if E02/engineering present, `A12`–`A15` only for matching finding categories/engines) followed by `A21 → A22 → A23 → A24`.
- Never blindly activates all 24 agents when domain evidence is absent.

## 2. Deterministic Plan Validation (`validate_plan_dag`)
Before any task executes, `validate_plan_dag()` rejects:
- Empty plans (`PLAN_EMPTY`)
- Task count exceeding `limits.max_tasks_per_run` (`PLAN_TASK_LIMIT_EXCEEDED`)
- Unknown agent IDs outside `A01`–`A24` (`PLAN_UNKNOWN_AGENT`)
- Duplicate node IDs (`PLAN_DUPLICATE_NODE`)
- Dependency cycles (`PLAN_CYCLE_DETECTED`)
- Missing dependency targets (`PLAN_MISSING_DEPENDENCY`)
- DAG depth exceeding `limits.max_dag_depth` (`PLAN_DEPTH_EXCEEDED`)

## 3. Durable Lifecycle, Lease Fencing & Idempotency (`plan_and_execute_swarm_run`)
1. Authorizes `principal` (`Permission.PROJECT_READ`) and verifies `lease_valid=True` (`LEASE_FENCING_VIOLATION` on stale lease).
2. Checks `idempotency_key` against existing `SwarmTaskModel(task_type="swarm_run")` to prevent duplicate side effects.
3. Persists the validated plan (`status="running"`) and calls `db.commit()` **before** any external model inference so no database transaction is held open during slow network calls.
4. Checks durable `run_row.status == "cancelled"` before every step (`cancel_swarm_run()`).
5. Records every executed step (`task_type="agent_task"`), working memory (`task_type="swarm_memory"`), and inter-agent event (`task_type="swarm_event"`).
6. Finalizes `run_row` (`completed`, `failed`, or `cancelled`) with `security_pass_implied: false`.
