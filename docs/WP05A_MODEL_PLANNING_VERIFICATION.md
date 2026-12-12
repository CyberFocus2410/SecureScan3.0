# WP-05A Model Planning Verification (MAJOR-01 Remediation)

**Work Package:** WP-05A (Tasks 10 & 13–14)  
**Target Modules:** `backend/app/swarm/intelligence.py` (`propose_model_driven_plan`, `plan_and_execute_swarm_run`), `backend/app/api/v1/platform.py`, `frontend/src/pages/Platform/SwarmPage.tsx`  
**Regression Suite:** `backend/tests/unit/test_wp05a_swarm_remediation.py`, `backend/tests/unit/test_wp05_autonomous_swarm.py`

## 1. Root Cause Corrected
In WP-05, even in `model_driven` mode, `plan_and_execute_swarm_run()` always executed the static Python heuristic `build_adaptive_plan()` without invoking the model backend to propose a structured plan or recording whether a plan came from a model or deterministic rules.

## 2. Genuine Model-Proposed Planning & Provenance
- Added `propose_model_driven_plan()` in `backend/app/swarm/intelligence.py`:
  - Atomically pre-reserves input/output tokens and estimated cost via `governor.reserve_inference("a01-plan", ...)` before invoking `backend.generate()`.
  - Parses strict JSON `{"planned_tasks": [...]}` into typed `PlannedAgentStep` items and validates them with `validate_plan_dag()` (enforcing cycle freedom, known agent IDs, DAG depth, and `max_tasks_per_run`).
  - Zero silent fallback to deterministic planning: malformed JSON or schema violations raise `ProviderUnavailableError(INVALID_OUTPUT)` and cyclic/invalid DAGs raise `ValueError("PLAN_CYCLE_DETECTED" / ...)`.
- Recorded explicit `plan_source` (`"model_proposed_validated"` vs `"deterministic_rule"`) and `plan_provenance` on every persisted `SwarmTaskModel` payload, returned by `GET /api/v1/platform/swarm/runs`, and surfaced in `frontend/src/pages/Platform/SwarmPage.tsx`.

## 3. Verification Evidence
- `test_model_proposed_planning_distinct_plans_and_invalid_plan_rejection_without_fallback`:
  - Two distinct model-proposed JSON plans produce two distinct executed DAG task subsets (`plan_source == "model_proposed_validated"`, `A03` absent in Plan A and present in Plan B).
  - Cyclic model-proposed plan is rejected with `ValueError("PLAN_CYCLE_DETECTED")` with zero silent fallback.
- `test_model_driven_http_openai_compatible_end_to_end_without_mock_fallback`:
  - Verifies end-to-end `model_driven` HTTP OpenAI-compatible flow with A01 planning + specialist execution + malformed JSON rejection (`INVALID_OUTPUT`).
