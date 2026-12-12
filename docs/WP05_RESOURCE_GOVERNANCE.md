# WP-05 — Resource Governance & Operational Safety

**Module:** `backend/app/swarm/intelligence.py` (`SwarmBudgetLimits`, `SwarmResourceGovernor`)

## 1. Centrally Enforced Configurable Limits (`SwarmBudgetLimits`)

| Limit | Default | Bounds | Enforcement |
|---|---:|---|---|
| `max_tasks_per_run` | `16` | `1..24` | `validate_plan_dag()` + atomic `reserve_task()` |
| `max_concurrent_tasks` | `4` | `1..8` | `SwarmQuotaManager.acquire_run()` |
| `max_dag_depth` | `6` | `1..12` | `validate_plan_dag()` DFS depth check |
| `max_followup_rounds` | `2` | `0..3` | `InterAgentMessage.round_number` bound |
| `max_tool_calls` | `60` | `1..200` | Atomic `reserve_tool_call()` |
| `max_input_tokens` | `32,000` | `>= 500` | Atomic `reserve_tokens()` |
| `max_output_tokens` | `16,000` | `>= 256` | Atomic `reserve_tokens()` |
| `max_duration_seconds` | `120.0` | `1..600` | Wall-clock check on every reservation |
| `max_retries` | `1` | `0..3` | Agent quota profile |
| `max_estimated_cost_usd` | `0.0` | `>= 0.0` | Local-only default (`$0.00`) |
| `max_stored_output_bytes` | `256 KiB` | `>= 4 KiB` | `MAX_MODEL_OUTPUT_BYTES` enforced before parsing |

## 2. Atomic Concurrency & Measured vs. Estimated Usage
- `SwarmResourceGovernor` uses a `threading.Lock` for atomic reservations.
- Tested under `ThreadPoolExecutor(max_workers=10)` with `12` concurrent callers against `max_tool_calls=5`: exactly `5` admitted, `7` rejected with `QuotaExceededSwarmError`, and `governor.cancelled == True`.
- Tracks `input_tokens_measured` + `output_tokens_measured` separately from `tokens_estimated` (conservative fallback when provider omits usage).
- Agents cannot modify or reset `SwarmBudgetLimits`.
