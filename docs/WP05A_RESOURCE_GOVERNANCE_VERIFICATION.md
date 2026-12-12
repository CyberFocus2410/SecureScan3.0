# WP-05A Resource Governance Verification (BLOCKER-03 Remediation)

**Work Package:** WP-05A (Tasks 05–07)  
**Target Module:** `backend/app/swarm/intelligence.py` (`SwarmResourceGovernor`, `TRUSTED_PROVIDER_PRICING_PER_1K`, `plan_and_execute_swarm_run`, `propose_model_driven_plan`)  
**Regression Suite:** `backend/tests/unit/test_wp05a_swarm_remediation.py`, `backend/tests/unit/test_wp05_autonomous_swarm.py`

## 1. Root Cause Corrected
In WP-05, `SwarmResourceGovernor.reserve_tokens(..., measured=False)` accumulated `tokens_estimated` but checked only `input_tokens_measured + in_t <= max_input_tokens`, allowing `10/10` calls of 200 estimated tokens to bypass a `500`-token cap (`wp05r_independent_verify.py`). Additionally, `model_driven` inference reserved tokens post-hoc after `backend.generate()` and never enforced `max_estimated_cost_usd`.

## 2. Atomic Pre-Execution Reservation & Cost Governance
- Added `TRUSTED_PROVIDER_PRICING_PER_1K` mapping known providers (`ollama`, `mock`, `llama_cpp`, `vllm`, `gemini`, `anthropic`, `openai_compatible`, `openrouter`) to trusted `(input_per_1k, output_per_1k)` USD rates; unknown providers fail closed (`PRICING_UNAVAILABLE`).
- Added atomic `reserve_inference(reservation_id, estimated_input_tokens, max_output_tokens, provider)` invoked **before** every `backend.generate()` call (both A01 planning and specialist agent calls).
- Added atomic `reconcile_inference(reservation_id, measured_input_tokens, measured_output_tokens, failed)`:
  - Releases the active reservation slot and records measured usage when returned by the provider.
  - Retains the conservative estimated usage when the provider omits usage metadata or fails (never free execution).
  - Rejects duplicate reconciliation (`DUPLICATE_RECONCILIATION`) and unknown reservation IDs (`UNKNOWN_RESERVATION`).
- Updated `reserve_tokens()` to enforce cumulative `input_tokens_measured + input_tokens_estimated + input_tokens_reserved <= max_input_tokens`, output token caps, and `max_estimated_cost_usd`.

## 3. Verification Evidence
- **Preserved `wp05r_independent_verify.py` (`blocker03_estimated_token_budget_bypass`):**
  - `max_input_tokens_cap: 500`, `estimated_calls_admitted_at_200_each: 2`, `total_tokens_estimated_accumulated: 600`, `budget_enforced: true` (was `10/10` admitted, `budget_enforced: false` in WP-05).
- **Tracked Tests:**
  - `test_wp05r_blocker03_repro_pre_execution_token_budget_enforced_with_missing_usage`
  - `test_governor_pre_execution_reservation_cost_cap_unknown_pricing_and_no_double_reconcile`
  - `test_governor_concurrent_inference_reservations_and_deadline_exhaustion`
  - `test_concurrent_atomic_budget_reservations_and_exhaustion_cancellation`
