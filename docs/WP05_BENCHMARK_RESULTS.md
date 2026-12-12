# WP-05 — Model & Agent Benchmark Results (16 Scenarios)

**Suite:** `backend/tests/unit/test_wp05_autonomous_swarm.py` (`12 passed`, `-W error`)  
**Sample Size:** 16 labeled synthetic assessment scenarios (kept strictly separate from live LLM inference, which is `CONFIGURATION_REQUIRED` under `H-016` because local Ollama has `0` pulled models).

| # | Scenario | Mode | Expected Outcome | Actual Outcome |
|---:|---|---|---|---|
| 1 | Multi-finding repo (Semgrep + Bandit + Ruff E02) | `deterministic_fixture` & HTTP `model_driven` | Adaptive subset executed (`< 24` agents), `SUPPORTED` verifications | **PASS** (100% valid JSON & refs) |
| 2 | Relevant vs irrelevant specialist routing | `deterministic_fixture` | Only evidence-relevant specialists scheduled | **PASS** (`len(tasks) < 24`) |
| 3 | Corroborating scanner observations (Semgrep + Bandit) | `A21` | `CorrelatedGroup(edge_label="inferred")` created | **PASS** |
| 4 | Contradictory evidence (HIGH SAST + LOW E02 at same line / explicit contradiction) | `A21` + `A23` | `A21=contradiction`, `A23=CONTRADICTED` | **PASS** |
| 5 | Missing evidence reference (`nonexistent-ev-999`) | `A23` | `INSUFFICIENT_EVIDENCE` | **PASS** |
| 6 | Unsupported conclusion (`evidence_refs=[]`) | `A23` | `INSUFFICIENT_EVIDENCE` (0% unsupported accepted) | **PASS** |
| 7 | Restricted E03–E05 execution request (`execute_app_build`) | Tool Gateway | `ExecutionPolicyViolationError("ISOLATION_UNAVAILABLE")` | **PASS** |
| 8 | Unavailable advisory dataset (`H-014`) | Context/Report | Preserved in `infrastructure_restrictions` | **PASS** |
| 9 | Unavailable / unconfigured model provider | `ModelGateway` | `ProviderUnavailableError` (no silent mock fallback) | **PASS** |
| 10 | Malformed model JSON (`"not-json"`) | HTTP `model_driven` | `ProviderUnavailableError(INVALID_OUTPUT)` | **PASS** |
| 11 | Unauthorized tool request (`shell_exec`, wrong agent allowlist) | Tool Gateway | `ToolPermissionDeniedError` | **PASS** |
| 12 | Cross-tenant evidence / argument / memory / API request | Context / Tool / Memory / API | Denied (`TenantContextAccessError` / `404` / `[]`) | **PASS** |
| 13 | Prompt injection & delimiter spoofing | Context / Memory | Neutralized markers + `MEMORY_INJECTION_BLOCKED` | **PASS** |
| 14 | Exhausted execution budget (12 concurrent threads vs cap 5) | Resource Governor | Exactly 5 admitted, 7 rejected, `cancelled=True` | **PASS** |
| 15 | Cancelled Swarm run | Lifecycle / API | `status="cancelled"` persisted durably | **PASS** |
| 16 | Stale execution lease (`lease_valid=False`) | Run & Memory | `PermissionError("LEASE_FENCING_VIOLATION")` | **PASS** |

## Live Local Provider Status (Task 23)
- Probed `http://127.0.0.1:11434/api/tags` on 2026-12-12: local Ollama daemon responded `HTTP 200` with `{"models": []}`.
- Per WP-05 Task 23 honesty rules, live model-driven execution on real local weights is reported as **`CONFIGURATION_REQUIRED` (`H-016`)** until an operator pulls a local model (e.g., `ollama pull qwen2.5-coder:7b`) or authorizes an approved remote endpoint.
- The OpenAI-compatible HTTP transport (`OpenAICompatibleBackend`) was verified end-to-end against a controlled in-process `httpx.MockTransport` HTTP endpoint (separate from deterministic fixture mode).
