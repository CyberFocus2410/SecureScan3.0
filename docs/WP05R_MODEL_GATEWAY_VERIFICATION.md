# WP-05R — Model Gateway Verification Record

**Candidate:** `90af27a8aa911aac065e593a077ad9c027899e23`  
**Disposition:** `WP05_BLOCKED`

## 1. Live Provider Readiness Check (Task 01)
- Independently executed `list_provider_readiness(probe_local=True)`:
  - `ollama`: `CONFIGURATION_REQUIRED` (`configured=true, reachable=true, inference_verified=false, available_models=[]`).
  - `openai_compatible`, `gemini`, `anthropic`, `openrouter`: `CONFIGURATION_REQUIRED`.
  - `mock`: `FIXTURE_VERIFIED` (explicit-only; zero silent fallback on misconfigured real provider).
- Confirmed `follow_redirects=False` and `trust_env=False` on `OpenAICompatibleBackend`, and SSRF/local-only rejection in `ModelRouter`.

## 2. Defect Identified (`MAJOR-02`)
- `OpenAICompatibleBackend.generate()` checks `len(resp.content) > MAX_MODEL_OUTPUT_BYTES` only after loading the full response into memory rather than streaming with an incremental byte cap.
- `RoutingPolicy.remote_transfer_authorized` should be derived from authoritative server/tenant policy rather than caller-supplied flags.
