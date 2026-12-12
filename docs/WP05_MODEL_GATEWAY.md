# WP-05 — Shared Model Provider Gateway & Routing Governance

**Module:** `backend/app/swarm/llm.py`

## 1. Provider Readiness Semantics (Task 03)

`ProviderStatus` strictly separates three independent states:
- `configured`: Server-side provider settings exist.
- `reachable`: Local/approved endpoint responded to a bounded health probe.
- `inference_verified`: A bounded real inference call succeeded and passed schema validation.

An API key or a running Ollama daemon with `0` pulled models **never** establishes `OPERATIONAL_VERIFIED`.

### Live Local Environment Readiness (Observed 2026-12-12)

| Provider | Disposition | Configured | Reachable | Inference Verified | Notes |
|---|---|---|---|---|---|
| `ollama` | **`CONFIGURATION_REQUIRED`** | Yes | Yes (`127.0.0.1:11434`) | No | Local Ollama daemon reachable (`HTTP 200`), `available_models: []` (0 local models pulled; `H-016`) |
| `openai_compatible` | **`CONFIGURATION_REQUIRED`** | No | No | No | Requires server-allowlisted HTTPS endpoint + explicit remote transfer auth |
| `gemini` | **`CONFIGURATION_REQUIRED`** | No | No | No | Requires explicit tenant remote-transfer auth + verified inference |
| `anthropic` | **`CONFIGURATION_REQUIRED`** | No | No | No | Optional remote provider not configured/authorized |
| `openrouter` | **`CONFIGURATION_REQUIRED`** | No | No | No | Optional remote provider not configured/authorized |
| `mock` | **`FIXTURE_VERIFIED`** | Yes | Yes | No | Explicit deterministic test/fixture mode only; never substituted silently |

## 2. Zero Silent Fallback & Error Classification

- `get_configured_llm_backend()` raises `ProviderUnavailableError` when a real provider is configured without a valid allowlisted `base_url` — **never** falls back to `MockModelBackend`.
- `OpenAICompatibleBackend.generate()` disables redirects (`follow_redirects=False`) and environment proxies (`trust_env=False`), enforces `MAX_MODEL_OUTPUT_BYTES = 256 KiB`, and classifies failures into `ProviderErrorClass`:
  `TIMEOUT`, `RATE_LIMITED`, `UNAVAILABLE`, `AUTH_ERROR`, `INVALID_OUTPUT`, `OVERSIZED_OUTPUT`, `UNAPPROVED_DESTINATION`, `CANCELLED`.

## 3. Routing Governance (`ModelRouter` & `RoutingPolicy`, Task 04)

- `local_only_mode = True` by default.
- `allow_silent_local_to_cloud_fallback: Literal[False] = False`.
- `allow_silent_mock_fallback: Literal[False] = False`.
- Remote providers require `local_only_mode=False`, `privacy_classification="remote_approved"`, `remote_transfer_authorized=True`, and an allowlisted HTTPS host in `ApprovedProviderPolicy.allowed_external_hosts`.
- Loopback/private SSRF targets outside `allowed_local_hosts` (e.g., `169.254.169.254`) are rejected with `UNAPPROVED_PROVIDER`.
