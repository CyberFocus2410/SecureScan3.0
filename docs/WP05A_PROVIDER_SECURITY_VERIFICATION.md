# WP-05A Provider Security Verification (MAJOR-02 Remediation)

**Work Package:** WP-05A (Tasks 11–13)  
**Target Module:** `backend/app/swarm/llm.py` (`_read_bounded_stream`, `OpenAICompatibleBackend.generate`, `RemoteTransferPolicyRecord`, `RemoteTransferConsentStore`, `ModelRouter.route`)  
**Regression Suite:** `backend/tests/unit/test_wp05a_swarm_remediation.py`, `backend/tests/unit/test_wp05_autonomous_swarm.py`

## 1. Root Cause Corrected
In WP-05:
1. `OpenAICompatibleBackend.generate()` buffered the full HTTP response into `resp.content` before checking `MAX_MODEL_OUTPUT_BYTES`, risking memory exhaustion on oversized responses.
2. `RoutingPolicy.remote_transfer_authorized` was a caller-constructible boolean rather than derived from an authoritative server/tenant policy store.

## 2. Streaming Bounded Read & Authoritative Consent Store
- Added `_read_bounded_stream(resp, max_bytes=MAX_MODEL_OUTPUT_BYTES)` and updated `OpenAICompatibleBackend.generate()` to use `client.stream("POST", ...)` with `follow_redirects=False`:
  - Rejects HTTP `301/302/303/307/308` redirects immediately with `ProviderErrorClass.UNAPPROVED_DESTINATION`.
  - Rejects oversized `Content-Length` headers before reading body chunks (`ProviderErrorClass.OVERSIZED_OUTPUT`).
  - Reads incrementally via `resp.iter_bytes(chunk_size=8192)`, aborting as soon as cumulative bytes exceed `MAX_MODEL_OUTPUT_BYTES` (256 KiB).
  - Re-verifies decoded assistant text byte length against `MAX_MODEL_OUTPUT_BYTES`.
- Added `RemoteTransferPolicyRecord` and `RemoteTransferConsentStore` (default-deny server-side consent store with `grant()`, `revoke()`, and `is_authorized()`):
  - `ModelRouter.route()` ignores caller-supplied `RoutingPolicy.remote_transfer_authorized` booleans unless an active, tenant-scoped, provider-matched, endpoint-matched `RemoteTransferPolicyRecord` exists in `consent_store` AND `ApprovedProviderPolicy` allowlists the external provider/host.

## 3. Live Local Provider Status (Honest Reporting)
- Local Ollama (`http://127.0.0.1:11434`): `configured=true`, `reachable=true`, `available_models=[]`, `inference_verified=false`, `disposition="CONFIGURATION_REQUIRED"` (`H-016` preserved; no models downloaded or API keys fabricated).
- Remote providers (`gemini`, `anthropic`, `openai_compatible`, `openrouter`): `CONFIGURATION_REQUIRED` (default-deny).

## 4. Verification Evidence
- `test_streaming_bounded_http_response_oversized_content_length_and_redirect_rejection`: Verifies early `Content-Length` rejection (`OVERSIZED_OUTPUT`) and `302` redirect rejection (`UNAPPROVED_DESTINATION`).
- `test_authoritative_remote_transfer_consent_store_denies_caller_boolean_and_enforces_revocation`: Proves caller boolean alone is denied, explicit server-side `grant()` permits only the matching tenant/provider/endpoint, other tenants stay denied, and `revoke()` immediately re-denies.
