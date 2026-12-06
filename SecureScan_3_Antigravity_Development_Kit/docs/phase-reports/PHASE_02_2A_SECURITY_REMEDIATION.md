# Phase 02.2A — OIDC Network Security and Dependency Remediation Report

**Disposition:** `PHASE_02_2A_READY_FOR_INDEPENDENT_CLOSURE`  
**Branch:** `feature/phase02-platform-foundation`  
**Accepted Phase 02.1 Parent Commit:** `078a406044bd8a1d76c8643ea1d6ded7b9be7e9c`  
**Candidate Manifest:** [PHASE_02_2A_CANDIDATE_MANIFEST.md](../audit/PHASE_02_2A_CANDIDATE_MANIFEST.md) (`16` paths, aggregate SHA-256 `38414e64467d3188aa776db59fcd77ca9bf21a11d31434de3f3ccdbe6fe6eb45`)

---

## 1. Remediated Blockers

1. **Blocker 1 — Canonical IP, DNS Resolution & Connection-Time Destination Security (`backend/app/core/safe_fetch.py`, `backend/app/auth/oidc_config.py`):**
   - Added `_unwrap_ip` (unwrapping `IPv6Address.ipv4_mapped`) and `is_noncanonical_numeric_ip` (rejecting decimal, hex `0x...`, and C-octal `0177...` alternate IPv4 literals) to shared `safe_fetch.py` and reused them in `validate_oidc_endpoint_url` (moving IP classification outside `except ValueError:` so `OidcConfigError` is never swallowed).
   - Added `resolve_and_pin_destination` and `safe_fetch_bytes` to `safe_fetch.py` and routed `fetch_bounded_json` (discovery, JWKS, token exchange) through `safe_fetch_bytes`:
     - Resolves DNS (`socket.getaddrinfo`) and rejects any private/loopback/link-local/metadata IP (including mixed public/private DNS results).
     - Restricts `allow_localhost_loopback` strictly to `localhost`/`127.0.0.1` in `development`/`test` and verifies resolved addresses are loopback-only.
     - Pins the validated IP in `destination = origin.copy_with(host=addresses[0])` while preserving `Host` and TLS `extensions={"sni_hostname": host}`, with `follow_redirects=False` and `trust_env=False`.
2. **Blocker 2 — Authentication & Cryptography Dependencies (`backend/requirements.txt`, `backend/requirements.windows.lock`):**
   - Upgraded and pinned `PyJWT==2.15.1` and `cryptography==51.0.1` (wheel-only, `pip check` exit `0`, `pip-audit` exit `0` with `No known vulnerabilities found`).

---

## 2. Verification Summary

- **Complete Safe Backend Suite:** `348 passed, 22 skipped, 5 warnings in 174.46s` (exit `0`).
- **Targeted SSRF/OIDC/Outbound Tests:** `14 passed` (`test_baseline_integrity.py` + `test_oidc_authentication.py`, exit `0`); `probe_oidc_ssrf.py` blocks all alternate/IPv4-mapped IPs.
- **Invariants:** `INV-01`/`02`/`03`, `FR-04`/`05`, `22` controlled deferrals, `execution_capabilities()` all `UNAVAILABLE`, and `session_issued=False` (pending Phase `02.3`) remain preserved.
