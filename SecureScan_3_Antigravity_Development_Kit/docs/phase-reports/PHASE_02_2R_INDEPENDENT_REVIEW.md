# Phase 02.2R — Independent Authentication Security Review

**Disposition:** `BLOCKED` (two security blockers identified; no source files modified or packages upgraded during review)  
**Candidate Digest:** `2af768e12c15e96aeae95fe04317a8de7f0d6dca19a67d9d658c4fc2a921134b` (`15` paths, empty staging index)  
**Branch:** `feature/phase02-platform-foundation` (`078a406044bd8a1d76c8643ea1d6ded7b9be7e9c`)

---

## 1. Verified Controls (Passing)

- **Candidate Integrity:** Exact `15`-path match (`2af768e12c15e96aeae95fe04317a8de7f0d6dca19a67d9d658c4fc2a921134b`), `011_oidc_auth_transactions (head)`, `pip check` exit `0`.
- **Signed Token Validation & PKCE/Replay:** `PyJWT` signature verification, `alg=none`/symmetric rejection, `jku`/`x5u`/`jwk` header rejection, `at+jwt` rejection, `nonce` hash enforcement (defending against access-token substitution), atomic SQL `UPDATE` single-use state consumption under concurrency, and strict `(issuer, subject)` identity lookup without email auto-linking or premature session issuance.

---

## 2. Blocking Findings

### Blocker 1 — OIDC URL Validation & Transport Lack DNS/Connection-Time SSRF and Alternate-IP Protections
- **Location:** `backend/app/auth/oidc_config.py` (`validate_oidc_endpoint_url` lines `28-75`, `fetch_bounded_json` lines `142-177`)
- **Reproduction:** Run `probe_oidc_ssrf.py` (see [PHASE_02_2R_SECURITY_VERIFICATION.md](../audit/PHASE_02_2R_SECURITY_VERIFICATION.md)).
- **Observed Behavior:** `validate_oidc_endpoint_url` permits IPv4-mapped IPv6 addresses (`[::ffff:127.0.0.1]`, `[::ffff:169.254.169.254]`) and alternate IPv4 notations (`2130706433`, `0x7f000001`, `0177.0.0.1`), and `fetch_bounded_json` performs no DNS resolution (`socket.getaddrinfo`) or connection-time private-IP verification to block DNS-based SSRF / DNS rebinding.
- **Required Correction:** Unwrap `ip_obj.ipv4_mapped`, reject non-canonical/alternate IP literals, and perform DNS resolution + connection-time private/loopback/link-local IP blocking (allowing `localhost`/`127.0.0.1` only when `allow_insecure_http_localhost=True` in `development`/`test`), reusing or aligning with `app/core/safe_fetch.py`.

### Blocker 2 — Known Vulnerable Auth/Crypto Dependencies (`PyJWT==2.10.1`, `cryptography==44.0.0`)
- **Location:** `backend/requirements.txt`, `backend/requirements.windows.lock`
- **Reproduction:** `..\.venv\Scripts\python.exe -m pip_audit -r "<scratch>\oidc_deps.txt" --no-deps --disable-pip` (exit `1`)
- **Observed Behavior:** `pip-audit` reports `24` known vulnerabilities (`17` in `PyJWT==2.10.1`, fixed up to `2.15.0`; `7` in `cryptography==44.0.0`, fixed up to `50.0.0`).
- **Required Correction:** Upgrade and pin `PyJWT` and `cryptography` to non-vulnerable wheel-only versions compatible with Python `3.11.9` and `cffi==2.1.1`, verify `pip check` and `pip-audit` exit `0`, and regenerate the Phase 02.2 candidate manifest.
