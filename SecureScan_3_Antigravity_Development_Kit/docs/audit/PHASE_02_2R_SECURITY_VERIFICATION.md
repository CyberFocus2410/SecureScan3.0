# Phase 02.2R — Security Verification Evidence

**Candidate Digest:** `2af768e12c15e96aeae95fe04317a8de7f0d6dca19a67d9d658c4fc2a921134b`  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `078a406044bd8a1d76c8643ea1d6ded7b9be7e9c`

---

## 1. Network Trust & SSRF Probe (`probe_oidc_ssrf.py`)

- **Command:** `..\.venv\Scripts\python.exe "<scratch>\probe_oidc_ssrf.py"` (exit `0`)
- **Target:** `app.auth.oidc_config.validate_oidc_endpoint_url(..., environment="production", allow_insecure_http_localhost=False, label="jwks_uri")`
- **Observed Results:**
  - `BYPASS decimal_ip: ALLOWED -> https://2130706433/jwks.json`
  - `BYPASS hex_ip: ALLOWED -> https://0x7f000001/jwks.json`
  - `BYPASS octal_ip: ALLOWED -> https://0177.0.0.1/jwks.json`
  - `BYPASS ipv4_mapped_v6: ALLOWED -> https://[::ffff:127.0.0.1]/jwks.json`
  - `BYPASS ipv4_mapped_meta: ALLOWED -> https://[::ffff:169.254.169.254]/jwks.json`
  - `BYPASS dns_rebind_mock: ALLOWED -> https://rebind.evil.example/jwks.json` (no DNS resolution or connection-time private-IP check in `fetch_bounded_json`)

---

## 2. Dependency Advisory Audit (`pip-audit`)

- **Command:** `..\.venv\Scripts\python.exe -m pip_audit -r "<scratch>\oidc_deps.txt" --no-deps --disable-pip` (exit `1`)
- **Observed Findings (`24` known vulnerabilities across `2` packages):**
  - `PyJWT==2.10.1`: `17` advisories (`PYSEC-2026-120`, `PYSEC-2025-183`, `PYSEC-2026-175`–`179`, `PYSEC-2026-4140`, `4141`, `4144`, `4145`, `4147`, `4148`, `4149`, `4152`, `4183`, `GHSA-pxh4-856f-4h89`), fixes up to `2.15.0`.
  - `cryptography==44.0.0`: `7` advisories (`PYSEC-2026-35`, `1284`, `2141`, `3552`, `3553`, `3554`, `GHSA-537c-gmf6-5ccf`), fixes up to `50.0.0`.
