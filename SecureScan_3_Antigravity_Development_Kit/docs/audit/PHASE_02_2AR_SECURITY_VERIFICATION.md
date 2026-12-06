# Phase 02.2AR — Security Verification Evidence

**Candidate Digest:** `38414e64467d3188aa776db59fcd77ca9bf21a11d31434de3f3ccdbe6fe6eb45` (`16` paths)  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `078a406044bd8a1d76c8643ea1d6ded7b9be7e9c`

---

## 1. Original SSRF Probe (`probe_oidc_ssrf.py`)

- **Command:** `..\.venv\Scripts\python.exe "<scratch>\probe_oidc_ssrf.py"` (exit `0`)
- **Observed Results:**
  - `BLOCKED decimal_ip: jwks_uri URL host '2130706433' uses prohibited non-canonical IP notation.`
  - `BLOCKED hex_ip: jwks_uri URL host '0x7f000001' uses prohibited non-canonical IP notation.`
  - `BLOCKED octal_ip: jwks_uri URL host '0177.0.0.1' uses prohibited non-canonical IP notation.`
  - `BLOCKED ipv4_mapped_v6: jwks_uri URL host IP '::ffff:127.0.0.1' is not permitted.`
  - `BLOCKED ipv4_mapped_meta: jwks_uri URL host IP '::ffff:169.254.169.254' is not permitted.`

---

## 2. Real `httpx` / `httpcore` TCP Transport Pinning & Proxy Bypass Probe (`probe_real_transport_pinning.py`)

- **Command:** `..\.venv\Scripts\python.exe "<scratch>\probe_real_transport_pinning.py"` (exit `0`)
- **Observed Results:**
  - `REAL_TRANSPORT_PINNING_OK {'host_seen': 'localhost:52521', 'ok': True} lookups= ['localhost', '127.0.0.1']` — proves `localhost` was resolved once to `127.0.0.1`, `httpcore` connected directly to `127.0.0.1` with no second hostname DNS lookup, `Host: localhost:52521` was preserved, and `HTTP_PROXY`/`HTTPS_PROXY` (`http://127.0.0.1:1`) were ignored (`trust_env=False`).
  - `PROD_HTTP_LOCALHOST_REJECTED` — production rejects HTTP localhost even when `allow_insecure_http_localhost=True`.

---

## 3. PyPI Provenance & Advisory Closure (`verify_pypi_provenance.py`, `pip-audit`)

- **`PyJWT==2.15.1`:** `pyjwt-2.15.1-py3-none-any.whl` (`sha256=42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193`)
- **`cryptography==51.0.1`:** `cryptography-51.0.1-cp311-abi3-win_amd64.whl` (`sha256=4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854`)
- **Real Signed JWT Check:** `REAL_JWT_SIGN_VERIFY_OK` (exit `0`).
- **`pip check`:** `No broken requirements found.` (exit `0`).
- **`pip-audit` (`PyJWT==2.15.1`, `cryptography==51.0.1`):** `No known vulnerabilities found` (exit `0`).
