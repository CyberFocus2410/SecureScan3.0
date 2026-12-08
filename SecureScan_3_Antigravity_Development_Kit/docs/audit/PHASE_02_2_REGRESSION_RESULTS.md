# Phase 02.2 Regression Results

**Branch:** `feature/phase02-platform-foundation`  
**Accepted Phase 02.1 Parent Commit:** `078a406044bd8a1d76c8643ea1d6ded7b9be7e9c`  
**Interpreter:** `.venv/Scripts/python.exe` (Python `3.11.9`, `pip check` exit `0`)

---

## 1. Complete Safe Backend Suite (`run_baseline_review.py`)

- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; .\.venv\Scripts\python.exe backend\tests\run_baseline_review.py "<scratch>\phase02_2_baseline_review.json"`
- **Exit Code:** `0`
- **Outcome:** `347 passed, 22 skipped, 5 warnings in 240.34s` (`369` collected = `365` Phase 02.1 baseline + `4` new `test_oidc_authentication.py` tests).
- **Controlled Deferrals:** All `22` controlled deferrals preserved and skipped; zero unexpected failures.

---

## 2. OIDC, Foundation & SQLite / PostgreSQL 16 Migration Suite

- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; $env:SECURESCAN_PHASE021_DISPOSABLE_POSTGRES=...; $env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES=...; $env:SECURESCAN_PHASE015_SCOPE_POSTGRES=...; ..\.venv\Scripts\python.exe -m pytest tests\integration\test_oidc_authentication.py tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
- **Exit Code:** `0` (`13 passed, 5 warnings in 27.22s`)
- **Provider Fixture Disclosure:** OIDC discovery, JWKS, and token exchange were verified using an in-memory standards-compliant provider fixture (`_LocalOidcProviderFixture` via `httpx.MockTransport`) with real `2048`-bit RSA-256 signed JWTs and PKCE `S256` verification; no external paid or hosted Keycloak server was provisioned.

---

## 3. Static, CLI & Environment Hygiene

| Check | Result | Exit Code |
|---|---|---|
| `pip check` | `No broken requirements found.` (`PyJWT==2.10.1`, `cryptography==44.0.0` pinned) | `0` |
| `alembic heads` | `011_oidc_auth_transactions (head)` | `0` |
| `ast.parse` (`backend/`) | `AST_OK=205` | `0` |
| `git diff --check` | Clean | `0` |
| Untracked whitespace & EOF | `WHITESPACE_OK` (`15` paths) | `0` |
| Cold CLI (`app.cli.ci_gate --help`) | Clean startup | `0` |
| `execution_capabilities()` | `{'static': 'UNAVAILABLE', 'dynamic': 'UNAVAILABLE', 'runtime_database': 'UNAVAILABLE'}` | `0` |
