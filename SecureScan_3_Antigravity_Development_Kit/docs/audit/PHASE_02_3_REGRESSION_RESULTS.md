# Phase 02.3 Regression Results

**Branch:** `feature/phase02-platform-foundation`  
**Accepted Phase 02.2 Parent Commit:** `d6f1642b66bf72cb4888ffe5e6691fdc835b4856`  
**Candidate SHA-256:** `e5a8b2007d9dbf2a9bb91b042bcaaf3392ab8e10f24aad7ce6f77fcc2946d528` (`12` paths)

---

## 1. Complete Safe Backend Suite (`run_baseline_review.py`)

- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; .\.venv\Scripts\python.exe backend\tests\run_baseline_review.py "<scratch>\phase02_3_baseline_review.json"`
- **Exit Code:** `0`
- **Outcome:** `358 passed, 22 skipped, 17 warnings in 256.94s` (`380` collected = `370` Phase 02.2 + `10` new `test_session_lifecycle.py` tests).
- **Controlled Deferrals:** All `22` controlled deferrals preserved and skipped; zero unexpected failures.

---

## 2. Session, OIDC, Foundation & SQLite/PostgreSQL 16 Migration Suite

- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; $env:SECURESCAN_PHASE023_DISPOSABLE_POSTGRES=...; ... ..\.venv\Scripts\python.exe -m pytest tests\integration\test_session_lifecycle.py tests\integration\test_oidc_authentication.py tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
- **Exit Code:** `0` (`24 passed, 17 warnings in 72.46s`)

---

## 3. Static, CLI & Environment Hygiene

| Check | Result | Exit Code |
|---|---|---|
| `pip check` | `No broken requirements found.` | `0` |
| `alembic heads` | `012_authenticated_sessions (head)` | `0` |
| `ast.parse` (`backend/`) | `AST_OK=209` | `0` |
| `git diff --check` | Clean | `0` |
| Untracked whitespace & EOF | `WHITESPACE_OK` (`12` paths) | `0` |
| Cold CLI (`app.cli.ci_gate --help`) | `CLI_OK=0` | `0` |
| `execution_capabilities()` | `{'static': 'UNAVAILABLE', 'dynamic': 'UNAVAILABLE', 'runtime_database': 'UNAVAILABLE'}` | `0` |
