# Phase 02.4 Regression & Verification Results

**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `2cd9b6340fd6a276857c80531f137049e11b2148`  
**Migration Head:** `013_authorization_foundation`  
**Candidate SHA-256:** `fcefc53ed81c3967fd6b53edcaa991a9659f1f33ba761f8d6746b87b149d1bba`  
**Verification Date:** `2026-12-06`

---

## 1. Targeted Security, Authorization & Migration Suite (SQLite + Disposable PostgreSQL 16)

- **Command:** `..\.venv\Scripts\python.exe -m pytest tests\integration\test_rbac_authorization.py tests\integration\test_session_lifecycle.py tests\integration\test_oidc_authentication.py tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
- **Database Engines:** SQLite + disposable `postgres:16-alpine` container (`SECURESCAN_PHASE024_DISPOSABLE_POSTGRES`, `SECURESCAN_PHASE015_DISPOSABLE_POSTGRES`, `SECURESCAN_PHASE015_SCOPE_POSTGRES` on port `55437` via `postgresql+psycopg2://`)
- **Result:** **32 passed, 0 failed, 25 warnings in 30.68s** (`test_rbac_authorization.py`: 8/8 passed, `test_session_lifecycle.py`: 10/10 passed, `test_oidc_authentication.py`: 5/5 passed, `test_platform_foundation.py`: 5/5 passed, `test_migrations.py`: 4/4 passed).

---

## 2. Complete Safe Backend Baseline Suite

- **Command:** `.\.venv\Scripts\python.exe backend\tests\run_baseline_review.py "...\scratch\phase02_4_baseline_review.json"` (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`)
- **Result:** **388 collected: 366 passed, 22 skipped (controlled deferrals preserved), 0 failed, 25 warnings in 264.08s** (exit code `0`).
- **Execution Capabilities (`execution_capabilities()`):**
  - `static`: `UNAVAILABLE`
  - `dynamic`: `UNAVAILABLE`
  - `runtime_database`: `UNAVAILABLE`

---

## 3. Environment & Code Hygiene Checks

- `pip check`: `No broken requirements found.` (exit `0`)
- `alembic heads`: `013_authorization_foundation (head)` (exit `0`)
- `ast.parse` across all `.py` files in `backend/`: `AST_PARSE_OK` (exit `0`)
- `git diff --check`: exit `0`
- Untracked `.py` trailing-whitespace and EOF-newline check: `UNTRACKED_HYGIENE_OK` (exit `0`)
- Cold CLI check (`python -m app.cli.ci_gate --help`): exit `0`
- Staging index (`git diff --cached --name-only`): empty (no staged or committed changes)
