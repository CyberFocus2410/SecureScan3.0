# Phase 02.5 Regression & Verification Results

**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `eea6636d4e704ebf54b27667c81bf0748215d08d`  
**Migration Head:** `014_resource_tenant_isolation`  
**Candidate SHA-256:** `c82727e450e8239b6ab4285552c326d0897ccd715949bcb47bad0851ba6a5a73`  
**Verification Date:** `2026-12-06`

---

## 1. Complete Safe Backend Suite (`run_baseline_review.py`)

- **Command:** `.\.venv\Scripts\python.exe backend\tests\run_baseline_review.py "...\scratch\phase02_5_baseline_review.json"` (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`)
- **Result:** **395 collected: 373 passed, 22 skipped (all 22 controlled deferrals preserved), 0 failed, 30 warnings in 159.97s** (exit `0`).
- **Warnings (`30` total, unsuppressed):** Same `30` warnings as Phase 02.4A (`1` `BlockingPortal`, `4` `PydanticDeprecatedSince20`, `13` in `test_rbac_authorization.py`, `12` in `test_session_lifecycle.py`). Zero new warnings added in Phase 02.5.

---

## 2. Disposable PostgreSQL 16 Migration & Isolation Run

- **Command:** `..\.venv\Scripts\python.exe -m pytest tests\integration\test_tenant_isolation.py tests\unit\test_migrations.py -v` (with `postgres:16-alpine` on port `55437` via `postgresql+psycopg2://`)
- **Result:** **8 passed, 0 failed** (verified `013 -> 014` upgrade, historical `NULL` preservation, safe downgrade, atomic non-empty downgrade rejection, and full tenant isolation suite).

---

## 3. Hygiene & Capability Checks

- `pip check`: `No broken requirements found.` (exit `0`)
- `alembic heads`: `014_resource_tenant_isolation (head)` (exit `0`)
- `ast.parse` across `backend/`: `AST_PARSE_OK` (exit `0`)
- `git diff --check`: exit `0`; untracked `.py` check: `UNTRACKED_HYGIENE_OK` (exit `0`)
- Cold CLI (`python -m app.cli.ci_gate --help`): exit `0`
- `execution_capabilities()`: `{"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}`
