# Phase 02.1 Regression Results

**Branch:** `feature/phase02-platform-foundation`  
**Accepted Phase 01 Parent Commit:** `9e0989bde418e4577536e1b9b7ca2e88643595d7`  
**Interpreter:** `.venv/Scripts/python.exe` (Python `3.11.9`, `145` locked dependencies)

---

## 1. Full Safe Backend Suite (`run_baseline_review.py`)

- **Command:** `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; .\.venv\Scripts\python.exe backend\tests\run_baseline_review.py "<scratch>\phase02_1_baseline_review.json"`
- **Exit Code:** `0`
- **Outcome:** `343 passed, 22 skipped, 5 warnings in 154.56s` (`365` collected = `360` baseline + `5` new `test_platform_foundation.py` tests).
- **Controlled Deferrals:** All `22` Phase 01 controlled deferrals (`15` classification B + `7` classification C) remain preserved and skipped.
- **Zero Unexpected Failures.**

---

## 2. Stage A & Stage B — Foundation & Migration Suites

- **SQLite (`test_platform_foundation.py` + `test_migrations.py`):**
  - Command: `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; ..\.venv\Scripts\python.exe -m pytest tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
  - Exit Code: `0` (`9 passed in 3.54s`)
- **Disposable PostgreSQL 16 (`postgres:16-alpine`, `securescan-phase021-pg`):**
  - Command: `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; $env:SECURESCAN_PHASE021_DISPOSABLE_POSTGRES=...; $env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES=...; $env:SECURESCAN_PHASE015_SCOPE_POSTGRES=...; ..\.venv\Scripts\python.exe -m pytest tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
  - Exit Code: `0` (`9 passed in 11.02s`)
  - Direct PostgreSQL 16 composite FK enforcement check: `PG_COMPOSITE_FK_VERIFIED` (exit `0`).

---

## 3. Stage E — Static, CLI, and Environment Hygiene

| Check | Command | Exit Code | Result |
|---|---|---|---|
| Dependency integrity | `.\.venv\Scripts\python.exe -m pip check` | `0` | `No broken requirements found.` |
| Alembic single head | `..\.venv\Scripts\python.exe -m alembic heads` | `0` | `010_platform_foundation (head)` |
| Python AST validation | `ast.parse` across all `198` `.py` files in `backend/` | `0` | `AST_OK: 198 files` |
| Tracked whitespace | `git diff --check` | `0` | Clean |
| Untracked whitespace & EOF | Python check across all `9` changed/untracked files | `0` | `WHITESPACE_OK` |
| Cold CLI startup | `..\.venv\Scripts\python.exe -m app.cli.ci_gate --help` | `0` | Help rendered cleanly |
