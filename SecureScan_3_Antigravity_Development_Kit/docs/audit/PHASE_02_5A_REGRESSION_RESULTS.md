# Phase 02.5A Regression & Verification Results

**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `eea6636d4e704ebf54b27667c81bf0748215d08d`  
**Migration Head:** `014_resource_tenant_isolation`  
**Corrected Candidate SHA-256:** `d7721aa40c71bc28af242414b88a57b6bf30ec6613096b518b99730e0dc960a4`  
**Verification Date:** `2026-12-06`

---

## 1. Preserved Phase 02.5R Probe Re-Run (SQLite + Disposable PostgreSQL 16)

- **Probe Script:** `phase02_5r_probes.py` (SHA-256 `71e1d818ecac4d07226b143f1b643bfcb8b611eb57834e199df8dcb7ca04fa48`, unmodified)
- **Result (SQLite & PostgreSQL 16):** Exit `0`, `findings: []`, `passed: ["TASK02_INVALID_COOKIE_NO_DOWNGRADE", "TASK05_PARTIAL_CLAIM_BLOCKED(status=404)", "TASK05_CONCURRENT_TARGET_CLAIM_ATOMIC"]`.

---

## 2. Complete Safe Backend Suite (`run_baseline_review.py`)

- **Command:** `.\.venv\Scripts\python.exe backend\tests\run_baseline_review.py "...\scratch\phase02_5a_baseline_review.json"` (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`)
- **Result:** **396 collected: 374 passed, 22 skipped (all 22 controlled deferrals preserved), 0 failed, 30 warnings in 180.55s** (exit `0`).
- **Warnings (`30` total, unsuppressed):** Same `30` warnings as Phase 02.4A (`1` `BlockingPortal`, `4` `PydanticDeprecatedSince20`, `13` in `test_rbac_authorization.py`, `12` in `test_session_lifecycle.py`).

---

## 3. Targeted Isolation & Hygiene Verification

- `test_tenant_isolation.py` (SQLite + PostgreSQL 16 `013 -> 014`): `5 passed, 0 failed` (exit `0`).
- `pip check` exit `0`, `alembic heads` -> `014_resource_tenant_isolation (head)`, `ast.parse` `AST_PARSE_OK`, `git diff --check` exit `0`, `UNTRACKED_HYGIENE_OK`, cold `app.cli.ci_gate --help` exit `0`, `execution_capabilities()` all `UNAVAILABLE`.
