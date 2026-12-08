# Phase 02.4A Regression & Verification Results

**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `2cd9b6340fd6a276857c80531f137049e11b2148`  
**Migration Head:** `013_authorization_foundation`  
**Corrected Candidate SHA-256:** `498b538a4b5792fa91cb33577cb86956390babad3f172978b0bf9e8b116aec22`  
**Verification Date:** `2026-12-06`

---

## 1. Original Preserved Phase 02.4R Probe Re-Run

- **Probe Script:** `phase02_4r_probes.py` (SHA-256 `0e6b67b99e51a5c04868b6e39bfbca0ac8dbc4189d72707c09227539ea197b7a`, unmodified)
- **Result:** Exit `1` at line 62 (`admin_revoke_user_sessions_in_org`) with `MembershipGovernanceError: Cross-user global session revocation is not permitted through organization-scoped authority; revoke organization membership instead.` — confirming the original cross-tenant revocation exploit is blocked.

---

## 2. Targeted Security, Remediation & Migration Suite (SQLite + Disposable PostgreSQL 16)

- **Command:** `..\.venv\Scripts\python.exe -m pytest tests\integration\test_rbac_authorization.py tests\integration\test_session_lifecycle.py tests\integration\test_oidc_authentication.py tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
- **Database Engines:** SQLite + disposable `postgres:16-alpine` (`postgresql+psycopg2://` on port `55437`)
- **Result:** **35 passed, 0 failed, 30 warnings in 31.95s** (exit `0`).
  - `test_rbac_authorization.py`: 11/11 passed (including `test_remediation_cross_tenant_session_revocation_blocked`, `test_remediation_agent_delegation_requires_active_trusted_delegator`, `test_remediation_final_usable_owner_excludes_disabled_suspended_pending`).

---

## 3. Complete Safe Backend Suite

- **Command:** `.\.venv\Scripts\python.exe backend\tests\run_baseline_review.py "...\scratch\phase02_4a_baseline_review.json"` (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`)
- **Result:** **391 collected: 369 passed, 22 skipped (all 22 controlled deferrals preserved), 0 failed, 30 warnings in 193.94s** (exit `0`).
- **Warning Accounting (`30` total):** `1` `anyio.abc.BlockingPortal` (`starlette/testclient.py:40`), `4` `PydanticDeprecatedSince20` (`pydantic/_internal/_config.py:295`), `13` per-request `cookies=` (`test_rbac_authorization.py`), `12` per-request `cookies=` (`test_session_lifecycle.py`). None suppressed.

---

## 4. Hygiene & Capability Checks

- `pip check`: `No broken requirements found.` (exit `0`)
- `alembic heads`: `013_authorization_foundation (head)` (exit `0`)
- `ast.parse` across `backend/`: `AST_PARSE_OK` (exit `0`)
- `git diff --check`: exit `0`; untracked `.py` check: `UNTRACKED_HYGIENE_OK` (exit `0`)
- Cold CLI (`python -m app.cli.ci_gate --help`): exit `0`
- `execution_capabilities()`: `{"static": "UNAVAILABLE", "dynamic": "UNAVAILABLE", "runtime_database": "UNAVAILABLE"}`
