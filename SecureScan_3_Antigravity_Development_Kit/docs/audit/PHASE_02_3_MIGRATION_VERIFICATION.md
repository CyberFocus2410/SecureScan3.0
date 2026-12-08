# Phase 02.3 Migration Verification

**Target Revision:** `012_authenticated_sessions`  
**Down Revision:** `011_oidc_auth_transactions`  
**Migration File:** `backend/migrations/versions/012_authenticated_sessions.py`  
**Alembic Head:** `012_authenticated_sessions (head)` (single head, exit `0`)

---

## 1. Verified Engines & Commands

- **SQLite + Disposable PostgreSQL 16 (`postgres:16-alpine`, `securescan-phase023-pg` on port `55435`):**
  - Command: `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; $env:SECURESCAN_PHASE023_DISPOSABLE_POSTGRES=...; $env:SECURESCAN_PHASE021_DISPOSABLE_POSTGRES=...; $env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES=...; $env:SECURESCAN_PHASE015_SCOPE_POSTGRES=...; ..\.venv\Scripts\python.exe -m pytest tests\integration\test_session_lifecycle.py tests\integration\test_oidc_authentication.py tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
  - Result: `24 passed in 72.46s` (exit `0`).

---

## 2. Verified Migration Properties

- **011 -> 012 Upgrade:** Creates `authenticated_sessions` (unique `ix_authenticated_sessions_credential_hash`, `user_id` FK `CASCADE`, `idle_expires_at` / `absolute_expires_at` indexes, check constraints) and `session_audit_events` (`session_id` and `user_id` FKs `CASCADE`, event-type check constraint).
- **Schema Parity:** Matches `Base.metadata.tables` on both SQLite and PostgreSQL 16.
- **Safe Downgrade:** `012 -> 011` succeeds when `authenticated_sessions` and `session_audit_events` are empty.
- **Unsafe Downgrade Rejection:** `012 -> 011` raises `RuntimeError("Downgrade would discard populated session security records in 'authenticated_sessions'")` and rolls back atomically (acquiring `ACCESS EXCLUSIVE` locks on PostgreSQL) when populated rows exist.
