# Phase 02.1 Migration Verification

**Target Revision:** `010_platform_foundation`  
**Down Revision:** `009_sbom_component_scope`  
**Migration File:** `backend/migrations/versions/010_platform_foundation.py`  
**Alembic Head Check:** `010_platform_foundation (head)` (single head, exit `0`)

---

## 1. Verified Engines & Commands

1. **SQLite (disposable local DBs):**
   - Command: `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; ..\.venv\Scripts\python.exe -m pytest tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
   - Result: `9 passed in 3.54s` (exit `0`).
2. **PostgreSQL 16 (`postgres:16-alpine`, disposable container `securescan-phase021-pg` on port `55432`):**
   - Command: `$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; $env:SECURESCAN_PHASE021_DISPOSABLE_POSTGRES='postgresql://securescan:securescan@127.0.0.1:55432/securescan_p021'; $env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES='postgresql://securescan:securescan@127.0.0.1:55432/securescan_p015_mig'; $env:SECURESCAN_PHASE015_SCOPE_POSTGRES='postgresql://securescan:securescan@127.0.0.1:55432/securescan_p015_scope'; ..\.venv\Scripts\python.exe -m pytest tests\unit\test_platform_foundation.py tests\unit\test_migrations.py -v`
   - Result: `9 passed in 11.02s` (exit `0`).
   - Direct PostgreSQL 16 composite FK check (`ProjectMembershipModel` cross-org user rejection): `PG_COMPOSITE_FK_VERIFIED` (exit `0`).

---

## 2. Verified Migration Properties

- **009 -> 010 Upgrade:** Adds `users`, `external_identities`, `organizations`, `organization_memberships`, `projects`, `project_memberships`.
- **Fresh `base -> 010` Upgrade:** Matches `Base.metadata.tables` column-for-column on both SQLite and PostgreSQL 16.
- **Historical Data Preservation:** Seeded `repositories`, `repository_access`, `targets`, `audits`, and `sbom_components` (`scope='prod', depth=1`) rows remain intact; foundation tables remain empty (zero arbitrary backfills).
- **Evidence Index & FK Preservation:** `ix_evidence_finding_id`, `ix_evidence_control_result_id`, `audits.target_id -> targets.id (SET NULL)`, and `repository_access` remain intact.
- **Safe Downgrade:** `010 -> 009` succeeds cleanly when the 6 foundation tables are empty.
- **Unsafe Downgrade Rejection:** `010 -> 009` raises `RuntimeError("Downgrade would discard populated platform foundation records in 'users'")` and rolls back atomically (acquiring `ACCESS EXCLUSIVE` locks on PostgreSQL) when populated rows exist.
