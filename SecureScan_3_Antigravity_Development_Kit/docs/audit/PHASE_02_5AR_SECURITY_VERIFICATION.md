# Phase 02.5AR Security Verification Record

**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `eea6636d4e704ebf54b27667c81bf0748215d08d`  
**Candidate SHA-256:** `d7721aa40c71bc28af242414b88a57b6bf30ec6613096b518b99730e0dc960a4`  
**Disposition:** `PHASE_02_5_READY_FOR_CHECKPOINT_APPROVAL`  
**Date:** `2026-12-06`

---

## 1. Preserved Independent Probes (`phase02_5r_probes.py`)

Executed against SQLite and disposable `postgres:16-alpine` (`postgresql+psycopg2://securescan:securescan@127.0.0.1:55437/securescan_probe`, exit `0`):

| Probe | SQLite | PostgreSQL 16 |
|---|---|---|
| `TASK02_INVALID_COOKIE_NO_DOWNGRADE` | `PASS` (`401`) | `PASS` (`401`) |
| `TASK05_PARTIAL_CLAIM_BLOCKED` | `PASS` (`404`) | `PASS` (`404`) |
| `TASK05_CONCURRENT_TARGET_CLAIM_ATOMIC` | `PASS` (`["CLAIMED", "REJECTED"]`) | `PASS` (`["CLAIMED", "REJECTED"]`) |

---

## 2. Targeted & Full Regression Suites

- **Targeted Isolation, RBAC, Session, OIDC, Foundation & SQLite/PG16 Migrations:** `40 passed, 0 failed, 30 warnings in 47.81s` (exit `0`).
- **Complete Safe Backend Suite (`run_baseline_review.py` on frozen candidate):** `396` collected, `374 passed`, `22 skipped` (all `22` controlled deferrals preserved), `0 failed`, `30` warnings in `180.55s` (exit `0`).
- **Hygiene & Capabilities:** `pip check` exit `0`, `alembic heads` -> `014_resource_tenant_isolation (head)`, `git diff --check` exit `0`, `execution_capabilities()` all `UNAVAILABLE`.
