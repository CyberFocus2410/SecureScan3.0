# Phase 02.5R Security Verification Record

**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `eea6636d4e704ebf54b27667c81bf0748215d08d`  
**Frozen Candidate SHA-256:** `c82727e450e8239b6ab4285552c326d0897ccd715949bcb47bad0851ba6a5a73`  
**Disposition:** `BLOCKED`  
**Date:** `2026-12-06`

---

## 1. Independent Probes (`phase02_5r_probes.py` — SQLite & Disposable PostgreSQL 16)

| Probe | SQLite Result | PostgreSQL 16 Result | Verdict |
|---|---|---|---|
| `TASK02_INVALID_COOKIE_NO_DOWNGRADE` | `PASSED` (`401`) | `PASSED` (`401`) | `PASS` |
| `TASK05_PARTIAL_CLAIM_EXPOSES_UNCLAIMED_CHILD_AUDIT` | **FAILED** (`status=200` on `aud_leg` after `repo_leg` claimed) | **FAILED** (`status=200` on `aud_leg` after `repo_leg` claimed) | **BLOCKED** |
| `TASK05_CONCURRENT_TARGET_CLAIM_ATOMIC` | `PASSED` (`["CLAIMED", "REJECTED"]`) | `PASSED` (`["CLAIMED", "REJECTED"]`) | `PASS` |

---

## 2. Suite & Hygiene Verification (Frozen Candidate)

- **Complete Safe Backend Suite (`run_baseline_review.py`):** `395` collected, `373` passed, `22` skipped (controlled deferrals preserved), `0` failed, `30` warnings in `159.97s` (exit `0`).
- **Disposable PostgreSQL 16 + SQLite Isolation & Migration Run:** `8 passed, 0 failed` (exit `0`).
- **Hygiene:** `pip check` exit `0`, `alembic heads` -> `014_resource_tenant_isolation (head)`, `ast.parse` `AST_PARSE_OK`, `git diff --check` exit `0`, `UNTRACKED_HYGIENE_OK`, cold `app.cli.ci_gate --help` exit `0`, `execution_capabilities()` all `UNAVAILABLE`.
