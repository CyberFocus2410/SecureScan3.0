# AUDIT 6 — Clean-Room Reproduction (`planning/evidence/AUDIT6_CLEANROOM.md`)

**Audit Date:** 2026-12-08  
**Clean-Room Directory:** `%TEMP%\securescan-cleanroom` (fresh `git clone --branch feature/phase02-platform-foundation`)  
**Git Commit Verified:** `4302aa90d768e754a74521f08a2347509b434f00`

## Machine-Specific Issues Found & Fixed
1. `frontend/playwright.config.ts`:
   - Had Windows-only `..\\.venv\\Scripts\\python.exe` and ESM-incompatible `__dirname`.
   - Fixed to resolve `path.dirname(fileURLToPath(import.meta.url))` and auto-detect `.venv/Scripts/python.exe` (Windows), `.venv/bin/python` (POSIX), or `process.env.PYTHON`.
2. `backend/tests/run_baseline_review.py`:
   - Crashed with `FileNotFoundError` when `tmp/` did not exist in a fresh clone (`tmp/` is gitignored).
   - Fixed by adding `destination.parent.mkdir(parents=True, exist_ok=True)`.

## Clean-Room Verification Results
- `python -m venv .venv && .venv\Scripts\python.exe -m pip install -r backend/requirements.txt`: **PASS** (exit `0`)
- `cd frontend && npm ci`: **PASS** (154 packages, `0 vulnerabilities`)
- `alembic upgrade head -> downgrade base -> upgrade head` (disposable SQLite): **PASS** (`001_initial_tables` -> `017_audit1_persistence_tables` -> `base` -> `017_audit1_persistence_tables`, exit `0`)
- `docker compose -f infrastructure/compose.yaml config -q`: **PASS** (exit `0`)
- `cd frontend && npm run build`: **PASS** (`tsc && vite build`, `dist/assets/index-BO0-kbsq.js`, exit `0`)
- `cd frontend && npx playwright test`: **PASS** (**28 passed** in `1.7m`: `phase026.spec.ts`, `wo16-platform.spec.ts`, `zz-audit-frontend-25pages.spec.ts`)
- `.venv\Scripts\python.exe scripts/gate_check.py baseline`: **PASS** (`"ok": true, "passed": 871, "failed": 0, "skipped": 24, "errors": 0, "warnings": 0`, `output_sha256: 8ad32f8998b11d9d290a5fc310fb7d6aae9becaf5688e0e1b2c0f85519f60378`)
