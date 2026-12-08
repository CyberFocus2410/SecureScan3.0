# Phase 01.17 regression results

- **Pre-remediation reproduction (Phase 01.16 independent probe):** Running `.venv/phase0116_independent.py` against the unedited candidate (`c4d0d5b4abc976c568efc2648facf61f0b66bde255071e3aa31ebb279a0dfa56`) via `backend/tests/run_baseline_review.py` reported **10 passed, 1 failed, 5 warnings in 57.30s** (exit 1), reproducing the exact `package.json` `dependencies` vs. lockfile root `optionalDependencies` conflict.
- **Post-remediation Phase 01.16 probe:** Re-running the unchanged `.venv/phase0116_independent.py` reported **11 passed, 5 warnings in 60.40s** (exit 0).
- **Post-remediation targeted regression suite:** Running `.venv/phase0116_independent.py`, `.venv/phase0114_independent.py`, `.venv/phase0112_duplicate_identity.py`, `.venv/phase0110_dependency_identity.py`, `.venv/phase018_signoff_probes.py`, `backend/tests/integration/test_sbom_semantic_roundtrip.py`, `backend/tests/integration/test_phase019_closure.py`, `backend/tests/integration/test_phase017_invariants.py`, `backend/tests/integration/test_phase018_evidence_references.py`, `backend/tests/integration/test_targets_api.py`, and `backend/tests/security/test_security_audit_playbook.py::test_rate_limiting_enforcement_returns_429` with `SECURESCAN_PHASE019_SCHEMA_DIR=.venv` reported **168 passed, 5 warnings in 460.20s** (exit 0). This includes the 15 parameterized cases in `test_dependency_scope_reconciliation_matrix` and `test_legacy_v2_validation_marker_cannot_satisfy_current_coverage`, all persisting to DB and validating against official local CycloneDX 1.6 and SPDX 2.3 schemas and `app.cli.ci_gate`.
- **Full safe backend suite (Run A & Run B):** Two independent fresh processes running `backend/tests/run_baseline_review.py` over `backend/tests` reported:
  - **Run A:** **326 passed, 22 skipped, 5 warnings in 410.65s** (exit 0).
  - **Run B:** **326 passed, 22 skipped, 5 warnings in 269.87s** (exit 0).
  - The 22 skipped tests are the explicitly preserved controlled deferrals (15 host/workspace isolation tests + 7 runtime engine positive-path tests).
- **PostgreSQL 16 + SQLite migrations:** Running `backend/tests/unit/test_migrations.py` against disposable `postgres:16-alpine` on loopback port `49876` (databases `phase0117` and `phase0117_scope`) reported **4 passed in 23.74s** (`PG_MIG_EXIT:0`).
- **PostgreSQL writer transaction & ownership:** Running `backend/tests/integration/test_phase019_closure.py::test_nonempty_writer_transaction_and_ownership` via `run_baseline_review.py` against the migrated `postgres:16-alpine` database reported **1 passed, 5 warnings in 11.65s** (`PG_WRITER_EXIT:0`).
- **Redis/RQ smoke check:** Running `backend/tests/phase015_rq_smoke.py` against disposable `redis:7.4.1-alpine` on loopback port `49886` exited **0** (`RQ_SMOKE_EXIT:0`: `"Redis/RQ fixture: stale audit rejected before source import; cancelled job stayed cancelled; failure recorded"`). Disposable PostgreSQL and Redis containers were removed afterwards (`docker rm -f`).
- **Static, CLI, dependency, and Git hygiene checks:**
  - Python AST syntax check over 191 tracked `.py` files: **0** parse errors (`SYNTAX_EXIT:0`).
  - Cold CLI help (`.venv/Scripts/python.exe -m app.cli.ci_gate --help`): **exit 0** (`CLI_HELP_EXIT:0`).
  - Git diff whitespace check (`git diff --check`): **exit 0** (`GIT_DIFF_CHECK_EXIT:0`), empty staging index.
  - `.venv/Scripts/python.exe -m pip check`: **exit 1** (`PIP_EXIT:1`) with pre-existing environment note `sqlalchemy 2.0.36 requires greenlet, which is not installed.` (no packages were installed or modified).
- **Frontend checks (in `tmp/phase01-blocker-fixes/frontend`):**
  - TypeScript (`tsc --noEmit`): **exit 0** (`TS_EXIT:0`).
  - React SSR/render check (`esbuild` + `node phase015-render.cjs`): **exit 0** (`RENDER_EXIT:0`).
  - Vite production build (`vite build --configLoader runner --outDir <temp>`): **1,641 modules transformed**, built in **23.99s**, **exit 0** (`VITE_EXIT:0`).
- **Updated candidate manifest:** 125 paths (`102 M`, `23 A (untracked)`), aggregate SHA-256 **`b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f`**.

## Commands

From `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes`:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:SECURESCAN_PHASE019_SCHEMA_DIR=(Resolve-Path .venv).Path

# Pre-edit reproduction & post-edit probe
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0117_before.json -q --tb=short -p no:cacheprovider .venv/phase0116_independent.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0117_probe_after.json -q --tb=short -p no:cacheprovider .venv/phase0116_independent.py

# Targeted regression suite (168 passed)
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0117_targeted.json -q --tb=short -p no:cacheprovider .venv/phase0116_independent.py .venv/phase0114_independent.py .venv/phase0112_duplicate_identity.py .venv/phase0110_dependency_identity.py .venv/phase018_signoff_probes.py backend/tests/integration/test_sbom_semantic_roundtrip.py backend/tests/integration/test_phase019_closure.py backend/tests/integration/test_phase017_invariants.py backend/tests/integration/test_phase018_evidence_references.py backend/tests/integration/test_targets_api.py backend/tests/security/test_security_audit_playbook.py::test_rate_limiting_enforcement_returns_429

# Full safe backend suite (Run A and Run B)
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0117_full_a.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0117_full_b.json -q --tb=short -p no:cacheprovider backend/tests

# Static / CLI / Git checks
$env:PYTHONPATH=(Resolve-Path backend).Path
.venv/Scripts/python.exe -m app.cli.ci_gate --help
.venv/Scripts/python.exe -m pip check
git diff --check
git diff --cached --name-status
```

Disposable PostgreSQL (`postgres:16-alpine` on `127.0.0.1:49876`, DBs `phase0117` and `phase0117_scope`) and Redis (`redis:7.4.1-alpine` on `127.0.0.1:49886`):

```powershell
$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES='postgresql://postgres@127.0.0.1:49876/phase0117'
$env:SECURESCAN_PHASE015_SCOPE_POSTGRES='postgresql://postgres@127.0.0.1:49876/phase0117_scope'
$env:SECURESCAN_PHASE019_SBOM_POSTGRES=$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/unit/test_migrations.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0117_pg_writer.json -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase019_closure.py::test_nonempty_writer_transaction_and_ownership
.venv/Scripts/python.exe backend/tests/phase015_rq_smoke.py
```

From `C:/Users/Vivan/OneDrive/Documents/PROJECTS/SecureScan/tmp/phase01-blocker-fixes/frontend`:

```powershell
& ./node_modules/.bin/tsc.cmd --noEmit
& ./node_modules/.bin/esbuild.cmd ./tests/phase015-render.tsx --bundle --platform=node --packages=external '--define:import.meta.env={}' --outfile=../.venv/phase0117-render.cjs
$env:NODE_PATH=(Resolve-Path node_modules).Path
node ../.venv/phase0117-render.cjs
& ./node_modules/.bin/vite.cmd build --configLoader runner --outDir ../.venv/phase0117-frontend
```
