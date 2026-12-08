# Phase 01.13 regression results

## Before implementation

- The original duplicate identity probe reported one pass and one failure, exit 1, in 6.55 seconds. The failing case observed complete coverage, eligible regenerated CycloneDX and SPDX and a passing CLI.
- The safe suite reported 296 collected, 273 passed, 22 blocked and one failed, exit 1, in 41.79 seconds. The same cross-session test saw 429 where it expected 403.

## Implementation verification

- Two fresh complete safe suites produced identical per-case results of **324 collected, 302 passed, 22 blocked, and zero failed**, exit 0 in 135.70 and 136.33 seconds. All original exclusion IDs and reasons matched. The 28 added cases passed.
- The final targeted run recorded **128 passed**, exit 0 in 123.99 seconds. Original duplicate JSON probe **2 passed**, original package identity probe **2 passed**, original signoff probes **4 passed**. The closure module, invariant module and evidence reference module all passed.
- Generated inputs **23 passed**, empty manifest revision cases **3 passed**, resource-bound case **1 passed**. The generated positive cases returned exit 0 and current assurance. Negative cases returned exit 1 and ineligible exports.
- The cross-session and quota tests passed both in normal suite order and with the quota test placed first in a fresh process. The explicit reverse-order run reported **2 passed**, exit 0. Existing dedicated quota enforcement returned 429.
- An intermediate test run before retargeting the I/O fixture had one failing I/O fixture and 301 passing full-suite cases. The fixed I/O test passed both final full suites and its isolated run.

The original ambiguity probe file retained SHA-256 `5067c96bb4d06a6d53d0222c378525937ce6af4aea8a8515d6bf4efda7c49e10`. An intermediate run exposed the old I/O fixture mocking `Path.read_bytes`. It was updated to mock `Path.open`, preserving the exact `FAILED` and `PARSER_FAILURE` assertions. The full suite was then restarted in two fresh processes.

The 23 deterministic generated cases mutate raw JSON and compare inventory, persisted coverage, both export endpoints and fresh CLI decisions. Supported fixtures retain positive behavior. Missing, unsupported and current validation revisions are tested separately, as are legacy v1 locks, valid scoped and nested resolutions, fingerprint equality, input-size and recursion bounds. The existing schema tests use local official CycloneDX 1.6 and SPDX 2.3 copies. [Schema hashes](PHASE_01_10_CLOSURE_EVIDENCE.md)

Three migration tests and the nonempty writer transaction test passed with disposable SQLite and PostgreSQL coverage, including rollback. The migration head was `008_evidence_indexes`. A real Redis/RQ test refused stale work before import and retained cancellation and failure semantics. With real PostgreSQL and a registered Redis worker, test-scoped production readiness returned control-plane ready, assessment unavailable and liveness HTTP 200. Both disposable containers were removed. Browser end-to-end, registry authenticity, live OSV and production isolation remain outside this local evidence.

The worktree's Python 3.11.9 passed `pip check`, cold CLI startup and syntax parsing over 188 files. Git whitespace and index checks passed. TypeScript, the React rendering fixture and Vite production compilation passed. Vite transformed 1,641 modules. The five pytest warnings concern existing dependency deprecations.

## Commands

From the remediation worktree:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:SECURESCAN_PHASE019_SCHEMA_DIR=(Resolve-Path .venv).Path
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0113_verified_targeted.json -q --tb=short -p no:cacheprovider .venv/phase0112_duplicate_identity.py .venv/phase0110_dependency_identity.py .venv/phase018_signoff_probes.py backend/tests/integration/test_phase019_closure.py backend/tests/integration/test_phase017_invariants.py backend/tests/integration/test_phase018_evidence_references.py backend/tests/integration/test_targets_api.py backend/tests/security/test_security_audit_playbook.py::test_rate_limiting_enforcement_returns_429
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0113_verified_full_1.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0113_verified_full_2.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0113_final_rate_order.json -q --tb=short -p no:cacheprovider backend/tests/integration/test_targets_api.py::test_authorized_target_requests_share_quota_only_within_test backend/tests/integration/test_targets_api.py::test_target_idor_cross_session_protection
$env:PYTHONPATH=(Resolve-Path backend).Path
.venv/Scripts/python.exe -m app.cli.ci_gate --help
.venv/Scripts/python.exe -m pip check
git diff --check
git diff --cached --name-status
```

For disposable DB checks, the Postgres fixture used the cached `postgres:16-alpine` image bound to port 49875 on loopback with database `phase0113`. Both PostgreSQL test variables, `SECURESCAN_PHASE015_DISPOSABLE_POSTGRES` and `SECURESCAN_PHASE019_SBOM_POSTGRES`, pointed to that disposable instance. Redis used cached `redis:7.4.1-alpine` on loopback port 49886. The application test DB used scratch SQLite.

```powershell
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/unit/test_migrations.py
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase019_closure.py::test_nonempty_writer_transaction_and_ownership
.venv/Scripts/python.exe backend/tests/phase015_rq_smoke.py
```

From the remediation worktree's frontend directory:

```powershell
& ./node_modules/.bin/tsc.cmd --noEmit
& ./node_modules/.bin/esbuild.cmd ./tests/phase015-render.tsx --bundle --platform=node --packages=external '--define:import.meta.env={}' --outfile=../.venv/phase0113-render.cjs
$env:NODE_PATH=(Resolve-Path node_modules).Path
node ../.venv/phase0113-render.cjs
& ./node_modules/.bin/vite.cmd build --outDir ../.venv/phase0113-frontend
```
