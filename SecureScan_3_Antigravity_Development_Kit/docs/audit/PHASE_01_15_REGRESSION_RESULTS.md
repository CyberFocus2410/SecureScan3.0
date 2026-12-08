# Phase 01.15 regression results

- Before remediation, the unchanged Phase 01.14 probe reported **5 passed, 1 failed**, exit 1 in 23.17 seconds. CycloneDX asserted optional for a parsed production dependency while the export and CI accepted its assurance.
- After remediation, all **6 original probe cases passed** with the same file SHA-256 `2a13ad59e63f6593c14a5f405d72d81e837aacf08d458a521bc7db69220f0f83`. The complete targeted run reported **141 passed**, exit 0 in 123.12 seconds. This includes seven new scope/semantic cases, the two original duplicate-input cases, two identity cases, four signoff cases, 23 generated strict-input cases, and all requested existing closure and evidence-reference checks. The authorization and quota pair also passed in both explicit orders, two per invocation, exit 0.
- Two fresh safe-suite processes each reported **332 collected, 310 passed, 22 blocked and zero failed**, exit 0, in 124.70 and 124.77 seconds. Their per-case inventories were identical. All previous outcomes and reasons matched Phase 01.14. The eight added cases passed. An intermediate attempt failed during collection because the new test module imported a sibling as a top-level module. The corrected relative import passed in both final runs.
- Four migration tests passed with both disposable PostgreSQL test URLs enabled. SQLite and PostgreSQL preserved rows, ownership, foreign keys, indexes and vulnerability counts across migration. Downgrade succeeded when the new columns were null and refused authoritative scope loss without changing revision or data. A separate writer test passed against both dialects with failed-batch rollback. A local PostgreSQL writer check independently reloaded prod, dev, optional and unknown scope with their depths and counts intact.
- Real Redis/RQ refused a stale job before repository acquisition and preserved cancellation and failure semantics. With a registered local Redis/RQ worker and real PostgreSQL, control-plane readiness returned ready and assessment remained unavailable. Liveness returned HTTP 200. The disposable services were removed.
- The official local CycloneDX 1.6 and SPDX 2.3 schemas validated on configured export cases. Round-trip assertions also compared actual persisted scope, placement, package URL, recorded vulnerability count and evidence eligibility against both formats and fresh CI. [Schema hashes and sources](PHASE_01_10_CLOSURE_EVIDENCE.md)
- Cold CLI help, Python syntax over 191 files, dependency consistency, Git whitespace, TypeScript, React rendering and the Vite production build passed. Vite processed 1,641 modules. Pytest reported five existing dependency warnings.

## Commands

From the remediation worktree:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:SECURESCAN_PHASE019_SCHEMA_DIR=(Resolve-Path .venv).Path
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0115_before.json -q --tb=short -p no:cacheprovider .venv/phase0114_independent.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0115_final_targeted.json -q --tb=short -p no:cacheprovider .venv/phase0114_independent.py .venv/phase0112_duplicate_identity.py .venv/phase0110_dependency_identity.py .venv/phase018_signoff_probes.py backend/tests/integration/test_sbom_semantic_roundtrip.py backend/tests/integration/test_phase019_closure.py backend/tests/integration/test_phase017_invariants.py backend/tests/integration/test_phase018_evidence_references.py backend/tests/integration/test_targets_api.py backend/tests/security/test_security_audit_playbook.py::test_rate_limiting_enforcement_returns_429
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0115_final_full_a.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0115_final_full_b.json -q --tb=short -p no:cacheprovider backend/tests
$env:PYTHONPATH=(Resolve-Path backend).Path
.venv/Scripts/python.exe -m app.cli.ci_gate --help
.venv/Scripts/python.exe -m pip check
git diff --check
git diff --cached --name-status
```

Disposable PostgreSQL used cached `postgres:16-alpine` on loopback port 49875, with isolated databases `phase0115` and `phase0115_scope`. Redis used cached `redis:7.4.1-alpine` on loopback port 49886. The test application DB used SQLite scratch storage.

```powershell
$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES='postgresql://postgres@127.0.0.1:49875/phase0115'
$env:SECURESCAN_PHASE015_SCOPE_POSTGRES='postgresql://postgres@127.0.0.1:49875/phase0115_scope'
$env:SECURESCAN_PHASE019_SBOM_POSTGRES=$env:SECURESCAN_PHASE015_DISPOSABLE_POSTGRES
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/unit/test_migrations.py
.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase019_closure.py::test_nonempty_writer_transaction_and_ownership
.venv/Scripts/python.exe backend/tests/phase015_rq_smoke.py
```

From the worktree frontend directory:

```powershell
& ./node_modules/.bin/tsc.cmd --noEmit
& ./node_modules/.bin/esbuild.cmd ./tests/phase015-render.tsx --bundle --platform=node --packages=external '--define:import.meta.env={}' --outfile=../.venv/phase0115-render.cjs
$env:NODE_PATH=(Resolve-Path node_modules).Path
node ../.venv/phase0115-render.cjs
& ./node_modules/.bin/vite.cmd build --outDir ../.venv/phase0115-frontend
```
