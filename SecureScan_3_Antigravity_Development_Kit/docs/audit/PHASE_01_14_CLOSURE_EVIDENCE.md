# Phase 01.14 independent closure evidence

## Candidate and reviewed changes

The independently calculated SHA-256 was `00414f2731790df0d98cb2e3fabdc97fbc1febbac04aead31dcbc66092a3f543` for the exact bytes and Git status of 122 paths, including 102 tracked modifications and 20 untracked files. Worktree `tmp/phase01-blocker-fixes`, branch `codex/phase01-blocker-fixes`, base HEAD `a5b56e632c76540a379eca288a2211658e7553f3`. Alembic reported `008_evidence_indexes` as its sole head. The index was empty.

Exactly seven file hashes changed from the Phase 01.12 reviewed snapshot. These covered the evidence revision constant, SBOM parser, shared coverage evaluator, pytest limiter isolation, and three regression modules. Production authorization routes, rate-limit middleware and configuration, and application initialization matched the previously reviewed hashes. The pytest fixture resets the actual process-local request history at test entry and teardown. It does not replace the middleware or grant a production bypass. Within a test, two clients still share the quota and return 429 when exhausted. [Reviewed manifest](PHASE_01_13_BASELINE_CANDIDATE_MANIFEST.md)

## Independent results

- **128 targeted passed**, exit 0, in 145.12 seconds. The unchanged duplicate-input, original identity, and Phase 01.8 signoff probes passed 2, 2, and 4 cases respectively. The duplicate-input probe matched SHA-256 `5067c96bb4d06a6d53d0222c378525937ce6af4aea8a8515d6bf4efda7c49e10`.
- Both fresh full suites reported **324 collected, 302 passed, 22 blocked and zero failed**, exit 0 in 177.22 and 178.99 seconds. All per-case results and exclusion reasons matched each other and Phase 01.13. The 22 retained cases are 15 isolation-dependent cases and seven later runtime-engine cases.
- The authorization/quota pair passed in each explicit order, two cases per process. The cross-session assertions remain 403 and the dedicated rate-limit check confirmed 429.
- The 23 deterministic generated cases, I/O error, recursion, legacy revision and valid empty-manifest cases passed. The strict decoder sees original member pairs before constructing nested dictionaries. Invalid or unsupported inputs get no completion marker. The active revision is attached to each valid npm input fingerprint only after completed inventory validation. Older lock and empty manifest evidence lacks the required marker. Shared reconciliation also requires the expected input kinds and scope, an inventory count matching actual persisted components, and the remaining mandatory component evidence.
- Official local CycloneDX 1.6 and SPDX 2.3 validation ran with the existing schema directory. Their primary schema hashes are `1ebcb88a2c845ecb6ff7bee7aeabdff9422cb0347f3d6875b241bd444b7e098f` and `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b`. Schema validity permits the enum `optional` and cannot establish correct component scope. [Schema files and provenance](PHASE_01_10_CLOSURE_EVIDENCE.md)
- The independent supplemental run collected 6 cases, with 5 passes and one failure, exit 1 in 15.17 seconds. Independent escaped-key, workspace, exact 16 MiB and over-limit cases passed. A development dependency followed the generator's existing optional path. The saved synthetic fixture is `.venv/phase0114_independent.py`, SHA-256 `2a13ad59e63f6593c14a5f405d72d81e837aacf08d458a521bc7db69220f0f83`.
- Full regression evidence covers SQLite migration and persistence, cold CLI initialization, session isolation, persisted-only DPDP, evidence linkage, historical artifact bytes, and execution denial. Prior verified disposable PostgreSQL atomicity and index parity, PostgreSQL/Redis readiness separation and real Redis/RQ stale-job refusal are carried forward on unchanged relevant paths. This phase started no infrastructure fixtures. The archived Phase 01.6 classification A result remains 11 passed and one failed. The replacement tracked positive evidence case passed.

## Blocker under INV-02 and FR-03

**CycloneDX labels a required production dependency optional with current assurance.** The minimal fixture contains one ordinary dependency `alpha@1.0.0` in a root `dependencies` map, with a matching npm v3 lock slot and `dev: false`. The parser classified it as `prod`; the real writer persisted the component. The standalone CLI returned 0 and the enabled CycloneDX endpoint returned `eligible_for_current_assurance=true` with component `scope=optional`. This reports a false component property inside an eligible export.

The loss occurs in `backend/app/services/sbom.py:380-406` and `backend/app/models/models.py:477-489`, which lack persisted component scope. `backend/app/api/v1/reports.py:101-107` builds the exporter payload without scope. `backend/app/services/sbom.py:256` treats missing scope as optional. The embedded CycloneDX 1.6 schema distinguishes runtime-required and runtime-optional components.

Preserve scope from validated inventory through authoritative persistence and regeneration. Treat legacy or missing scope explicitly and avoid asserting that it is optional. Add a tracked required/development round-trip control and verify both supported databases where persistence changes. Keep original historical artifact bytes. The finding applies to the currently enabled authenticated CycloneDX regeneration route and is separate from the now-correct on-disk input validation.

## Reproduction

From the remediation worktree:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:SECURESCAN_PHASE019_SCHEMA_DIR=(Resolve-Path .venv).Path
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0114_targeted.json -q --tb=short -p no:cacheprovider .venv/phase0112_duplicate_identity.py .venv/phase0110_dependency_identity.py .venv/phase018_signoff_probes.py backend/tests/integration/test_phase019_closure.py backend/tests/integration/test_phase017_invariants.py backend/tests/integration/test_phase018_evidence_references.py backend/tests/integration/test_targets_api.py backend/tests/security/test_security_audit_playbook.py::test_rate_limiting_enforcement_returns_429
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0114_full_a.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0114_full_b.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0114_independent.json -q --tb=short -p no:cacheprovider .venv/phase0114_independent.py
```

[Independent closure report](../phase-reports/PHASE_01_14_INDEPENDENT_CLOSURE.md)
