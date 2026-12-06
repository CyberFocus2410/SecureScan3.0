# Phase 01.12 independent closure evidence

## Reviewed candidate

The worktree `tmp/phase01-blocker-fixes`, branch `codex/phase01-blocker-fixes`, is at HEAD `a5b56e632c76540a379eca288a2211658e7553f3`. All 122 actual changed paths matched the manifest statuses and exact file hashes. The aggregate was `9ec63bedafe712b7da46df27d81edd525b465abc6c8edba3093f18ac4a0e2c96`. There were 102 tracked modifications and 20 untracked paths. The index was empty and Alembic reported `008_evidence_indexes` as the sole head. Only the four expected source and test paths differed from the Phase 01.10 reviewed manifest. [Candidate manifest](PHASE_01_11_BASELINE_CANDIDATE_MANIFEST.md)

The engineering kit uses the Phase 01.11 baseline remediation report for the implementation and regression record. The mandatory coverage policy and evidence provenance contract document the supported npm identity and persisted coverage requirements. [Remediation report](../phase-reports/PHASE_01_11_BASELINE_REMEDIATION.md) | [Mandatory coverage](MANDATORY_COVERAGE_POLICY.md) | [Evidence provenance](EVIDENCE_PROVENANCE_CONTRACT.md)

## Source and contract verification

- `backend/app/core/evidence.py:5` defines the marker. `services/sbom.py:91-124` checks valid slot identity and explicit name on the same package record that supplies the version. Nested scoped packages, root hoisting, exact and range requirements, absent resolutions, malformed values, unsupported aliases and workspace requirements were exercised by the local cases.
- `services/sbom.py:164-177` records the raw input hash with the validation marker when a lock reaches the valid result. `services/assessment_outcome.py:37-51,106-109` requires the matching path, marker, fingerprint, scope and persisted component count. Old unmarked npm evidence remains ineligible. Other required components still require accepted execution or applicability evidence. Empty manifest and other existing supported fixture behavior passed.
- `tests/integration/test_phase019_closure.py:189,231,284` exercises actual persistence, cold CLI and regenerated exports on supported and rejected cases. Original historical artifact bytes and historical evidence visibility passed. The existing local official CycloneDX 1.6 and SPDX 2.3 schemas were enabled for the relevant export cases. These tests establish behavior for parsed metadata and local synthetic evidence. Registry authenticity and installation integrity were outside the review.

## Open finding under INV-02

**Ambiguous npm JSON receives a valid identity marker and current assurance.** At `backend/app/services/sbom.py:33-37`, the default JSON decoder overwrites earlier duplicate object members before `_npm_lock_inventory` can inspect them. The minimum synthetic input is a normal version-3 lock for a declared `alpha@1.0.0` in which the matching lock slot contains two `name` members with different strings. The single-member control passes.

The negative fixture returned parser `COMPLETED`, `LOCKFILE_VALID` and `identity_validation=npm-lock-identity-v1` for the raw input fingerprint `59260eebe61c1de873e449afcdc34f19fdd48cfec865f7bd7f77c7a73c8f3598`. The real writer persisted `alpha@1.0.0`. Shared reconciliation reported mandatory coverage complete. Both regenerated formats reported `eligible_for_current_assurance=true`. The fresh CLI returned exit 0 and reported a passing gate. INV-02 requires ambiguous evidence to fail closed. CLI and regenerated SBOM endpoints are enabled. Local tests substituted supporting assessment evidence and performed no external execution or package installation.

Reject duplicate object members before using manifest or lockfile fields. Add a tracked positive control and negative regressions for duplicate identity and version fields and duplicate lock slots. Require a new validation revision or equivalent evidence revalidation so previously marked proofs from the ambiguous parser no longer count toward assurance. Preserve original reports and supported unambiguous input behavior.

The ignored offline fixture `.venv/phase0112_duplicate_identity.py` has SHA-256 `5067c96bb4d06a6d53d0222c378525937ce6af4aea8a8515d6bf4efda7c49e10`. Both executions reported one passing control and one failing ambiguity assertion, with exit 1.

## Executed results

- The original identity probe passed 2 of 2 cases. The original signoff probe passed 4 of 4 cases. The closure module passed 52 of 52, the invariant module passed 30 of 30, and evidence references passed 6 of 6. Combined **94 passed**, exit 0, 40.20 seconds.
- The first full run collected **296**, with **273 passed, 22 blocked, and one failed**, exit 1 in 52.91 seconds. The target cross-session regression saw HTTP 429 before its expected 403. The unchanged test passed when run alone in 2.37 seconds. Middleware uses a process-wide sliding-window limiter. The results are consistent with request accumulation across cases in the full run.
- The retry in a fresh full-suite process reproduced the same 296 collected, 273 passed, 22 blocked and one failed, exit 1 in 41.45 seconds. The two per-case inventories were identical. Compared with Phase 01.11, the cross-session test was the only changed outcome. A deterministic test setup should isolate the shared limiter state so the full-suite authorization assertion runs reliably.
- The full suite includes execution denial, repository/session boundaries, persisted-only DPDP reads, historical artifact preservation, cold CLI, SQLite persistence and rollback, authoritative scanner linkage, and readiness fixture checks. Phase 01.10/01.11 disposable PostgreSQL transaction and index checks, real Redis/RQ stale-job refusal, and actual PostgreSQL/registered Redis worker readiness are carried forward from prior runs. The relevant source and configuration hashes matched. No backend services were started for this review.
- The 22 blocked cases retain the existing 15 Phase 03 isolation and seven later runtime-engine assignments. The archived Phase 01.6 classification A outcome remains 11 passed and one failed. The tracked replacement passed in this review.

## Reproduction commands

From the worktree, using the existing local schemas and interpreter:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:SECURESCAN_PHASE019_SCHEMA_DIR=(Resolve-Path .venv).Path
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0112_targeted.json -q --tb=short -p no:cacheprovider .venv/phase0110_dependency_identity.py .venv/phase018_signoff_probes.py backend/tests/integration/test_phase019_closure.py backend/tests/integration/test_phase017_invariants.py backend/tests/integration/test_phase018_evidence_references.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0112_full.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0112_full_retry.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0112_targeted_access.json -q --tb=short -p no:cacheprovider backend/tests/integration/test_targets_api.py::test_target_idor_cross_session_protection
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0112_duplicate_identity.json -q --tb=short -p no:cacheprovider .venv/phase0112_duplicate_identity.py
```

[Closure report](../phase-reports/PHASE_01_12_INDEPENDENT_CLOSURE.md) | [Final decision](FINAL_BASELINE_DECISION.md)
