# Final invariant signoff evidence

## INV-01 - Supported for the disabled baseline

`backend/app/core/assessment_execution.py` returns unavailable for static, dynamic and runtime database capability without a deployment override. The audit and upload routes check before queueing or body parsing. The worker checks before claim and source import. Source-facing service guards cover direct archive, repository, DPDP, inventory and command operations. Test substitutions use pytest monkeypatch inside fixtures and have no production configuration or user input path. DPDP routes read persisted snapshots and never choose a fallback filesystem location. Hosted/shared and development fallbacks remain disabled. Positive runner isolation and deployment egress remain out of scope.

The 30 tracked invariant tests passed. Real Redis/RQ stale delivery recorded refusal with the importer instrumented and untouched; cancellation stayed cancelled. With real PostgreSQL 16.15 and Redis 7.4.1, registered-worker readiness returned ready for the control plane and unavailable for assessment. Submission returned 503. Liveness remained available. The existing missing-database regression also passed.

## INV-02 - Open

The evaluator rejects duplicate, absent, out-of-audit and mismatched scanner evidence. Six added negative tests cover missing reference, other audit, wrong engine, wrong version, failed external status and wrong policy. The archived in-process positive case is classification A: status-only ToolRuns no longer fulfill the evidence contract. The tracked successor uses same-audit ScannerRun references, a persisted ControlResult and scoped SBOM input evidence. It checks the same zero exit-code requirement. This synthetic complete case exercises evaluator behavior with the application imported, and has no real scanner execution.

Remaining failures:

1. **Cold startup.** `backend/app/cli/ci_gate.py:14` imports `assessment_outcome.py`, which imports `evidence_provenance.py:2`. Loading `schemas.enums` runs `schemas/__init__.py:16`, which imports `schemas/audit.py:6` and requests `classify_evidence` before initialization. A real child process invoking the module with `--help` exits 1 before argument parsing. The web-app import order in the baseline tests masks the startup defect.
2. **Nonempty inventory writer.** `services/sbom.py:282-293` passes `cve_count` to `SbomComponentModel`, which defines `vulnerabilities_count` in `models/models.py:477-490`. A valid supported fixture parses successfully but fails to persist its component with `TypeError`. The actual worker calls this writer and records SBOM failure. The ordinary positive tests use an empty inventory or synthetic rows that bypass this write.
3. **Contradictory inventory.** `services/sbom.py:65-92` checks dependency-name membership without verifying exact declared-to-locked version equality. A benign fixture declaring exact version 1.0.0 with lock resolution 2.0.0 was classified COMPLETED. The real in-process evaluator returned pass after inserting the parsed components directly using the valid ORM fields to isolate the independent writer defect. No package install, process execution or remote fetch occurred.

Missing, unsupported and malformed input fixtures, valid empty declaration, zero findings with incomplete coverage and historical evidence rejection all passed their existing tests. Those results do not resolve the valid nonempty write or contradictory input behavior.

## INV-03 - Open

The historical OSV scanner run preserved COMPLETED and returned reassessment-required with assurance ineligible. Current internal fallback identity, unknown engine/version and failed external attribution passed fixture tests. React server rendering rejected historical success indicators. Original artifact bytes remained unchanged.

- `api/v1/findings.py:96-115` and `services/evidence_provenance.py:21-46` classify a run from its own flags and parent audit pipeline revision. They do not require a matching accepted ToolRun. An unlinked run was marked eligible by the enabled API while the same audit failed CI assurance. Regenerated reports share the classifier.
- `api/v1/reports.py:92-157` exports stored components without pipeline or coverage labeling. An actual historical CycloneDX response supplied `1.0.0` for a missing audited revision and omitted any historical marker. The SPDX route uses the same revision fallback by source review.

## Regression and infrastructure record

| Check | Result |
|---|---|
| Original safe suite | 238 collected, 216 passed, 22 blocked pytest skips, no other skips or failures |
| Frozen suite with six reference tests | 244 collected, 222 passed, 22 blocked pytest skips, no other skips or failures |
| Tracked invariant module | 30 passed |
| Tracked reference tests | 6 passed |
| Archived Phase 01.6 module | 12 collected, 11 passed, 1 failed, 0 skipped |
| Independent scratch signoff assertions | 4 collected, 0 passed, 4 failed, 0 skipped |
| Actual CLI startup | Exit 1 before parsing arguments |
| SQLite/PostgreSQL migration regression | 3 passed, including downgrade atomicity and evidence index parity |
| Redis/RQ and readiness | Passed with real disposable local services |
| Syntax, pip, diff, TypeScript, React, Vite | Passed |

The 22 exclusions stayed unchanged. Fifteen cover isolated static/worker positive paths; seven cover later DAST, runtime DB or cross-role runtime assurance. No positive test was removed. Browser end-to-end, live OSV and production isolation remain unverified.

From the remediation worktree:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase018_baseline.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase018_archived.json -q --tb=short -p no:cacheprovider .venv/phase016_review_probes.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase018_invariants.json -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase017_invariants.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase018_references.json -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase018_evidence_references.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase018_frozen.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase018_signoff_probes_final.json -q --tb=short -p no:cacheprovider .venv/phase018_signoff_probes.py
$env:PYTHONPATH=(Join-Path (Get-Location) 'backend')
.venv/Scripts/python.exe -m app.cli.ci_gate --help
.venv/Scripts/python.exe -m pip check
git diff --check
```

The PostgreSQL test used disposable database `phase018` on loopback port 49875 and Redis on loopback port 49886. Migration ran with `SECURESCAN_PHASE015_DISPOSABLE_POSTGRES` pointing to that disposable DB and `.venv/Scripts/python.exe -m pytest -q --tb=short -p no:cacheprovider backend/tests/unit/test_migrations.py`. RQ ran `.venv/Scripts/python.exe backend/tests/phase015_rq_smoke.py`. The separate TestClient readiness check registered an RQ worker in real Redis and exercised ready and missing-worker paths. Both containers were stopped.

From the worktree's frontend directory, `tsc.cmd --noEmit` passed. The existing `tests/phase015-render.tsx` was bundled via local esbuild with `--bundle --platform=node --packages=external --define:import.meta.env={}`, then rendered with Node using the existing dependency directory. Vite built 1,641 modules into `.venv/phase018-frontend`. Output was isolated to the remediation worktree.

[Frozen reviewed source](REVIEWED_BASELINE_MANIFEST.md) | [Phase recommendation](../phase-reports/PHASE_01_8_FINAL_SIGNOFF.md)

## Repeat verification of the frozen snapshot

The repeated attachment matched the original brief byte for byte. All 119 source paths, tracked and untracked status, and the aggregate digest matched the frozen manifest. The repeat full-suite inventory matched the previous frozen per-test inventory exactly, with 244 collected, 222 passed, 22 blocked and zero failures. The combined invariant and reference run passed all 36 tests. The four focused signoff assertions and the actual cold CLI startup error reproduced. The archived module again returned 11 passes and one status-only positive fixture failure. The recheck outputs are under the ignored worktree virtual environment with prefix phase018_recheck_. The prior disposable-infrastructure and frontend results apply to the same frozen bytes and were not rerun for this confirmation.

The recommendation and Phase 02 hold are unchanged.

## Phase 01.9 implementation follow-up

The Phase 01.8 recommendation and original evidence above remain historical. The remediation worktree now contains implementation changes for the five defects and integration regressions. Independent closure still requires verification against the regenerated manifest and explicit approval. [Implementation report](../phase-reports/PHASE_01_9_IMPLEMENTATION_CLOSURE.md) | [Fix traceability](PHASE_01_9_FIX_TRACEABILITY.md)

## Phase 01.10 independent closure

**BLOCKED.** The original four probes and all 30 invariant tests passed on the verified 122-path snapshot. INV-01 still denies source execution independently of worker registration. INV-02 remains open because contradictory npm package identity produced complete mandatory coverage and a passing standalone CI result. INV-03 passed the independent scanner linkage, fallback and historical-record tests. Its overall assurance outcome still depends on correcting the unsupported SBOM evidence admitted under INV-02. FR-04 atomicity and index parity and FR-05 control-plane readiness separation passed with disposable services. [Exact closure evidence](PHASE_01_10_CLOSURE_EVIDENCE.md)

## Phase 01.14 independent signoff

INV-01 execution denial remains supported. INV-02 strict input and current npm evidence revision behaved correctly, while the authenticated CycloneDX path lost validated component scope and asserted a false optional classification. INV-03 historical bytes and historical evidence eligibility remained supported. FR-04 migration atomicity and FR-05 readiness separation retained verified infrastructure evidence for unchanged paths. The overall signoff remains held. [Closure evidence](PHASE_01_14_CLOSURE_EVIDENCE.md)

## Phase 01.16 SBOM signoff

INV-01 execution denial and INV-03 historical evidence handling remain supported. INV-02 remains open because conflicting root npm scope can acquire current assurance before the digest is computed. The digest rejects altered persisted fields under validated positive controls. Migration 009 atomicity passed on SQLite and PostgreSQL. FR-05 carries prior real-service verification and fresh readiness tests for unchanged paths. [Closure evidence](PHASE_01_16_CLOSURE_EVIDENCE.md)

## Phase 01.18 independent signoff

- **INV-01:** Supported for the disabled baseline (all execution denial paths and 22 controlled deferrals preserved).
- **INV-02:** **BLOCKED.** While the Phase 01.16 required-versus-optional root conflict closed (11/11 probe cases passed), an explicitly empty `package.json` (`{}` or empty dependency maps) with nonempty `package-lock.json` root declarations bypasses `_reconcile_root_declarations` (`sbom.py:135-151`), and an absent `package.json` still stamps `npm-scope-reconciliation-v1` (`sbom.py:333`, `assessment_outcome.py:38-61`), producing `COMPLETED` SBOM coverage, eligible exports, and CI exit `0`. Separately, `.venv/Scripts/python.exe -m pip check` exits `1` (`sqlalchemy 2.0.36 requires greenlet, which is not installed.`).
- **INV-03:** Historical artifact preservation and legacy v2-only invalidation remain supported; regenerated exports still inherit the upstream INV-02 decision on empty/absent manifest cases.
- **FR-04 / FR-05:** Unchanged since Phase 01.16/01.17; prior disposable PostgreSQL 16 and Redis/RQ evidence carries forward. [Phase 01.18 closure evidence](PHASE_01_18_CLOSURE_EVIDENCE.md) | [Environment verification](PHASE_01_18_ENVIRONMENT_VERIFICATION.md)

## Phase 01.20 final independent signoff

- **INV-01:** **SUPPORTED** for the disabled restricted-development baseline (repository uploads, static/dynamic/runtime DB execution, and live GitHub provider writes remain enforceably disabled; 22 controlled deferrals preserved).
- **INV-02:** **SUPPORTED** within the documented npm v2/v3 contract (`npm-input-validation-v2` + `npm-scope-reconciliation-v2` + canonical inventory digest parity). Cases A, B, and C fail closed / withhold mandatory coverage; valid positive controls pass; `.venv/Scripts/python.exe -m pip check` exits `0` (`greenlet==3.1.1`, `145/145` locked packages).
- **INV-03:** **SUPPORTED** (historical records remain accessible, original artifact bytes remain unchanged, and prior `npm-scope-reconciliation-v1` / v2-only / missing-`scope_validation` records remain ineligible for current assurance).
- **FR-04 / FR-05:** **SUPPORTED** (unchanged migration/ORM/readiness paths carry forward Phase 01.19 disposable PostgreSQL 16 and Redis/RQ verification). [Phase 01.20 closure evidence](PHASE_01_20_CLOSURE_EVIDENCE.md) | [Environment verification](PHASE_01_20_ENVIRONMENT_VERIFICATION.md)
