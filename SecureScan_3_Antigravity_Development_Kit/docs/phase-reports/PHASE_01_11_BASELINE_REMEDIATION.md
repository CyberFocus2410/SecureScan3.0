# Phase 01.11 dependency identity remediation

6 December 2026. Implementation and local regression verification are complete. The candidate is ready for independent closure review. Phase 02 remains held pending independent closure and explicit human approval.

## Interrupted change and root cause

The remediation worktree used branch `codex/phase01-blocker-fixes` at HEAD `a5b56e632c76540a379eca288a2211658e7553f3`. The seven inserted lines in `backend/app/services/sbom.py` reproduced the difference between the Phase 01.10 file hash `246f122a4b6e108c9d5dba0b0567a6ad13007173a0fea9da9490f99744973efe` and the interrupted hash `f1dd24e62627631bad6bc52747f791fef68f33ddf2763edb4ba2993c3b7de50e`. Reconstructing both byte sequences reproduced the recorded hashes. The inserted block ran after version matching and used a version-only map as if it contained raw package dictionaries. The nested lookup also addressed the declaring parent instead of the resolved child. The unchanged probe reproduced the false pass before editing with the correct worktree module and interpreter. The single inventory builder supplies both the worker and the component parser.

## Implemented behavior

- The inventory builder derives the name and depth from each canonical lock slot and validates explicit package metadata before recording the version or returning npm components. Matching names and omitted identity fields use the valid slot identity. A conflicting explicit identity makes the lock contradictory and yields no components from that lock. Malformed identities fail parsing. Unsupported aliases, workspace entries and unsupported requirement formats remain ineligible. Existing version/range resolution and nested ancestor lookup continue to operate on the validated version map.
- A valid npm lock now records `identity_validation=npm-lock-identity-v1` with its fingerprint. Shared reconciliation requires this marker for npm lock evidence. Older npm lock evidence lacking the marker remains viewable and returns `NOT_VERIFIED` for mandatory SBOM coverage. The standalone CI gate and regenerated CycloneDX and SPDX exports use that decision. Existing stored artifacts retain their original bytes. The database requires no migration.
- Eight tracked cases cover matching and omitted identities, conflicting and malformed names, aliases, previous unmarked evidence, and nested scoped package resolution. The end-to-end cases exercise actual persistence, fresh CLI subprocesses and both export endpoints with synthetic supporting assessment evidence. Both official schemas validate the exports.

The implementation used `.venv/Scripts/python.exe` from the remediation worktree. Python 3.11.9, `semantic-version` 2.10.0 and `packaging` 23.2 matched the Windows lock. `semantic-version` is also pinned in the application requirements. `pip check` passed. The imported SBOM module resolved to the remediation worktree. The global interpreter was unnecessary for this work and its package state was left untouched.

## Actual verification

- Before remediation, the unchanged Phase 01.10 probe reported **1 passed, 1 failed** and exit 1. With the patch it reported **2 passed**. The same run included all **4 passing** original signoff probes and all **52 passing** Phase 01.9/01.11 closure cases, **58 passed** overall with exit 0.
- The complete safe suite reported **296 collected, 274 passed, 22 blocked, zero failed**, exit 0 in 115.93 seconds. Every previous result and exclusion reason matched Phase 01.10 by test ID. All eight new cases passed. The 22 cases retain their 15 Phase 03 isolation and seven later runtime-engine assignments.
- SQLite/PostgreSQL migration regression reported **3 passed** with the disposable PostgreSQL path enabled. The writer and failed-batch rollback test reported **1 passed**, exercising SQLite and disposable PostgreSQL. Migration head remains `008_evidence_indexes`. The real Redis/RQ test confirmed stale-job refusal before source import and preserved cancellation and failure behavior. Both fixtures were stopped and removed.
- Passed standalone CLI help, Python syntax over 188 files, dependency consistency, Git whitespace, TypeScript, React rendering and Vite build (1,641 modules). esbuild initially hit sandbox path traversal restrictions. The approved filesystem retry completed rendering and the build. The test suite emitted five existing dependency deprecation warnings.
- The historical Phase 01.6 archived outcome stays at 11 passed and one failed. The tracked replacement passed. Live package installation, browser end-to-end, live OSV, and production isolation were outside the local verification.

## Reproduce

Run from the remediation worktree using the existing virtual environment. Use the existing official CycloneDX 1.6 and SPDX 2.3 schema files identified by path and hash in the prior closure evidence. [Schema evidence](../audit/PHASE_01_10_CLOSURE_EVIDENCE.md)

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:SECURESCAN_PHASE019_SCHEMA_DIR=(Resolve-Path .venv).Path
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0111_targeted.json -q --tb=short -p no:cacheprovider backend/tests/integration/test_phase019_closure.py .venv/phase0110_dependency_identity.py .venv/phase018_signoff_probes.py
.venv/Scripts/python.exe backend/tests/run_baseline_review.py .venv/phase0111_full.json -q --tb=short -p no:cacheprovider backend/tests
.venv/Scripts/python.exe -m pip check
git diff --check
```

The 122-path candidate digest is `9ec63bedafe712b7da46df27d81edd525b465abc6c8edba3093f18ac4a0e2c96`. The index remains empty. Scope restrictions, the pending controlled-deferral amendment and Phase 02 hold remain in force. [Candidate manifest](../audit/PHASE_01_11_BASELINE_CANDIDATE_MANIFEST.md) | [Phase 02 handoff](../PHASE_02_HANDOFF.md)
