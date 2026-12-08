# Final baseline decision for the Phase 01.10 snapshot

**Recommendation: BLOCKED**

The frozen source digest is `f336164545eddf8da11fbb8327be99eae6809303887e692ff723b2ac49b5b292`. The inventory passed every existing gate case but an independent dependency identity probe demonstrated that a contradictory package can be represented as verified in the enabled standalone CI and CycloneDX decision paths. This is an active evidence-integrity defect under FIX-03 and INV-02. Disabling unverified repository execution cannot make that evidence decision acceptable.

Require package identity consistency across the declared requirement and locked metadata, fail closed for unsupported aliases and malformed identities, and add a tracked parser/writer/CLI/export regression with a matching positive control. Revalidate the corrected snapshot, preserve historical artifacts and keep the existing scope restrictions and 22 positive-path tests.

The current controlled-deferral proposal is ineligible for adoption. After independent closure, a human must explicitly approve the corrected baseline and, if applicable, the exact amendment text before any Phase 02 authorization. Staging and committing require separate explicit approval. No approval was granted by this review.

[Closure evidence](PHASE_01_10_CLOSURE_EVIDENCE.md) | [Future acceptance obligations](FINAL_CONTROLLED_DEFERRALS.md) | [Handoff draft](../PHASE_02_HANDOFF.md)

## Phase 01.12 decision for the Phase 01.11 candidate

**Recommendation: BLOCKED.** All 122 candidate paths matched SHA-256 `9ec63bedafe712b7da46df27d81edd525b465abc6c8edba3093f18ac4a0e2c96`. The original single-name contradiction is fixed. A new offline fixture proved that ambiguous npm JSON can still produce validated inventory, a passing standalone CI decision and current assurance in both regenerated SBOM formats. This violates INV-02 on enabled paths. A cross-session test also failed with HTTP 429 in both full-suite runs and passed in isolation. Close the ambiguity, revalidate older marked npm evidence and restore deterministic full-suite verification before requesting human baseline acceptance. [Independent evidence](PHASE_01_12_CLOSURE_EVIDENCE.md)

## Phase 01.13 candidate status

Implementation and regression evidence is recorded for candidate SHA-256 `00414f2731790df0d98cb2e3fabdc97fbc1febbac04aead31dcbc66092a3f543`. The Phase 01.12 independent decision applies to its earlier snapshot. The corrected candidate requires independent verification and explicit human acceptance. Phase 02 remains held and the amendment remains unapproved. [Phase 01.13 report](../phase-reports/PHASE_01_13_STRICT_INPUT_REMEDIATION.md)

## Phase 01.14 independent decision

**Recommendation: BLOCKED.** The Phase 01.13 candidate digest `00414f2731790df0d98cb2e3fabdc97fbc1febbac04aead31dcbc66092a3f543` matched all 122 paths. Strict npm decoding and deterministic authorization verification closed the Phase 01.12 defects. A required production dependency still appeared as optional in a regenerated CycloneDX report with current assurance. Correct the component scope path, then independently verify a new digest before requesting human acceptance. [Closure evidence](PHASE_01_14_CLOSURE_EVIDENCE.md)

## Phase 01.15 implementation

Phase 01.15 implementation is ready for independent closure against candidate SHA-256 `c4d0d5b4abc976c568efc2648facf61f0b66bde255071e3aa31ebb279a0dfa56`. The Phase 01.14 decision applies to its earlier digest. Phase 02 remains held pending independent verification and explicit human approval. [Phase report](../phase-reports/PHASE_01_15_SBOM_SEMANTIC_REMEDIATION.md)

## Phase 01.16 independent decision

**Recommendation: BLOCKED.** The 125-path digest `c4d0d5b4abc976c568efc2648facf61f0b66bde255071e3aa31ebb279a0dfa56` matched. Scope persistence, legacy handling and migration 009 passed. Conflicting required-versus-optional root declarations can still produce verified optional scope, completed SBOM coverage, eligible CycloneDX and SPDX output and a passing CLI decision. Correct or enforceably restrict that path before submitting a corrected digest for acceptance. [Closure evidence](PHASE_01_16_CLOSURE_EVIDENCE.md)

## Phase 01.17 implementation

Phase 01.17 implementation is **READY_FOR_INDEPENDENT_CLOSURE** against candidate SHA-256 `b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f` (125 paths). Authoritative npm root-declaration and lock-slot scope reconciliation (`npm-scope-reconciliation-v1`) is enforced in `sbom.py`, `evidence.py`, and `assessment_outcome.py`. All 11 Phase 01.16 supplemental cases and 168 targeted cases passed. Phase 02 remains held pending independent closure and explicit human approval. [Phase 01.17 report](../phase-reports/PHASE_01_17_CLAUDE_SEMANTIC_REMEDIATION.md)

## Phase 01.18 independent decision

**Recommendation: BLOCKED.** Candidate SHA-256 `b8e559d1d2f20d8331792792e2987b75a6dbb167cfe60b6e4c438d11ac2bef9f` (125 paths) matched byte-for-byte, the original Phase 01.16 required-versus-optional probe passed all 11 cases, the 168-case targeted suite passed, and both 348-case full safe-suite runs returned identical `326 passed, 22 skipped, 0 failed` outcomes. However, two blockers remain: (1) an explicitly empty `package.json` (`{}` or empty dependency maps) with nonempty `package-lock.json` root declarations bypasses `_reconcile_root_declarations` (`sbom.py:135-151`) and an absent `package.json` still stamps `npm-scope-reconciliation-v1` (`sbom.py:333`, `assessment_outcome.py:38-61`), establishing `COMPLETED` coverage, eligible CycloneDX/SPDX exports, and CI exit `0`; and (2) `.venv/Scripts/python.exe -m pip check` exits `1` because `backend/requirements.windows.lock` omits `greenlet` required by `SQLAlchemy==2.0.36` on Python 3.11 AMD64. Phase 02 remains held and staging/committing remain unapproved. [Closure report](../phase-reports/PHASE_01_18_INDEPENDENT_CLOSURE.md) | [Closure evidence](PHASE_01_18_CLOSURE_EVIDENCE.md) | [Environment verification](PHASE_01_18_ENVIRONMENT_VERIFICATION.md)

## Phase 01.19 implementation

Phase 01.19 implementation is **READY_FOR_INDEPENDENT_CLOSURE** against candidate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` (125 paths, empty staging index). Both Phase 01.18 blockers are resolved: manifest-presence reconciliation (`npm-scope-reconciliation-v2`) rejects empty/empty-map manifests with nonempty lockfile declarations, withholds `scope_validation` and mandatory SBOM assurance on absent-manifest lockfile-only inventories, clears scopes on malformed manifests, and `greenlet==3.1.1` is pinned in `backend/requirements.windows.lock` (`pip check` exit `0`). All 180 targeted cases, both 360-case full safe-suite runs (`338 passed, 22 skipped, 0 failed`), PG/SQLite migrations, PG writer, Redis/RQ smoke, and frontend checks passed. Phase 02 remains held pending independent closure and explicit human approval. [Phase 01.19 report](../phase-reports/PHASE_01_19_GEMINI_REMEDIATION.md) | [Regression results](PHASE_01_19_REGRESSION_RESULTS.md)

## Phase 01.20 final independent decision

**Recommendation: `PASS_WITH_CONTROLLED_DEFERRALS_RECOMMENDED`**

Candidate SHA-256 `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9` (`125` paths, `102 M`, `23 A (untracked)`, empty staging index, Alembic head `009_sbom_component_scope`) passed all independent Phase 01.20 checks: Cases A, B, and C fail closed / withhold mandatory assurance; positive controls pass; `180` targeted probes/regressions pass; both `360`-case full safe-suite runs pass identically (`338 passed, 22 skipped, 0 failed`); `pip check` exits `0` (`greenlet==3.1.1`, `145/145` locked packages); and all invariants (`INV-01`, `INV-02`, `INV-03`, `FR-04`, `FR-05`) and 22 controlled deferrals remain preserved. Explicit human approval of the candidate, the controlled-deferral amendment, and Git preservation is required before Phase 02 may begin. [Final closure report](../phase-reports/PHASE_01_20_FINAL_INDEPENDENT_CLOSURE.md) | [Closure evidence](PHASE_01_20_CLOSURE_EVIDENCE.md)

## Phase 01.22A human acceptance & Git preservation

- **Phase 01 Status:** `ACCEPTED_WITH_CONTROLLED_DEFERRALS` (`2026-12-06T13:23:20+05:30`, restricted development continuation only).
- **Git Preservation:** `COMPLETED_WITH_EXPLICIT_WHITESPACE_EXCEPTION` — local commit `9e0989bde418e4577536e1b9b7ca2e88643595d7` on `codex/phase01-blocker-fixes` (parent `a5b56e632c76540a379eca288a2211658e7553f3`, `125` paths, all blobs verified against `c285e819fb0330f75dcf46c53eebca82831461d9ec12c3c39ba1b492ce9292a9`, explicit `2026-12-06T13:54:44+05:30` whitespace exception for `domain_enums.py:78` and `run_baseline_review.py:189`).
- **Phase 02 Status:** `READY_TO_START` (with all 22 deferred positive-path acceptance tests and all 9 downstream phase obligations preserved). [Acceptance record](HUMAN_BASELINE_ACCEPTANCE_RECORD.md)
