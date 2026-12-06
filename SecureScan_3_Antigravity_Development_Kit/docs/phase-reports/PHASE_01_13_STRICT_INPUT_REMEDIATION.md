# Phase 01.13 strict input remediation

**Implementation disposition: READY_FOR_INDEPENDENT_CLOSURE.**

Both Phase 01.12 findings reproduced on the unchanged candidate. The offline ambiguity probe passed its control and failed on the duplicate-member input. The complete suite collected 296 cases and reported 273 passed, 22 blocked and one failure. The cross-session test received HTTP 429 before its expected 403.

The npm parser now checks every object-member pair before constructing a dictionary, rejects nonstandard numeric constants and bounds input reads. Duplicate, malformed and unsupported input cannot acquire the strict validation revision. `input_validation=npm-input-validation-v2` accompanies the raw npm fingerprint only on completed inventories. The shared evaluator rejects old lock evidence and old empty npm manifests without this revision. It preserves artifact bytes and requires no migration. [Strict input contract](../audit/STRICT_DEPENDENCY_INPUT_CONTRACT.md)

The rate-limiter failure came from a shared in-memory request history used by TestClient instances across tests. The test fixture clears request history at each test boundary. Cross-session requests reach authorization and still require 403. A separate same-test quota check observes 429 across two clients. [Test isolation](../audit/DETERMINISTIC_TEST_ISOLATION.md)

## Changed paths

- `backend/app/core/evidence.py`, `backend/app/services/sbom.py` and `backend/app/services/assessment_outcome.py` define, record and enforce the strict validation revision.
- `backend/tests/conftest.py` isolates limiter history and updates the synthetic empty npm evidence fixture.
- `backend/tests/integration/test_phase019_closure.py` covers deterministic generated inputs, validation revisions, resource bounds, persistence and agreement between both export endpoints and cold CI.
- `backend/tests/integration/test_targets_api.py` covers quota isolation and cross-session authorization. `backend/tests/integration/test_phase017_invariants.py` injects the same I/O failure at the new bounded-reader entry point, preserving the original expected failure classification.

Both fresh full-suite runs collected **324 cases**, with **302 passed, 22 blocked and zero failed**. The **128 targeted cases** included both unchanged duplicate-input cases, both original identity cases, all four original signoff cases and 23 deterministic generated cases. Both official SBOM schemas validated. Disposable service verification, dependency and syntax checks, and the frontend build passed.

The 122-path candidate digest is `00414f2731790df0d98cb2e3fabdc97fbc1febbac04aead31dcbc66092a3f543`. Phase 02 remains held pending independent verification and explicit human approval. Future obligations for Phases 02, 03, 04, 06, 08, 09, 13, 14 and 17 are retained. The 22 blocked cases still include 15 isolation cases and seven later runtime-engine cases. [Candidate manifest](../audit/PHASE_01_13_BASELINE_CANDIDATE_MANIFEST.md) | [Regression results](../audit/PHASE_01_13_REGRESSION_RESULTS.md) | [Controlled deferrals](../audit/FINAL_CONTROLLED_DEFERRALS.md)
