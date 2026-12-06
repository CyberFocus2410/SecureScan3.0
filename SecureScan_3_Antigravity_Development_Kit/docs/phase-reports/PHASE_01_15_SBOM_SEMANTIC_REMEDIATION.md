# Phase 01.15 SBOM semantic remediation

**Implementation disposition: READY_FOR_INDEPENDENT_CLOSURE.**

The Phase 01.14 probe reproduced five passes and one failure before the change. Required npm scope was lost between the parser and exports, and CycloneDX converted missing values to optional. The same unmodified probe passed all six cases after the correction.

The parser, ORM writer, coverage evaluator and both authenticated exports now share the canonical component contract. The migration preserves validated scope and lock-slot depth. Regenerated CycloneDX reports required production scope correctly. SPDX records canonical scope in a package comment, and both formats avoid unsupported dependency graph assertions. The input proof binds completed inventory to the digest of the reloaded component fields. Legacy or altered component evidence cannot pass mandatory SBOM coverage, and the historical artifact bytes stay intact. [Persistence contract](../audit/SBOM_COMPONENT_PERSISTENCE_CONTRACT.md) | [Field traceability](../audit/SBOM_FIELD_TRACEABILITY_MATRIX.md)

Both fresh safe suites reported **332 collected, 310 passed, 22 blocked and zero failed**. The targeted suite reported **141 passed**. SQLite and PostgreSQL verified the migration, record preservation, transactional writes and downgrade behavior. Redis/RQ stale-job refusal, live local readiness separation and the frontend build passed. [Regression results](../audit/PHASE_01_15_REGRESSION_RESULTS.md)

The 125-path candidate SHA-256 is `c4d0d5b4abc976c568efc2648facf61f0b66bde255071e3aa31ebb279a0dfa56`. Migration head is `009_sbom_component_scope`. The 22 future cases and downstream phase assignments remain preserved. Evidence is limited to the scoped local metadata contract. Live external scanning, browser end-to-end, registry authenticity, installation integrity and production isolation remain outside this verification. Phase 02 stays held pending independent closure and explicit human approval. [Candidate manifest](../audit/PHASE_01_15_BASELINE_CANDIDATE_MANIFEST.md) | [Controlled deferrals](../audit/FINAL_CONTROLLED_DEFERRALS.md)
