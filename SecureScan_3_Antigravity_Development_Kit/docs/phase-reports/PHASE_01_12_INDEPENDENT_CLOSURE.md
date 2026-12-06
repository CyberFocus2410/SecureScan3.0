# Phase 01.12 independent closure

**Recommendation: BLOCKED.**

The candidate reproduced its 122-path SHA-256 digest `9ec63bedafe712b7da46df27d81edd525b465abc6c8edba3093f18ac4a0e2c96`. The ordinary npm identity mismatch from Phase 01.10 now fails closed. The two original identity cases, four original signoff cases and all 88 requested tracked closure, invariant and evidence reference cases passed.

An additional synthetic review found an enabled-path defect in `backend/app/services/sbom.py:33-37`. The parser discards duplicate JSON object members before identity validation. A lock slot with conflicting name members received the valid identity marker, persisted an apparently valid package, made both SBOM formats claim current assurance and produced a passing fresh CLI decision. This violates INV-02. The review requires strict decoding and revalidation of previously marked npm proofs. [Exact evidence and reproduction](../audit/PHASE_01_12_CLOSURE_EVIDENCE.md)

The initial full run collected 296 cases, with 273 passing, 22 blocked and one failing. A cross-session test received a rate-limit response and passed in isolation. The full retry reproduced the same failure and totals. The supplemental duplicate-member probe separately produced one pass and one failure.

INV-01 execution denial and INV-03 historical and scanner provenance checks passed. FR-04 and FR-05 retain the applicable previously verified infrastructure evidence. Uploads, static and dynamic assessment, runtime database assessment and live GitHub writes remain disabled. Future acceptance obligations stay with Phases 02, 03, 04, 06, 08, 09, 13, 14 and 17. The 22 deferred positive-path cases remain in the suite. [Deferral register](../audit/FINAL_CONTROLLED_DEFERRALS.md)

The handoff remains held. A human may authorize targeted remediation and re-review. After an independently verified corrected digest, a human must explicitly approve that snapshot for baseline acceptance and any exact controlled-deferral amendment. Executing the prepared local Git procedure requires separate approval. [Baseline decision](../audit/FINAL_BASELINE_DECISION.md) | [Handoff and Git procedure](../PHASE_02_HANDOFF.md)
