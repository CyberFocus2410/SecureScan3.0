# WP-05 — A23 Independent Verification Specification

**Module:** `backend/app/swarm/intelligence.py` (`run_a23_independent_verification`, `IndependentVerificationRecord`)

## 1. Independence & Deterministic-Override Invariants
- A23 never trusts the proposing agent's self-report and prohibits self-verification (`proposer == "A23"` → `outcome="ERROR"`).
- A23 independently queries `AuditModel`, `FindingModel`, and `EvidenceModel` from the tenant-scoped database (`organization_id`, `project_id`, `assessment_id`).
- **Deterministic failure ALWAYS overrides model agreement:** If referenced evidence/finding IDs do not exist in the authorized assessment, the claim is rejected as `INSUFFICIENT_EVIDENCE` regardless of what any model claims.

## 2. Canonical Verification Outcomes

| Outcome | Deterministic Condition |
|---|---|
| `SUPPORTED` | Non-empty `evidence_refs`, 100% exist in authorized assessment DB, no contradiction |
| `PARTIALLY_SUPPORTED` | Subset of `evidence_refs` verified in DB; missing references recorded in `missing_evidence_ids` |
| `CONTRADICTED` | Verified references contain conflicting observations (`contradicted=True`) |
| `INSUFFICIENT_EVIDENCE` | Zero `evidence_refs` OR zero references exist in authorized assessment DB |
| `NOT_VERIFIED` | Domain evidence unavailable / restricted engine |
| `ERROR` | Assessment inaccessible within tenant scope or prohibited self-verification by A23 |

## 3. Verified Test Coverage (`test_a21_correlation_corroboration_contradictions_and_a23_independent_verification`)
- Valid refs (`ev1`, `f1`) → `SUPPORTED`
- Nonexistent ref (`nonexistent-ev-999`) → `INSUFFICIENT_EVIDENCE`
- Empty refs (`[]`) → `INSUFFICIENT_EVIDENCE`
- Conflicting evidence (`contradicted=True`) → `CONTRADICTED`
- Self-verification (`agent_id="A23"`) → `ERROR`
