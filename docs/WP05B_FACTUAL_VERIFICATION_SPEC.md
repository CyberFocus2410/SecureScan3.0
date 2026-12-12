# WP-05B Factual Verification Specification (Tasks 08–10)

**Target Module:** `backend/app/swarm/intelligence.py` (`AtomicStaticFindingClaim`, `IndependentVerificationRecord`, `run_a23_independent_verification`, `_render_verified_static_statement`, `run_a24_assurance_report`)

## 1. Prohibited Promotion Paths Removed (Task 08)
The following promotion paths were completely removed from `run_a23_independent_verification()`:
- Evidence identifier existence alone.
- `claim_category` alone (`has_structured_check` no longer triggers on category without matching structured fields).
- Filename or rule-name substring anchors inside free-form prose (`any(a in summary_lower for a in anchors)` deleted).
- Model confidence or agent identity.

## 2. Strict Typed Atomic Static Finding Schema (Task 09)
`AtomicStaticFindingClaim` requires all of the following fields to be explicitly supplied and independently matched against persisted `FindingModel` / `AuditModel` / `ScannerRunModel` records within `(organization_id, project_id, assessment_id)`:
- `finding_id` (resolving to an authorized `FindingModel` in the target assessment)
- `engine` (matching `FindingModel.engine`)
- `rule_id` (exact match to `FindingModel.rule_id`)
- `file_path` (exact match to `FindingModel.file_path`)
- `source_revision` (exact match to `AuditModel.commit_sha` and any `EvidenceModel.raw_data["source_revision"]`)
- Originating `ScannerRunModel.status == "COMPLETED"` (never `FAILED`/`ERROR`)
- Valid SHA-256 `evidence_digest` when supplied.

Omitted fields NEVER satisfy structured verification.

## 3. Separation of Verified Atomic Facts from Free-Form Prose (Task 10)
- Verified atomic findings render a deterministic `verified_statement` via `_render_verified_static_statement()`:
  `Scanner <tool> (<engine>) reported rule '<rule_id>' in '<file_path>' at revision '<rev>' (finding <id>).`
- Any claim carrying arbitrary free-form `summary`/`statement` prose beyond that deterministic template (even when all structured fields match!) is marked **`NOT_VERIFIED`** with `verified_statement=None` and `unverified_prose=<summary>` until an approved semantic verifier model is configured (`H-016`).
- `run_a24_assurance_report()` places ONLY records with `outcome in ("SUPPORTED", "PARTIALLY_SUPPORTED")`, non-null `verified_statement`, and `unverified_prose is None` into `verified_observations`. All unverified prose remains strictly in `unverified_hypotheses`.
