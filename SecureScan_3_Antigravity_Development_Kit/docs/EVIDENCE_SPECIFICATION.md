# Evidence Specification

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Separate observation, finding, control assessment and verification record. A validated finding requires nonempty accessible evidence references, exact revision/environment, tool version, scope and validation method. Fingerprint canonical rule + asset + normalized location; do not merge unrelated issues by title. Preserve raw sanitized artifact hash and normalized evidence. Coverage numerator assessed applicable checks; denominator applicable planned checks, including unverified and errors; disclose excluded/unknown checks. Retest creates new evidence, does not overwrite old state. Reject invalid transitions and dangling evidence references. Redact before persistence and model retrieval.

## Governing blueprint extracts

### Universal Evidence Engine

Canonical finding fields: finding/project/scan/asset IDs, category, title, severity, confidence, validation state, engine and version, file and line or endpoint, evidence references, related findings, compliance controls, verification status, remediation status, provenance, authorization and retention metadata. Record exact revision and environment. Encrypt, redact, hash and restrict evidence artifacts.

| Assessment state | Meaning |
|---|---|
| Pass | Required test passed |
| Fail | Required test failed |
| Potential Gap | Evidence suggests a possible issue |
| Not Verified | Insufficient evidence or permission |
| Not Applicable | Requirement does not apply |
| Error | Assessment could not execute |
| Upcoming | Regulatory requirement not yet effective |

Separate lifecycle: discovered → investigating → corroborated/validated → remediation proposed → retesting → verified fixed/still vulnerable/inconclusive. Preserve severity, confidence and remediation status independently. No AI assertion is proof; no tool error becomes a pass.
