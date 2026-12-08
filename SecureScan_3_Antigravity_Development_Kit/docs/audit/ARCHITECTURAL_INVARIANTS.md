# Phase 01.7 architectural invariants

## INV-01 - Verified execution required for untrusted source analysis

The server policy in `backend/app/core/assessment_execution.py` is enforced at audit submission, upload and worker entry and at independent source-consuming service boundaries. DPDP history reads persisted source-derived snapshots. The absence of a snapshot returns 503 without selecting a filesystem path. Direct DPDP traversal, repository import, archive extraction, dependency inventory and external command execution refuse before filesystem or transport side effects. Worker-private static adapters are reached through the gated orchestration, with the command runner checking independently before external execution.

Preserve direct-call and HTTP refusal tests, historical reads, queue delivery and positive execution fixtures. Reactivation requires an independently verified Phase 03 runner, fresh scope authorization and restricted acquisition and egress. Dynamic and runtime engines require their subsequent acceptance gates.

## INV-02 - Trustworthy evidence for mandatory coverage

`backend/app/services/assessment_outcome.py` reconciles expected components with exactly one terminal ToolRun each. Required completion uses linked scanner or control evidence or validated dependency inputs with persisted inventory parity. Language-based inapplicability is limited to the named component rules and checked against the pinned source inventory. Missing, duplicate, malformed, unsupported and historical evidence cannot pass CI. The worker, audit API, security coverage and report collector use the same reconciliation.

Preserve realistic worker orchestration with inert adapters, missing and conflicting rows, malformed inputs, applicability and CLI exit-code tests. Expand component and language policies only when Phase 03 and engine acceptance produce corresponding trusted inventories and evidence.

## INV-03 - No historical completion presented as verified execution

`backend/app/services/evidence_provenance.py` classifies recorded evidence independently of its recorded result. API and report readers share the classification. Audit Progress uses the classified assurance eligibility when rendering scanner outcomes and keeps recorded status visible. Unknown identity or version remains unknown. Historical artifact bytes are preserved. A legacy run cannot use its recorded COMPLETED status as current assurance.

Preserve scanner API and artifact byte checks, valid current and fallback fixtures, SARIF/JSON/Markdown checks and rendered historical status tests. Real external scanner claims require approved adapter verification under Phase 08 and scoped isolated execution under Phase 03.

## Phase 01.9 enforcement refinements

INV-02 and INV-03 now share accepted scanner execution links from coverage reconciliation. Standalone CI loads policy without the API package graph. Nonempty SBOM persistence and npm constraint validation are covered by integrated tests. Regenerated CycloneDX and SPDX documents carry current assurance context. INV-01 and its denial boundary remain in effect. [Phase evidence](PHASE_01_9_REGRESSION_RESULTS.md)

## Phase 01.13 enforcement refinements

INV-02 requires unambiguous decoded npm inputs and current strict-input evidence before dependency coverage can count. INV-01's refusal boundary remains in effect. INV-03 preserves recorded historical evidence while excluding unverified npm evidence from current assurance. Rate-limiter request history is isolated in pytest so authorization checks reach the intended boundary. [Verification](PHASE_01_13_REGRESSION_RESULTS.md)

## Phase 01.15 implementation

INV-02 now requires canonical SBOM component parity through storage and regeneration. INV-03 preserves historical artifacts, and old unknown scope remains readable. INV-01 refusal and readiness boundaries were reverified. [Regression results](PHASE_01_15_REGRESSION_RESULTS.md)

## Phase 01.17 implementation

INV-02 now requires authoritative root-manifest and lock-slot scope reconciliation (`npm-scope-reconciliation-v1`) alongside `npm-input-validation-v2` and canonical inventory digest parity. Conflicting root or lock-slot scopes fail closed as `NOT_VERIFIED` with unknown component scope. INV-01, INV-03, FR-04, and FR-05 remain preserved. [Phase 01.17 regression results](PHASE_01_17_REGRESSION_RESULTS.md)

## Phase 01.19 manifest-presence & scope v2 update

INV-02 now requires `npm-scope-reconciliation-v2` alongside `npm-input-validation-v2` and canonical inventory digest parity on reconciled `package.json` + `package-lock.json` inputs (or standalone `EMPTY_MANIFEST_VALID` `package.json`). Empty `{}` or empty-map manifests with nonempty lockfile root declarations fail closed (`LOCKFILE_CONTRADICTORY`), malformed manifests clear component scopes to `None`, absent-manifest lockfile-only inventories withhold `scope_validation` and fail mandatory SBOM coverage, and prior `npm-scope-reconciliation-v1` records remain ineligible. [Phase 01.19 regression results](PHASE_01_19_REGRESSION_RESULTS.md)
