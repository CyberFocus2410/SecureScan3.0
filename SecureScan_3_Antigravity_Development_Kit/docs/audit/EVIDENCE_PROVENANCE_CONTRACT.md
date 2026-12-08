# Evidence provenance contract

Recorded execution status is immutable audit history. The shared classification carries historical state, execution support, recognized engine and known version, and eligibility for current assurance. It is intentionally possible to have a recorded COMPLETED status with ineligible evidence. Historical and fallback results remain inspectable without being counted as verified.

- Scanner-run responses retain raw recorded scanner, version and status for compatibility. The accompanying evidence classification supplies the current presentation policy. Reports apply the same classifier, and PDF scanner rows explicitly identify unverified results.
- Findings, audit summaries, security coverage, DPDP readiness snapshots, audit comparisons and regenerated reports/exports carry evidence context. Original artifact bytes are not regenerated.
- Audit Progress renders success only when the scanner-run classification explicitly permits current assurance. Historical and unsupported runs display their recorded status with an explanation.
- Current status alone is insufficient. A known engine and version, matching current execution provenance, completed status and no incompatible fallback/failed external status are required for scanner assurance eligibility.

Mocked OSV contracts verify attribution only. Live external OSV and full browser workflows remain unverified.

## Phase 01.9 authority and export contract

Assurance eligibility requires the scanner reference accepted by coverage reconciliation. A result's recorded status, pipeline marker or self-described evidence neither bypasses linkage nor overrides a conflict. Finding-level classification uses only the accepted scanner reference recorded with the source evidence. Old or absent links remain ineligible. Regenerated CycloneDX puts provenance in metadata properties and SPDX places it in a document annotation. Both omit unknown project versions and publish scope and coverage limitations. [Regression results](PHASE_01_9_REGRESSION_RESULTS.md)

## Phase 01.13 npm input provenance

The npm strict-input marker covers the completed inventory and is attached to the fingerprint of each validated npm input. Existing npm records lacking the v2 strict-input marker remain inspectable with unverified mandatory coverage. Original artifact bytes remain intact. Shared reconciliation governs regenerated SBOM exports and standalone CI. [Strict input contract](STRICT_DEPENDENCY_INPUT_CONTRACT.md)

## Phase 01.15 implementation

Regenerated evidence goes through the same canonical snapshot and reconciliation. Unknown legacy component scope stays unknown, and loss of persisted scope cannot produce current SBOM assurance. Existing report bytes remain intact. [Persistence contract](SBOM_COMPONENT_PERSISTENCE_CONTRACT.md)

## Phase 01.17 scope reconciliation provenance

Completed npm inputs now carry `scope_validation=npm-scope-reconciliation-v1` alongside `input_validation=npm-input-validation-v2` and `component_inventory_sha256`. Contradictory root or lock-slot scopes clear component scope to unknown (`None`) and withhold both markers so exports report `eligible_for_current_assurance: false`. Prior v2-only records remain inspectable without current assurance. [Scope reconciliation contract](DEPENDENCY_SCOPE_RECONCILIATION_CONTRACT.md)

## Phase 01.19 manifest-presence & scope v2 provenance

Completed reconciled npm inputs now emit `scope_validation=npm-scope-reconciliation-v2`. Lockfile-only inventories (absent `package.json`) omit `scope_validation`, malformed `package.json` inputs clear all component scopes to `None`, and prior `npm-scope-reconciliation-v1` records remain inspectable with `eligible_for_current_assurance: false`. [Manifest-presence contract](MANIFEST_PRESENCE_RECONCILIATION_CONTRACT.md)
