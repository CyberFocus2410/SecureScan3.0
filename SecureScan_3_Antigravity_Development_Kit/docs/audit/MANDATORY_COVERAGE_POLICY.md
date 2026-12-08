# Mandatory coverage policy

The baseline static plan is `baseline-static-v2`. Mandatory components come from a server-defined list, with DPDP and dynamic requirements derived from audited scope. Version `01.7` distinguishes current evidence from earlier pipeline records.

- Scanner completion requires an unambiguous ToolRun and the referenced ScannerRun from the same audit, with matching engine, known version, completed execution and supported provenance. A built-in fallback can report observations without satisfying external scanner coverage.
- Control completion requires the referenced persisted control results for the matching domain. Technical execution completion does not certify the controls or convert their unknown states to passes.
- The SBOM requirement covers the defined root dependency input inventory. Structural checks distinguish a valid npm v2/v3 lock, a valid empty declared set, missing inputs, unresolved declarations, unsupported formats, unreadable files and malformed data. Pinned requirements may yield component observations while transitive coverage remains unverified. The persisted counts and validated input fingerprints support the outcome. A partial output does not satisfy required coverage.
- Only the Bandit and Semgrep language-scope rules can assign NOT_APPLICABLE. Each decision carries a policy version, component, reason, validation state, pinned source revision and observed languages. Reconciliation checks it against the persisted source inventory. SBOM has no waiver.
- The worker and readers use the same reconciliation. CI independently checks audit completion, pipeline eligibility, mandatory coverage and priority thresholds. Incomplete or historical evidence returns nonzero even with zero findings.

The old Phase 01.6 complete fixture contains only completion rows. It now fails closed. Its tracked successor supplies evidence links and preserves the same success assertion.

## Phase 01.9 current contract

The current plan is `baseline-static-v3` and the pipeline evidence revision is `01.9`. Dependency-name membership alone is insufficient. Supported npm v2/v3 declarations must agree with the resolved package versions, using npm semantic range evaluation. Missing, incompatible, malformed and unsupported resolution states fail mandatory coverage. Remaining Python requirements evidence is scoped to declared pins and may be partial. Nonempty component persistence and failed-batch rollback are verified with disposable tests. [Fix traceability](PHASE_01_9_FIX_TRACEABILITY.md)

## Phase 01.11 npm evidence rule

A supported npm v2/v3 lock must pass package-slot identity validation before its version requirements can establish coverage. A valid parsed lock records `npm-lock-identity-v1` alongside the input fingerprint. Prior npm lock records without the marker count as unverified for mandatory SBOM coverage. Existing empty-manifest evidence follows the existing coverage rule. [Phase 01.11 implementation](../phase-reports/PHASE_01_11_BASELINE_REMEDIATION.md)

## Phase 01.13 strict dependency input

Authoritative npm evidence requires raw SHA-256 and `input_validation=npm-input-validation-v2` on each supported npm input. The lock identity field alone is insufficient. The decoder rejects duplicate members at every level. The evaluator restricts accepted paths and kinds, rejects repeated input rows and requires a lock for nonempty npm manifests. Previously recorded npm evidence without v2 remains eligible for historical viewing and requires reassessment for current assurance. [Strict input contract](STRICT_DEPENDENCY_INPUT_CONTRACT.md)

## Phase 01.15 implementation

The mandatory SBOM check now requires the completed-input inventory digest to match actual persisted component fields, with known scope and positive lock-slot depth for nonempty validated inventories. A correct row count alone is insufficient. Old input proofs lack the digest and require reassessment. [Persistence contract](SBOM_COMPONENT_PERSISTENCE_CONTRACT.md)

## Phase 01.17 scope reconciliation contract

Authoritative npm evidence now requires both `input_validation=npm-input-validation-v2` and `scope_validation=npm-scope-reconciliation-v1` on supported npm inputs. Root `package.json` declarations and `package-lock.json` `packages[""]` must agree across `dependencies`, `devDependencies`, and `optionalDependencies` when `package.json` declares dependencies, lock-slot flags must not contradict the reconciled root scope, and `peerDependencies` / `peerDependenciesMeta` fail closed as `UNSUPPORTED_REQUIREMENT`. Contradictory scope clears component scopes to unknown and fails mandatory SBOM coverage. Prior v2-only npm evidence remains readable as unverified. [Scope reconciliation contract](DEPENDENCY_SCOPE_RECONCILIATION_CONTRACT.md)

## Phase 01.19 manifest-presence & scope v2 contract

Authoritative npm evidence now requires `scope_validation=npm-scope-reconciliation-v2` alongside `input_validation=npm-input-validation-v2` on reconciled `package.json` and `package-lock.json` inputs (or standalone `EMPTY_MANIFEST_VALID` `package.json`). Empty `{}` or empty-map `package.json` inputs are reconciled against `packages[""]` and fail closed on nonempty lockfile declarations or orphan `node_modules/` slots. Absent-manifest lockfile-only inventories do not emit `scope_validation` and fail mandatory SBOM coverage. Prior `npm-scope-reconciliation-v1` records remain readable as unverified. [Manifest-presence contract](MANIFEST_PRESENCE_RECONCILIATION_CONTRACT.md)
