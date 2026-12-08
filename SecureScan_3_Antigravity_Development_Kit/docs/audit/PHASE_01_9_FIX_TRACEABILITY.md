# Phase 01.9 fix traceability

## FIX-01 - Cold CI dependency cycle

- **Location and cause.** `cli/ci_gate.py` imported the assessment evaluator and evidence service, which loaded the eager schema package. `schemas/audit.py` then requested a still-initializing service.
- **Application change.** Foundational enums and pure classification moved to `core/domain_enums.py` and `core/evidence.py`. Schema enum imports and public evidence-service imports remain compatible. API models depend on core types. The evidence serializer and assessor share the core predicate.
- **Verification.** Actual `python -m app.cli.ci_gate --help` moved from exit 1 before argument parsing to exit 0. Tracked fresh-process tests import each of the provenance, outcome, CLI and web modules and run complete, incomplete and historical CI decisions. Expected exits 0, 1 and 1 were observed.
- **Disposition.** Implemented. CI fixtures contain synthetic evidence and do not establish live scanner capability.

## FIX-02 - Nonempty SBOM persistence

- **Location and cause.** `services/sbom.py` passed an unmapped `cve_count` keyword to `SbomComponentModel`, which stores `vulnerabilities_count`.
- **Application change.** The writer uses the mapped field, accepts the prior input alias for compatibility and rolls back the entire batch on any preparation or persistence error. Migration 008 and the database schema are unchanged.
- **Verification.** The independent valid-nonempty probe previously raised TypeError and now passes through the original writer. Regressions verify ownership, version, count, two export formats and batch rollback. Existing actual worker orchestration now persists a nonempty synthetic dependency with inert scanner adapters.
- **Disposition.** Implemented within tested database scope. Neither fixtures nor the application installed any assessed dependency.

## FIX-03 - Contradictory dependency resolution

- **Location and cause.** `services/sbom.py` reduced npm requirements to names. A different locked exact version could count as complete.
- **Application change.** The parser retains declared requirements, validates npm v2/v3 package-lock versions with `semantic-version==2.10.0`, and checks root, manifest and supported transitive resolutions against their package locations. Unresolved, contradictory, unsupported and malformed evidence remains incomplete or failed. The new coverage plan rejects old policy records.
- **Verification.** The unchanged contradiction probe now rejects the original mismatched evidence. Integrated parser, writer and CI tests cover exact and range matches and contradictions, missing resolution, malformed versions and locks, unsupported requirements and formats, valid empty data and partial Python requirements.
- **Disposition.** Implemented for the supported scope. Workspaces, aliases, non-registry requirements and unsupported ecosystems remain unverified. Python requirements alone do not verify transitive closure. [npm version ranges](https://docs.npmjs.com/about-semantic-versioning/) | [NpmSpec reference](https://python-semanticversion.readthedocs.io/en/latest/reference.html)

## FIX-04 - Shared scanner assurance eligibility

- **Location and cause.** `api/v1/findings.py`, `services/evidence_provenance.py` and regenerated reports relied on run metadata without requiring a matching ToolRun accepted by CI.
- **Application change.** `services/assessment_outcome.py` returns accepted scanner references with the authoritative coverage reconciliation. It verifies policy, audit membership, component and engine, version, status, non-fallback provenance and conflicts. Scanner runs, findings, audit progress payloads, reports and SARIF use the accepted references. Normalization stores the actual scanner reference with finding evidence. Earlier pipeline evidence remains historical.
- **Verification.** The original orphan run is now ineligible. API/report/CI integration covers accepted, missing, unrelated, disputed, failed and historical linkage. A finding with a valid evidence link loses eligibility across APIs and reports when that link is removed.
- **Disposition.** Implemented. Live external OSV remains unverified. Evidence without a usable historical link retains its recorded status and remains ineligible.

## FIX-05 - Truthful CycloneDX and SPDX provenance

- **Location and cause.** `api/v1/reports.py` sent a fabricated repository revision to both exporters and omitted historical/coverage context.
- **Application change.** The routes share one authorized export and coverage path. Both omit an unknown project version. CycloneDX uses metadata properties and SPDX uses a document annotation. Both record evidence status, eligibility, audited revision, pipeline revision, scope, coverage and limitations. Regenerated exports leave stored artifact bytes untouched.
- **Verification.** The historical CycloneDX probe now passes. The six format/mode integrations verify both formats with historical, incomplete and complete evidence, including nonempty stored inventory. Official JSON schemas validate all six documents. The existing historical download-byte regression remains in the full suite.
- **Disposition.** Implemented. Exported scope covers the stored root dependency inventory. [CycloneDX 1.6 schema](https://cyclonedx.org/schema/bom-1.6.schema.json) | [SPDX 2.3 schema](https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json)
