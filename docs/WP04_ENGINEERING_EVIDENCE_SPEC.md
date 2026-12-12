# WP-04 — Engineering Evidence & Atlas Integration Specification

**Modules:** `backend/app/engineering/contracts.py`, `backend/app/engineering/orchestrator.py`, `backend/app/models/atlas.py`

## 1. Strict Separation from Cybersecurity Findings

Engineering diagnostics are stored in the Universal Evidence Engine (`FindingModel` + `EvidenceModel`) with explicit non-security typing so they cannot be confused with vulnerabilities or inflate/deflate security posture:
- `EngineeringDiagnostic.is_security_vulnerability`: `Literal[False]` (Pydantic `ConfigDict(extra="forbid")`).
- `EngineeringStageResult.security_pass_implied`: `Literal[False]`.
- `EngineeringAssessmentSummary.security_pass_implied`: `Literal[False]`.
- `EvidenceModel.raw_data` always records:
  - `engine_id` (`E02`–`E05`)
  - `tool`, `tool_version`, `rule_id`, `diagnostic_category`
  - `is_security_vulnerability: false`
  - `native_severity`, `source_revision`
  - `evidence_digest` (canonical SHA-256 over sorted JSON of `{engine_id, rule_id, file_path, start_line, snippet}`)
  - `scanner_execution_ref` (authoritative execution receipt reference)
- `EvidenceModel.tier`: `E1_SOURCE_CODE` for `E01`–`E03`, `E5_RUNTIME_TEST` for `E04`–`E05`.

## 2. Canonical Outcome Vocabulary (`EngineeringOutcome`)

| Outcome | Meaning | Never Implies Security Pass |
|---|---|---|
| `COMPLETED_CLEAN` | Applicable analysis completed with 0 diagnostics | Yes |
| `COMPLETED_WITH_FINDINGS` | Applicable analysis completed and detected defects | Yes |
| `BUILD_FAILURE` | Customer build failed (`customer_defect`) | Yes |
| `RUNTIME_FAILURE` | Customer startup/health check failed (`customer_defect`) | Yes |
| `TEST_FAILURE` | Customer test suite reported failures/errors (`customer_defect`) | Yes |
| `NO_TESTS_DISCOVERED` | Zero test files/cases found (never `COMPLETED_CLEAN`) | Yes |
| `UNSUPPORTED_LANGUAGE` | No applicable source files for this engine | Yes |
| `ISOLATION_UNAVAILABLE` | Dedicated microVM runtime not available (fail-closed) | Yes |
| `DEPENDENCY_UNAVAILABLE` | Required offline dependency cache unavailable | Yes |
| `TIMEOUT` | Wall-clock deadline exceeded | Yes |
| `INFRASTRUCTURE_ERROR` | Tool/parser/runtime infrastructure error | Yes |

## 3. Lease Fencing (`persist_engineering_evidence_and_atlas`)

Before writing any `FindingModel`, `EvidenceModel`, `AtlasNode`, or `AtlasEdge` row:
- Checks `if not lease_valid: raise PermissionError("LEASE_FENCING_VIOLATION: Stale worker lease cannot persist engineering evidence.")`.
- Stale or superseded worker attempts write **zero** rows.

## 4. Atlas Knowledge Graph Integration

When `organization_id` and `project_id` are present and `lease_valid=True`, `persist_engineering_evidence_and_atlas()` upserts tenant-scoped Atlas records with non-empty provenance:
- **`AtlasNode` (`application`):** `node_key=f"application:{project_id}"`, `extractor="wp04_engineering_discovery"`, SHA-256 `digest`, `metadata_json={"observed_languages": [...]}`.
- **`AtlasNode` (`build_config`):** One per observed manifest file (up to 15), linked via `AtlasEdge(relation_type="uses_build_config", label="observed")`.
- **`AtlasNode` (`test_artifact`):** One per observed test file (up to 15), linked via `AtlasEdge(relation_type="has_test_artifact", label="observed")`.
- All nodes and edges enforce `ForeignKeyConstraint(["project_id", "organization_id"], ["projects.id", "projects.organization_id"])` and non-empty `revision`, `source_file`, `line_range`, `extractor`, `digest`.

## 5. Parser-Boundary Secret Redaction

Every diagnostic `redacted_snippet`, error message, build log excerpt, runtime crash log, and JUnit failure trace passes through `app.core.security.redact_text()` before persistence or API serialization.
