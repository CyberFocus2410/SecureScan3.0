# WP-02 Standardized Scanner Adapter Contract

**Module:** `backend/app/scanners/capabilities.py`, `backend/app/scanners/base.py`, `backend/app/scanners/extended_tools.py`, `backend/app/scanners/evidence_bridge.py`  
**Branch:** `wo/wp02-capability-completeness`

---

## 1. Declarative `AdapterContract`

Every scanner adapter (`BaseScannerAdapter`, `_CliScannerBase`, `BuiltinAnalyzerBase`) exposes `.contract() -> AdapterContract` declaring:

| Field | Semantics |
|---|---|
| `tool_id` / `display_name` / `version` | Stable identifier, UI label, and pinned adapter/tool version. |
| `engine_id` | Authoritative 24-engine mapping (`E01`–`E24`) via `resolve_engine_id()`. |
| `category` / `mode` / `tier` | Functional domain, execution mode (`static`, `builtin`, `dast`, `credentialed`, `enrichment`), and intensity tier (`QUICK`, `STANDARD`, `DEEP`). |
| `supported_operations` | Explicit list of supported assessment operations (e.g. `semantic_sast`, `sbom_validation`, `license_inventory`). |
| `input_requirements` / `applicable_languages` / `applicable_artifacts` | Preconditions that govern `is_applicable()`. |
| `execution_backend` | `docker_sandbox`, `docker_sidecar`, `builtin_python`, or `enrichment_pipeline`. |
| `docker_image` / `binary_name` | Container image and binary required for execution. |
| `timeout_seconds` / `memory_limit` | Enforced container resource bounds. |
| `network_policy` | `none` (default `--network=none`), `verified_egress_proxy` (requires WP-01 verified `--internal` proxy), or `ssrf_guarded_http`. |
| `credential_requirements` | Required environment variables passed via `-e VAR` (never `-e VAR=value`). |
| `offline_intel_dataset` | Required offline vulnerability intelligence snapshot ID (e.g. `nvd_dc`, `osv`, `trivy_db`, `grype_db`), if applicable. |
| `output_schema` / `acceptable_exit_codes` / `parser_available` | Expected output format (`sarif`, `json`, `jsonl`, `text`, `builtin_findings`, `enrichment`), valid exit codes, and whether a real finding parser is implemented. |
| `readiness_only` | When `True`, `_CliScannerBase.execute()` refuses to return `COMPLETED` or emit findings (`NOT_VERIFIED` / `READINESS_ONLY`). |
| `evidence_requirements` / `known_limitations` | Mandatory provenance fields and explicit coverage limitations. |

---

## 2. Fail-Closed Execution Gate Order (`_CliScannerBase.execute`)

1. **Gate 0 — Readiness-Only Guard:** If `readiness_only=True`, immediately return `NOT_VERIFIED` (`READINESS_ONLY`), zero findings, canonical evidence state `Not Verified`.
2. **Gate 1 — Target Ownership Verification:** If `requires_verified_target=True` and `context["target_verified"] is not True`, return `NOT_APPLICABLE` (`TARGET_NOT_VERIFIED`).
3. **Gate 2 — Applicability:** If `is_applicable()` returns `False`, return `NOT_APPLICABLE` (`APPLICABLE_FILES_ABSENT`).
4. **Gate 3 — Credentials:** If any `required_env` is unset/empty, return `NOT_VERIFIED` (`CREDENTIALS_NOT_CONFIGURED`).
5. **Gate 3b — Offline Intelligence Snapshot:** If `require_offline_intel=True`, verify snapshot manifest, SHA-256 integrity, and freshness via `inspect_snapshot()`. Missing/corrupt snapshots fail closed with `NOT_VERIFIED` (`MISSING_VULN_DB_SNAPSHOT` / `INVALID_VULN_DB_SNAPSHOT`). Valid snapshots attach read-only volume mounts (`:ro`) and snapshot provenance in `evidence_metadata`.
6. **Gate 4 — Image & Binary Availability:** Verify Docker image & binary (or host fallback only where permitted in dev). Missing binary returns `NOT_VERIFIED` (`MISSING_CLI`).
7. **Gate 5 — Isolated Execution & Parser Boundary:** Execute under WP-01 `ExecutionContext`, `--network=none` (or verified `--internal` proxy), resource caps, and timeout. Wrap `parse_output()` in structured error handling (`INVALID_OUTPUT` -> `FAILED` / `Error`), preserve `native_severity` separately from normalized severity, and redact all snippets/descriptions at the parser boundary (`[REDACTED:<type>]`).

---

## 3. Standardized 12-Outcome Classification (`AssessmentOutcome`)

| Outcome | Trigger | Canonical Evidence State |
|---|---|---|
| `MISSING_BINARY` | `MISSING_CLI`, `MISSING_BINARY`, `MISSING_IMAGE` | `Not Verified` |
| `MISSING_ARTIFACT` | `MISSING_ARTIFACT`, `NO_LOCKFILE`, `NO_SBOM`, `NO_BUILD_ARTIFACT` | `Not Applicable` |
| `UNSUPPORTED_LANGUAGE` | `APPLICABLE_FILES_ABSENT`, `UNSUPPORTED_LANGUAGE`, `TARGET_NOT_VERIFIED` | `Not Applicable` |
| `MISSING_CONFIGURATION` | `MISSING_VULN_DB_SNAPSHOT`, `MISSING_QUERY_PACK`, `READINESS_ONLY`, `EXECUTION_DISABLED` | `Not Verified` |
| `MISSING_CREDENTIALS` | `CREDENTIALS_NOT_CONFIGURED`, `MISSING_CREDENTIALS` | `Not Verified` |
| `NETWORK_POLICY_BLOCKED` | `NETWORK_POLICY_BLOCKED`, `EGRESS_DENIED` | `Not Verified` |
| `TIMEOUT` | Exit `124` / `-9` / `TIMEOUT` | `Error` |
| `CANCELLED` | `CANCELLED`, `JOB_CANCELLED` | `Not Verified` |
| `INVALID_OUTPUT` | Parser exception or malformed tool output | `Error` |
| `EXECUTION_FAILURE` | Unexpected non-zero exit or runtime failure | `Error` |
| `COMPLETED_WITH_FINDINGS` | `COMPLETED` with `len(raw_findings) > 0` | `Fail` |
| `COMPLETED_NO_FINDINGS` | `COMPLETED` with `len(raw_findings) == 0` (never for readiness-only) | `Pass` |

> **Honesty Invariant:** `COMPLETED_NO_FINDINGS` records only that the specific executed tool reported zero matches within its supported ruleset and inputs; it is never represented as proof of absence of vulnerabilities.
