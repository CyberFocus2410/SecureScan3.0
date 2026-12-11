# WP-02 Implementation Report — Authoritative Tool Capability Registry & Assessment Completeness

**Branch:** `wo/wp02-capability-completeness`  
**Base Accepted WP-01 Commit:** `1f04b838c55460abaa429ac3c00f34eb6ce0f65a` (WP-01BR Acceptance Record: `4fc7d419b2b9b73ed7bfe9d80fe89cd7b5323773`)  
**Disposition:** `WP02_IMPLEMENTED_READY_FOR_REVIEW`

---

## 1. Executive Summary

WP-02 replaces single-dimensional `"LIVE"` capability reporting across the 105-tool catalog with an authoritative, 8-dimension capability model, standardized `AdapterContract` and 12-outcome execution classification, upgraded assessment adapters, versioned offline vulnerability intelligence, normalized finding/evidence provenance, 24-engine registry synchronization, and an updated `ToolHealthPage` capability matrix UI.

All accepted WP-01 execution security boundaries (`ExecutionContext`, `--network=none`, verified `--internal` egress proxy enforcement, `H-013` `CONFIGURATION_REQUIRED`, Compose worker `UNAVAILABLE`, 0 active default engines in `engine-registry/registry.json`, and all 22 Class B/C controlled deferrals) remain strictly preserved.

---

## 2. Key Architectural & Code Changes

| Area | Files Modified / Added | Summary |
|---|---|---|
| **Multi-Dimensional Capability Semantics** | `backend/app/scanners/capabilities.py`, `backend/app/scanners/tool_catalog.py` | Separated 8 independent dimensions (`registration`, `installation`, `implementation_completeness`, `infrastructure_readiness`, `credential_readiness`, `target_applicability`, `execution_status`, `verification_coverage`) and 12 explicit `CapabilityState` values. Eliminated misleading `LIVE` reporting for readiness-only, network-blocked, credential-missing, and DB-missing tools. Reconciled 105 tools under local Docker + deny egress to **`15 VERIFIED`, `64 OPERATIONAL` (`79` honest `LIVE`), `13 BLOCKED`, `10 CREDENTIALS_REQUIRED`, `2 CONFIGURATION_REQUIRED`, `1 READINESS_ONLY`, `0 NOT_IMPLEMENTED`**. |
| **Standardized Adapter Contracts & 12 Outcomes** | `backend/app/scanners/base.py`, `backend/app/scanners/extended_tools.py` | Added declarative `AdapterContract` on `BaseScannerAdapter`, `_CliScannerBase`, and `BuiltinAnalyzerBase`, plus `AssessmentOutcome` (12 outcomes) and `classify_execution_outcome()`. Added Gate 0 (`readiness_only` refusal), Gate 3b (offline intelligence verification), structured parser error handling (`INVALID_OUTPUT`), and `native_severity` preservation. |
| **8 Readiness-Only Adapters Completed** | `backend/app/scanners/wave1_tools.py`, `backend/app/scanners/wave3_sidecars.py` | Upgraded `TalismanAdapter` (removed host `--version` fallback), `LicensePolicyAdapter` (deterministic manifest/lockfile license inventory & SPDX/copyleft policy evaluation), `BomctlAdapter` (CycloneDX/SPDX schema & PURL validation; explicitly documented as SBOM validation, not CVE detection), `CodeqlAdapter` (interpreted-language DB create/analyze with `CODEQL_QUERY_PACK_PATH`; fails closed with `MISSING_QUERY_PACK` when absent; never runs repo build scripts), `DependencyCheckAdapter` (wired to verified offline `nvd_dc` snapshot; fails closed with `MISSING_VULN_DB_SNAPSHOT`), `ScancodeAdapter` (scans all discovered targets + license inventory, removed `--version` fallback), `PsalmAdapter` (removed `--version` fallback), and `PromptfooAdapter` (deterministic offline `promptfooconfig.yaml` safety/secret/provider auditor). Also removed host `-version` fallback in `SpotBugsAdapter` and honestly marked `JoernAdapter` as `readiness_only=True`. |
| **Credential-Gated Connectors** | `backend/app/scanners/wave4_integrations.py` | Replaced `--version`/`--help` stubs in `SteampipeAdapter`, `CartographyAdapter`, and `GarakAdapter` with scoped read-only/bounded commands and real JSON/JSONL parsers; added `SocketCliAdapter.parse_output()`. All 10 credentialed adapters fail closed with `CREDENTIALS_NOT_CONFIGURED` when env vars are unset and `NETWORK_POLICY_BLOCKED` when egress proxy is unavailable. |
| **Offline Dependency Intelligence** | `backend/app/scanners/offline_intel.py` | Implemented approved dataset registry (`osv`, `trivy_db`, `grype_db`, `nvd_dc`, `rustsec`, `ruby_advisory_db`, `go_vulndb`), SHA-256 manifest verification, path-traversal protection, staleness reporting, and read-only container mount specs (`:ro`). |
| **Normalized Finding & Evidence Bridge** | `backend/app/scanners/evidence_bridge.py` | Added `normalize_execution_result_to_evidence()` preserving tool identity/version, `native_severity` separately from `normalized_severity`, tenant/project ownership, source revision, execution receipt ref, parser-boundary secret redaction, SHA-256 dedupe & evidence digest, and strict refusal to emit findings from `READINESS_ONLY` runs. |
| **24-Engine Registry Sync** | `engine-registry/registry.json`, `backend/app/execution/engine_registry.py`, `backend/app/api/v1/platform.py`, `frontend/src/types/openapi.generated.ts` | Added `adapters`, `limitations`, and `summarize_runtime_capabilities()` across all 24 engines (`E01`–`E24`), preserving `0` default `active` engines and `unavailable` status for `E02`–`E05`, `E07`, `E09`, `E13`, `E14`, `E16`, and `E17`–`E21`. Regenerated OpenAPI TypeScript contract. |
| **Tool Health & Capability UI** | `frontend/src/services/api.ts`, `frontend/src/pages/Admin/ToolHealthPage.tsx` | Updated `ToolHealthPage` to display multi-dimensional capability counts (`Verified`, `Operational`, `Installed`, `Config Required`, `Credentials Required`, `Blocked`, `Readiness Only`), category + capability-state filters, engine ID, tool version, execution backend, and verification coverage. |
| **Tracked Regression Tests** | `backend/tests/unit/test_wp02_capability_registry.py` | Added 11 focused WP-02 tests covering all new modules, contracts, upgraded adapters, credentialed connectors, offline intel integrity/staleness, evidence bridge, and 24-engine sync. |

---

## 3. Preserved Limitations & Human-Required Items

- **H-013 (`CONFIGURATION_REQUIRED`):** External cloud infrastructure, TLS termination, production secrets, and verified egress proxy remain human-provisioned.
- **Network-Dependent Scanners (`13 BLOCKED`):** Remain fail-closed under `SCANNER_NETWORK_POLICY_MODE=deny` until a verified internal egress proxy is provisioned.
- **Credential-Gated Connectors (`10 CREDENTIALS_REQUIRED`):** Remain fail-closed until operator-configured read-only credentials are supplied.
- **Configuration-Required Offline Assets (`2 CONFIGURATION_REQUIRED`):** `codeql` requires a licensed local query pack (`CODEQL_QUERY_PACK_PATH`); `dependency-check` requires an out-of-band offline NVD snapshot (`nvd_dc`).
- **Readiness-Only (`1 READINESS_ONLY`):** `joern` remains `READINESS_ONLY` until automated CPG vulnerability query rules are authored.
- **Unwired Engines (`E02`–`E05`, `E17`–`E21`):** Preserved as `unavailable` with explicit limitations; compiled repository builds remain deferred to WP-04.
