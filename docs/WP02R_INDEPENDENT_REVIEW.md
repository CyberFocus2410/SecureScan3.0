# WP-02R Independent Capability & Assessment Completeness Review

- **Reviewed Branch:** `wo/wp02-capability-completeness`
- **Reviewed Candidate Commit:** `e709c3254c34aa91909cf0597558bcd6c4689fed`
- **Accepted WP-01 Code Ancestor:** `1f04b838c55460abaa429ac3c00f34eb6ce0f65a` (verified ancestor)
- **WP-01BR Acceptance Record:** `4fc7d419b2b9b73ed7bfe9d80fe89cd7b5323773` (verified ancestor)
- **Candidate Manifest Integrity:** `27 / 27` SHA-256 digests and byte sizes matched (`0` mismatches)
- **Application Source Modified During Review:** None (`0` source edits)
- **Final Disposition:** **`WP02_BLOCKED`**

---

## 1. Executive Summary

While WP-02 introduced a strong structural foundation (`capabilities.py`, `offline_intel.py`, `evidence_bridge.py`, multi-dimensional `ToolHealthPage`, synchronized `engine-registry/registry.json`, and preserved all WP-01 security boundaries and 983 passing baseline tests), independent live execution and code inspection demonstrated **6 Blocking implementation defects** and **1 Major defect** that cause real vulnerabilities to be silently lost, mask fatal container/CLI crashes as `COMPLETED (0 findings / Pass)`, overstate `VERIFIED` and `OPERATIONAL` capability states, and leave `evidence_bridge.py` disconnected from actual finding persistence.

---

## 2. Consolidated Defect Ledger

### BLOCKER-01 — `PsalmAdapter` Silently Drops Real PHP Taint Findings (Misreported as Native Limitation)
- **Location:** `backend/app/scanners/wave3_sidecars.py` (`PsalmAdapter.build_command`, `acceptable_exit_codes = (0, 1, 2)`)
- **Demonstrated Root Cause:** `PsalmAdapter.build_command()` hardcodes `<ignoreFiles><directory name="/repo/vendor"/></ignoreFiles>` in `/tmp/psalm.xml`. When a repository has no `vendor/` directory, Psalm exits with **`rc=1`** and `stderr`: `Problem parsing /tmp/psalm.xml: In <projectFiles>: Could not resolve config path to /repo/vendor`. Because `acceptable_exit_codes` includes `1`, `_CliScannerBase.execute()` classifies the config error as `COMPLETED` with `0 findings` (`Pass`).
- **Proof:** Running `psalm --taint-analysis --output-format=json --no-cache` inside `securescan-lang:local` on the exact same 3-line PHP fixture (`$id = $_GET['id']; echo $id;`) without the nonexistent `vendor` entry returned **`rc=2`** and detected **`TaintedHtml`** (`Detected tainted HTML`, line 3).
- **Required Fix:** Only emit `<ignoreFiles><directory name=".../vendor"/></ignoreFiles>` when `(worktree_dir / "vendor").is_dir()`, remove `1` from `acceptable_exit_codes` (or treat non-JSON stdout on `rc=1` as `FAILED`/`EXECUTION_FAILURE`), and verify `PsalmAdapter` detects `TaintedHtml` in live Docker.

### BLOCKER-02 — `ScancodeAdapter` Masks Fatal `libmagic` Container Crash as `COMPLETED (0 Findings / Pass)`
- **Location:** `backend/app/scanners/wave3_sidecars.py` (`ScancodeAdapter.build_command`) & `securescan-sast-heavy:local`
- **Demonstrated Root Cause:** Running `scancode -l --json-pp /tmp/sc.json /repo/LICENSE` in `securescan-sast-heavy:local` crashes unconditionally with **`Exception: libmagic not found. Please refer to the scancode-toolkit documentation on how to install libmagic for your operating system.`** (`exit 1`). `ScancodeAdapter.build_command()` appends `>/dev/null 2>&1 || true; cat /tmp/sc.json 2>/dev/null || echo "{}"`, which converts a fatal crash into `rc=0`, `stdout="{}"`, `status="COMPLETED"`, `0 findings`, and canonical state `Pass` — violating `AGENTS.md` Invariants #1 and #2.
- **Required Fix:** Remove `>/dev/null 2>&1 || true` error suppression so CLI/container crashes propagate as `FAILED` (`Error`), and either install `libmagic1` in `securescan-sast-heavy:local` and verify real license detection OR mark `scancode` `CONFIGURATION_REQUIRED` / `ERROR` until `libmagic` is installed. Never emit `Pass` on crash.

### BLOCKER-03 — `TalismanAdapter` Uses Invalid Flag `--reportdirectory` & Masks Crash as `COMPLETED (0 Findings)`; `CodeqlAdapter` Never Mounts `CODEQL_QUERY_PACK_PATH`
- **Locations:** `backend/app/scanners/wave1_tools.py` (`TalismanAdapter.build_command`), `backend/app/scanners/wave3_sidecars.py` (`CodeqlAdapter.execute`)
- **Demonstrated Root Causes:**
  1. `talisman` v1.37.0 in `securescan-012b-static:local` rejects `--reportdirectory` with **`unknown flag: --reportdirectory`**. Because `TalismanAdapter.build_command()` wraps the call with `>/dev/null 2>&1 || true; cat /tmp/talisman_rep/report.json 2>/dev/null || echo '{}'`, scanning a real `.git` repo with a committed RSA private key (`id_rsa`) returned `COMPLETED` with `0 findings` — while `talisman` was simultaneously labeled `VERIFIED`!
  2. `CodeqlAdapter.build_command()` references `/intel/codeql-packs` in Docker, but `CodeqlAdapter.execute()` never attaches `cache_volume = f"{pack_path}:/intel/codeql-packs:ro"` to `docker_opts`, so configured local query packs cannot be read inside the container.
- **Required Fix:** Fix `TalismanAdapter` to use valid `talisman` v1.37.0 flags without error swallowing (`|| true`) and verify live secret detection against a `.git` fixture; mount `CODEQL_QUERY_PACK_PATH` read-only at `/intel/codeql-packs:ro` in `CodeqlAdapter` (passing a per-call `docker_opts` copy).

### BLOCKER-04 — Unsubstantiated `VERIFIED` Classifications & Parser-Less (`PARTIAL_PARSER`) Tools Marked `OPERATIONAL`
- **Locations:** `backend/app/scanners/capabilities.py` (`BENCHMARK_VERIFIED_TOOLS`), `backend/app/scanners/tool_catalog.py` (`evaluate_entry_status`)
- **Demonstrated Root Causes:**
  1. `BENCHMARK_VERIFIED_TOOLS` hardcodes 20 tools (yielding `15 VERIFIED` in `WP02_TOOL_CAPABILITY_MATRIX.json`), including `psalm`, `scancode`, and `talisman` (all 3 broken in live Docker) plus 8 tools (`semgrep`, `gitleaks`, `trufflehog`, `detect-secrets`, `syft`, `hadolint`, `checkov`, `ruff-security`) with no WP-02 benchmark runs recorded in `WP02_BENCHMARK_RESULTS.md`.
  2. `dive`, `falcoctl`, and `osquery-posture` have `implementation_completeness="PARTIAL_PARSER"` (no `parse_output()` method; they unconditionally return `[]`), yet `evaluate_entry_status()` classifies all 3 as `OPERATIONAL` (`LIVE`).
- **Required Fix:** Restrict `VERIFIED` strictly to tools with traceable, passing positive+negative benchmark evidence (with exact test/fixture/version citations). Classify CLI tools without finding parsers (`dive`, `falcoctl`, `osquery-posture`) as `READINESS_ONLY` (or implement real parsers and verify them).

### BLOCKER-05 — `evidence_bridge.py` Is Disconnected From Actual Scanner Persistence
- **Location:** `backend/app/scanners/evidence_bridge.py`, `backend/app/workers/audit_worker.py`
- **Demonstrated Root Cause:** `Select-String` across `backend/app/` confirms `normalize_execution_result_to_evidence()` has **zero callers** outside `test_wp02_capability_registry.py`. Actual persisted findings from `audit_worker.py` do not flow through `evidence_bridge.py` and do not persist `native_severity`, `evidence_digest`, or `execution_receipt_ref`.
- **Required Fix:** Integrate `normalize_execution_result_to_evidence()` into the `audit_worker.py` / persistence path (or persist its provenance, native severity, receipt reference, and dedupe digest onto persisted findings/evidence) and add an integration test verifying actual DB-persisted findings from a controlled assessment.

### BLOCKER-06 — `offline_intel.py` Only Gates 1 of 7 Offline SCA Tools & Omits Publisher-Authenticity Caveat
- **Locations:** `backend/app/scanners/offline_intel.py`, `backend/app/scanners/extended_tools.py`, `backend/app/scanners/wave1_tools.py`, `backend/app/scanners/wave3_sidecars.py`
- **Demonstrated Root Cause:** `OFFLINE_INTEL_DATASET_BY_TOOL` lists 8 SCA tools (`dependency-check`, `osv-scanner`, `trivy`, `grype`, `cargo-audit`, `bundler-audit`, `pip-audit`, `govulncheck`), but only `DependencyCheckAdapter` sets `require_offline_intel = True`. The other 6 CLI SCA adapters (`trivy`, `grype`, `pip-audit`, `cargo-audit`, `govulncheck`, `bundler-audit`) remain `require_offline_intel = False` and report `OPERATIONAL` (`LIVE`) even when no offline vulnerability DB snapshot exists. Additionally, `offline_intel.py` should explicitly record that SHA-256 manifest digest verification proves snapshot integrity only, not authenticated upstream publisher identity.
- **Required Fix:** Enforce honest offline snapshot gating or explicit image-bundled DB provenance verification across all offline SCA adapters (reporting `CONFIGURATION_REQUIRED` / `NOT_VERIFIED` when no verified DB is present) and document/encode publisher-authenticity vs SHA-256 integrity clearly.

### MAJOR-01 — `LicensePolicyAdapter` Tier Move to `DEEP` & Lower-Tier Omission Reporting
- **Locations:** `backend/app/scanners/wave1_tools.py`, `backend/app/scanners/tool_catalog.py`, `backend/app/workers/audit_worker.py`
- **Finding:** `LicensePolicyAdapter` was moved from `STANDARD` to `DEEP` to avoid failing `test_phase015_blockers.py` (`assert result["total_findings"] == 0`), without documenting tier resource/scope rationale or recording omitted `DEEP` tools in `QUICK`/`STANDARD` audit coverage metadata.
- **Required Fix:** Document explicit tier assignment criteria (`QUICK` / `STANDARD` / `DEEP`) and ensure lower-tier audit coverage metadata explicitly records omitted higher-tier tools so unexecuted controls never appear passed.

---

## 3. Verified Non-Regressed Areas

- **WP-01 Security Boundaries Preserved:** `test_wp01b_egress_policy.py` (`8/8`), `test_zero_active_engines_all_entrypoints.py` (`6/6`), `0` default `active` engines in `engine-registry/registry.json`, `H-013` preserved as `CONFIGURATION_REQUIRED`.
- **OpenAPI & Frontend:** `test_phase026_openapi_contract.py` (`4/4` passed, `-W error`), `ToolHealthPage.tsx` renders multi-dimensional capability states without redesigning the 13 WP-03 subsystem placeholders.
- **Full Baseline Integrity:** Reviewed candidate matches `e709c3254c34aa91909cf0597558bcd6c4689fed` with `27/27` manifest SHA-256 matches and prior verified `983 passed, 22 deferred, 0 failed, 0 warnings`.
