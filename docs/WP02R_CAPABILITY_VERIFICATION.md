# WP-02R Independent Capability Verification

- **Candidate:** `e709c3254c34aa91909cf0597558bcd6c4689fed` (`wo/wp02-capability-completeness`)
- **Tool Count:** `105` registered entries, `105` unique IDs (`0` duplicates, `0` `NOT_IMPLEMENTED`)
- **Disposition:** **`WP02_BLOCKED`** (see `BLOCKER-01`..`BLOCKER-06` in `docs/WP02R_INDEPENDENT_REVIEW.md`)

---

## 1. Reconciliation of Reported 105-Tool Counts vs Independent Findings

| Reported State | Reported Count | Independent Review Verdict |
|---|---:|---|
| `VERIFIED` | `15` | **OVERSTATED (`BLOCKER-04`)** — Only `5` tools (`bandit`, `custom`, `license-checker`, `bomctl`, `promptfoo`) passed WP-02 positive+negative benchmarks; `psalm` and `scancode` failed (`FN=1` due to implementation/image defects); `talisman` failed live review (`unknown flag: --reportdirectory`); `8` others (`semgrep`, `gitleaks`, `trufflehog`, `detect-secrets`, `syft`, `hadolint`, `checkov`, `ruff-security`) have no traceable WP-02 benchmark evidence linked. |
| `OPERATIONAL` | `64` | **OVERSTATED (`BLOCKER-04`, `BLOCKER-06`)** — Includes `3` CLI tools with no finding parser (`dive`, `falcoctl`, `osquery-posture`: `PARTIAL_PARSER`) that unconditionally return `[]`, plus `6` offline SCA tools (`trivy`, `grype`, `pip-audit`, `cargo-audit`, `govulncheck`, `bundler-audit`) with `require_offline_intel=False` despite declaring offline vulnerability datasets. |
| `BLOCKED` | `13` | **VERIFIED ACCURATE** — Network-dependent scanners properly blocked under `SCANNER_NETWORK_POLICY_MODE=deny`. |
| `CREDENTIALS_REQUIRED` | `10` | **VERIFIED ACCURATE** — All 10 credentialed adapters fail closed with `CREDENTIALS_NOT_CONFIGURED` when env vars are unset. |
| `CONFIGURATION_REQUIRED` | `2` | **PARTIALLY ACCURATE** — `codeql` (`MISSING_QUERY_PACK`) and `dependency-check` (`MISSING_VULN_DB_SNAPSHOT`) accurately fail closed, though `scancode` (missing `libmagic`) and un-snapshotted offline SCA tools are missing from this bucket. |
| `READINESS_ONLY` | `1` | **UNDERSTATED** — `joern` is accurately `READINESS_ONLY` and refuses to emit findings, but parser-less CLI tools (`dive`, `falcoctl`, `osquery-posture`) are not classified `READINESS_ONLY`. |

---

## 2. Independent Verification of 12 Upgraded Adapters

| Adapter | Claimed Upgrade | Independent Result | Status |
|---|---|---|---|
| `license-checker` | Builtin manifest/lockfile license inventory & SPDX policy | Positive + negative + non-applicable passed cleanly | **PASS** (tier justification `MAJOR-01`) |
| `bomctl` | Builtin CycloneDX/SPDX schema & PURL validator (explicitly not CVE detection) | Positive + negative + non-applicable passed cleanly | **PASS** |
| `promptfoo` | Builtin offline `promptfooconfig.yaml` safety/secret/provider auditor | Positive + negative + non-applicable passed cleanly; secrets redacted | **PASS** |
| `codeql` | Interpreted-language DB create/analyze; fail-closed without pack | Fail-closed works, **but `execute()` never mounts `CODEQL_QUERY_PACK_PATH` to `/intel/codeql-packs:ro`** | **FAIL (`BLOCKER-03`)** |
| `dependency-check` | Offline `nvd_dc` snapshot gate; fail-closed when absent | Fail-closed works (`MISSING_VULN_DB_SNAPSHOT`) + parser verified | **PASS** |
| `psalm` | PHP taint analysis in `securescan-lang:local` | **Fails with `rc=1` when `/repo/vendor` absent; `acceptable_exit_codes` masks error as `COMPLETED (0 findings)`** | **FAIL (`BLOCKER-01`)** |
| `scancode` | Multi-target ScanCode license/copyright scan | **Crashes on startup (`Exception: libmagic not found`); `|| true` masks crash as `COMPLETED (0 findings)`** | **FAIL (`BLOCKER-02`)** |
| `talisman` | Git secret scan in `securescan-012b-static:local` | **Invalid flag `unknown flag: --reportdirectory`; `|| true` masks error as `COMPLETED (0 findings)` on real RSA key** | **FAIL (`BLOCKER-03`)** |
| `steampipe` | Scoped read-only SQL benchmark + JSON parser | Fail-closed without `STEAMPIPE_CLOUD_TOKEN`; fixture parser verified | **PASS (fixture)** |
| `cartography` | Scoped read-only asset graph + JSON parser | Fail-closed without `CARTOGRAPHY_NEO4J_URI`; fixture parser verified | **PASS (fixture)** |
| `garak` | Bounded single-gen probe + JSONL parser | Fail-closed without `GARAK_TARGET_ENDPOINT`; SSRF guard & parser verified | **PASS (fixture)** |
| `socket-cli` | Dry-run JSON scan + parser | Fail-closed without `SOCKET_CLI_API_TOKEN`; fixture parser verified | **PASS (fixture)** |

---

## 3. 24-Engine Registry & ToolHealth UI Verification

- **Engine Registry:** `24` engines present; `0` default `active` engines preserved (`test_zero_active_engines_all_entrypoints.py` passed). Default registry activation remains `0` because Phase 03/H-013 operator activation gates (`EXECUTION_ENABLED`, production isolation, and per-engine activation) govern live engine activation independently of local offline tool verification. `E02`–`E05`, `E07`, `E09`, `E13`, `E14`, `E16`, and `E17`–`E21` remain `unavailable` with explicit limitations.
- **Frontend `ToolHealthPage.tsx`:** Displays multi-dimensional capability badges and filters accurately from backend responses without altering the 13 WP-03 subsystem placeholders. Once backend capability states are corrected for `BLOCKER-01`..`BLOCKER-06`, the UI will automatically reflect accurate counts.
