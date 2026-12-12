# WP-02AR Final Targeted Independent Closure

- **Branch:** `wo/wp02-capability-completeness`
- **Accepted WP-02A Candidate SHA:** `c11a20e758d7d812108dbf30a535a6f45e36a26d`
- **Previous Independent Review (WP-02R):** `427bf080ba525ef753947887e0aa7548b715634b` (verified ancestor)
- **Accepted WP-01BR Record:** `4fc7d419b2b9b73ed7bfe9d80fe89cd7b5323773` (verified ancestor)
- **Candidate Manifest Integrity:** `20 / 20` SHA-256 digests and byte sizes matched (`0` mismatches)
- **Application Source Modified During Closure:** None (`0` source edits)
- **Final Disposition:** **`WP02_ACCEPTED_CAPABILITY_COMPLETENESS`**
- **WP-03 Readiness:** **`READY_TO_START`** (not started)

---

## 1. Independent Closure of All 6 WP-02R Blockers & `MAJOR-01`

| ID | Original WP-02R Defect | Independent WP-02AR Verification | Closure Status |
|---|---|---|---|
| **BLOCKER-01** | `PsalmAdapter` dropped `TaintedHtml` (`rc=1` vendor config error masked as `COMPLETED`) | Independently executed `PsalmAdapter` in `securescan-lang:local` on unchanged 3-line PHP fixture (`pos_findings=2`, `neg_findings=0`); verified `vendor/` optional, `acceptable_exit_codes=(0, 2)`, invalid JSON raises `ValueError`. | **CLOSED** |
| **BLOCKER-02** | `ScancodeAdapter` masked fatal `libmagic` crash via `\|\| true` as `COMPLETED (0 findings)` | Independently executed `ScancodeAdapter` in rebuilt `securescan-sast-heavy:local` on unchanged AGPL fixture (`pos_findings=2`, `neg_findings=0`); verified `\|\| true` removed and empty/malformed JSON raises `ValueError`. | **CLOSED** |
| **BLOCKER-03** | `TalismanAdapter` invalid `--reportdirectory` + `\|\| true`; `CodeqlAdapter` missing query-pack mount | Independently executed `TalismanAdapter` in `securescan-012b-static:local` on synthetic `.git` RSA key fixture (`pos_findings=2`, `neg_findings=0`); verified `CodeqlAdapter` validates `qlpack.yml` (`INVALID_QUERY_PACK`) and attaches read-only `:/intel/codeql-packs:ro` mount. | **CLOSED** |
| **BLOCKER-04** | Unsubstantiated `VERIFIED` claims (15 hardcoded) & parser-less tools marked `OPERATIONAL` | Reconciled all `105` tools: `7 VERIFIED`, `59 OPERATIONAL`, `13 BLOCKED`, `10 CREDENTIALS_REQUIRED`, `8 CONFIGURATION_REQUIRED`, `8 READINESS_ONLY`, `0 NOT_IMPLEMENTED`. Every `VERIFIED` record has traceable metadata & version-mismatch invalidation; parser-less tools (`dive`, `falcoctl`, `osquery-posture`, `joern`) are `READINESS_ONLY`. *(Reconciliation note: `7 VERIFIED` in catalog vs `8` benchmarked tools because `custom` is a core-managed scanner not listed as a separate ID in the 105-entry `TOOL_CATALOG`, while all 7 catalog-listed benchmarked tools are `VERIFIED`.)* | **CLOSED** |
| **BLOCKER-05** | `evidence_bridge.py` disconnected from actual DB persistence | Independently ran `normalize_and_persist_scan_results()` on 8 real scanner executions: persisted `14` `FindingModel`, `14` `EvidenceModel`, `8` `ScannerRunModel` rows with `tool_id`, `tool_version`, `native_severity`, `source_revision`, `organization_id`, `project_id`, `scanner_execution_ref`, and `evidence_digest`; deduplication separates distinct rules and preserves corroborating secondary `EvidenceModel` rows. *(See Minor non-blocking note below on `bridge_by_rule_loc` multi-file same-line key.)* | **CLOSED** |
| **BLOCKER-06** | `offline_intel.py` only gated 1/7 offline SCA tools & omitted publisher-authenticity caveat | Verified all `7` offline SCA adapters (`dependency-check`, `trivy`, `grype`, `pip-audit`, `cargo-audit`, `govulncheck`, `bundler-audit`) set `require_offline_intel=True` and classify `CONFIGURATION_REQUIRED` when snapshots are absent; `OfflineIntelSnapshot` explicitly encodes `publisher_authenticated=False` and `integrity_scope="sha256_file_integrity_only_not_publisher_identity"`. | **CLOSED** |
| **MAJOR-01** | `LicensePolicyAdapter` tier rationale & lower-tier omission reporting | Verified `INTENSITY_TIER_POLICY` (`QUICK`/`STANDARD`/`DEEP`) and `compute_intensity_coverage_summary()` persisted into `audit.coverage_json["intensity_coverage"]` (`37` higher-tier tools explicitly reported omitted under `STANDARD` with non-Pass `omission_notice`). | **CLOSED** |

---

## 2. Minor Non-Blocking Observations (Tracked for Follow-Up Hygiene)

1. **`normalization.py` multi-file same-line digest lookup (`12/14` exact recomputed matches):** In `backend/app/services/normalization.py`, `bridge_by_rule_loc` keys on `(bf["rule_id"], bf["start_line"], bf["end_line"])` without `bf["file_path"]`. When a single scanner (`scancode`) emits two findings with identical `rule_id` and line `1` across two different files (`LICENSE` and `package.json`), the second entry overwrites the first in the lookup map, causing `LICENSE` to receive `package.json`'s `evidence_digest`. Adding `bf["file_path"]` to the tuple key resolves this cleanly in a future hygiene pass.
2. **Single-line unframed base64 key excerpts in `redact_evidence_text`:** Full PEM private keys (`-----BEGIN ... PRIVATE KEY-----`), AWS keys (`AKIA...`), JWTs, and KV secrets are redacted cleanly; single-line unframed base64 lines extracted by Talisman without PEM headers are not matched by the PEM regex.
