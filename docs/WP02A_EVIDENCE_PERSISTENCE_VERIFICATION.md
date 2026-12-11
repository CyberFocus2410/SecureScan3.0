# WP-02A Evidence Bridge & Live Persistence Verification

- **Integration Point:** `backend/app/services/normalization.py::normalize_and_persist_scan_results()` -> `backend/app/scanners/evidence_bridge.py::normalize_execution_result_to_evidence()`
- **Verification Sources:**
  1. Live Docker benchmark persistence (`wp02a_benchmark.py`, exit `0`)
  2. Tracked unit/persistence test (`backend/tests/unit/test_wp02a_integrity_remediation.py::test_evidence_bridge_persists_provenance_and_dedupe_preserves_corroboration`, passed `-W error`)

---

## 1. Live End-to-End Persistence Results (8 Real Scanner Executions)

Executed real offline assessments (`bandit`, `custom`, `license-checker`, `bomctl`, `promptfoo`, `scancode`, `psalm`, `talisman`) and persisted all results through `normalize_and_persist_scan_results()` into SQLite `AuditModel` / `ScannerRunModel` / `FindingModel` / `EvidenceModel`:

| Metric | Observed Value |
|---|---:|
| `total_persisted` (`FindingModel` rows) | `14` |
| `has_failures` | `False` |
| `EvidenceModel` rows persisted | `14` |
| `ScannerRunModel` rows persisted | `8` |
| Tools persisted | `bandit`, `bomctl`, `custom`, `license-checker`, `promptfoo`, `psalm`, `scancode`, `talisman` |
| `EvidenceModel.raw_data["evidence_digest"]` (64-char SHA-256) | `14 / 14` (`100%`) |
| `EvidenceModel.raw_data["native_severity"]` present | `14 / 14` (`100%`) |
| `EvidenceModel.raw_data["source_revision"]` == `deadbeef9999` | `14 / 14` (`100%`) |

---

## 2. Deduplication & Corroboration Integrity

Verified in `test_evidence_bridge_persists_provenance_and_dedupe_preserves_corroboration`:
- Two distinct vulnerabilities on the same file and line (`B608` / `CWE-89` SQL injection vs `B602` / `CWE-78` command injection on `app/db.py:10`) are **NOT** merged (`2` distinct `FindingModel` rows persisted).
- Corroborating findings for the same canonical rule (`CWE-89` reported by both `bandit` and `semgrep` on `app/db.py:10`) merge into `1` `FindingModel` while preserving **both** `EvidenceModel` rows (`3` total `EvidenceModel` rows, secondary marked `corroborated_secondary: true`), preserving tool attribution, native severities (`ERROR`, `WARNING`, `CRITICAL`), receipt references, tenant/project IDs, source revision, and parser-boundary secret redaction.
