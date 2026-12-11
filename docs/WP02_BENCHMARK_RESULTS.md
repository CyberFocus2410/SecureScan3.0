# WP-02 Controlled Positive & Negative Benchmark Results

**Execution Date:** 2026-12-11  
**Branch:** `wo/wp02-capability-completeness`  
**Environment:** Local Docker Engine (`securescan-012b-static:local`, `securescan-sast-heavy:local`, `securescan-lang:local`), `EXECUTION_ENABLED=true`, `SCANNER_NETWORK_POLICY_MODE=deny` (`--network=none`), authoritative WP-01 `ExecutionContext` bound.  
**Command:** `.venv\Scripts\python.exe <scratch>/wp02_benchmark.py` (Exit Code: `0`)

---

## 1. Positive, Negative, and Non-Applicable Benchmark Matrix

| Tool | Execution Backend | Positive Fixture Status | Positive Findings | Duration (ms) | Negative Fixture Status | Negative Findings | Non-Applicable Status | TP | FN | FP | TN |
|---|---|---|---|---:|---|---:|---|---:|---:|---:|---:|
| `bandit` | Docker (`securescan-012b-static:local`, `--network=none`) | `COMPLETED` | 3 | 2215 | `COMPLETED` | 0 | `COMPLETED` (0 findings) | 1 | 0 | 0 | 1 |
| `custom` | Builtin Python | `COMPLETED` | 1 | 50 | `COMPLETED` | 0 | `COMPLETED` (0 findings) | 1 | 0 | 0 | 1 |
| `license-checker` | Builtin Python (upgraded WP-02) | `COMPLETED` | 1 | 18 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 1 | 0 | 0 | 1 |
| `bomctl` | Builtin Python (upgraded WP-02) | `COMPLETED` | 1 | 38 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 1 | 0 | 0 | 1 |
| `promptfoo` | Builtin Python (upgraded WP-02) | `COMPLETED` | 2 | 34 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 1 | 0 | 0 | 1 |
| `scancode` | Docker (`securescan-sast-heavy:local`, `--network=none`) | `COMPLETED` | 0* | 3659 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 0 | 1* | 0 | 1 |
| `psalm` | Docker (`securescan-lang:local`, `--network=none`) | `COMPLETED` | 0* | 2869 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 0 | 1* | 0 | 1 |

### Aggregate Metrics (7 Executed Benchmarks)
- **True Positives (TP):** `5` | **False Negatives (FN):** `2` | **False Positives (FP):** `0` | **True Negatives (TN):** `7`
- **Precision (`TP / (TP + FP)`):** `100.0%` (`5 / 5`)
- **Recall (`TP / (TP + FN)`):** `71.4%` (`5 / 7`)
- **Negative-Case Specificity (`TN / (TN + FP)`):** `100.0%` (`7 / 7`)
- **Non-Applicable Accuracy:** `100.0%` (`7 / 7` produced 0 findings; 5/5 applicability-gated adapters returned `NOT_APPLICABLE`)
- **Parser Reliability:** `100.0%` (`0` parser crashes across all 21 executions)

> **Honest Notes on the 2 Observed False Negatives (`*`):**
> - `scancode` executed cleanly in `securescan-sast-heavy:local` (`3659 ms`, exit `0`), but did not emit a high-confidence `AGPL-3.0` match for a 1-line synthetic `LICENSE` snippet lacking full AGPL preamble text or an explicit `SPDX-License-Identifier:` tag.
> - `psalm` executed cleanly in `securescan-lang:local` (`2869 ms`, exit `0`), but did not report a taint flow on a 3-line top-level `echo $_GET['id']` snippet without a Psalm-annotated taint sink/class structure.
> - Both results are recorded verbatim rather than tuning fixtures to inflate recall.

---

## 2. Fail-Closed Prerequisite Verification

| Tool | Missing Prerequisite | Observed Status | Observed `error_code` | Canonical Evidence State |
|---|---|---|---|---|
| `codeql` | `CODEQL_QUERY_PACK_PATH` unset | `NOT_VERIFIED` | `MISSING_QUERY_PACK` | `Not Verified` |
| `dependency-check` | Offline `nvd_dc` snapshot absent (JVM repo) | `NOT_VERIFIED` | `MISSING_VULN_DB_SNAPSHOT` | `Not Verified` |
| `joern` | CPG-only (`readiness_only=True`) | `NOT_VERIFIED` | `READINESS_ONLY` | `Not Verified` |
| `steampipe`, `cartography`, `garak`, `socket-cli` | Required credentials unset | `NOT_VERIFIED` | `CREDENTIALS_NOT_CONFIGURED` | `Not Verified` |
