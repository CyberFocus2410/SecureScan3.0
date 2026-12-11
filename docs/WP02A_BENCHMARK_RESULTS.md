# WP-02A Benchmark Re-Verification Results

- **Execution Date:** 2026-12-11
- **Branch:** `wo/wp02-capability-completeness`
- **Environment:** Local Docker Engine (`securescan-012b-static:local`, `securescan-sast-heavy:local` with `libmagic1`, `securescan-lang:local`), `EXECUTION_ENABLED=true`, `SCANNER_NETWORK_POLICY_MODE=deny` (`--network=none`), WP-01 `ExecutionContext` bound.
- **Command:** `.venv\Scripts\python.exe <scratch>/wp02a_benchmark.py` (Exit Code: `0`)

---

## 1. Original 14 Labeled Benchmark Cases (100% Unchanged Fixtures)

| Tool | Backend | Positive Status | Positive Findings (Rules) | Duration (ms) | Negative Status | Negative Findings | Non-Applicable | TP | FN | FP | TN |
|---|---|---|---|---:|---|---:|---|---:|---:|---:|---:|
| `bandit` | Docker (`securescan-012b-static:local`) | `COMPLETED` | 3 (`B404`, `B602`, `B324`) | 1406 | `COMPLETED` | 0 | `COMPLETED` (0) | 1 | 0 | 0 | 1 |
| `custom` | Builtin Python | `COMPLETED` | 1 (`sec-sast-weak-crypto-hash`) | 50 | `COMPLETED` | 0 | `COMPLETED` (0) | 1 | 0 | 0 | 1 |
| `license-checker` | Builtin Python | `COMPLETED` | 1 (`license-checker.restrictive-agpl`) | 5 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 1 | 0 | 0 | 1 |
| `bomctl` | Builtin Python | `COMPLETED` | 1 (`bomctl.components-missing-purl`) | 3 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 1 | 0 | 0 | 1 |
| `promptfoo` | Builtin Python | `COMPLETED` | 2 (`unsafe-code-execution-provider`, `missing-safety-assertions`) | 4 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 1 | 0 | 0 | 1 |
| `scancode` | Docker (`securescan-sast-heavy:local`) | `COMPLETED` | 2 (`scancode.copyleft-agpl-3-0-only` x2) | 30802 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 1 | 0 | 0 | 1 |
| `psalm` | Docker (`securescan-lang:local`) | `COMPLETED` | 2 (`psalm.TaintedHtml`, `psalm.TaintedTextWithQuotes`) | 2963 | `COMPLETED` | 0 | `NOT_APPLICABLE` | 1 | 0 | 0 | 1 |

### Recalculated Metrics (Original `N = 14` Sample)
- **TP:** `7` | **FN:** `0` | **FP:** `0` | **TN:** `7`
- **Precision:** `100.0%` (`7 / 7`) | **Recall:** `100.0%` (`7 / 7`) | **Accuracy:** `100.0%` (`14 / 14`) | **F1 Score:** `100.0%`
- **Sample-Size Caveat:** These metrics apply strictly to the controlled 14-case synthetic benchmark (`7` tools); they must not be generalized as broad production recall claims across arbitrary real-world repositories.

---

## 2. Separate WP-02A Regression Fixtures

| Tool | Fixture | Positive Status | Positive Findings (Rules) | Negative Status | Negative Findings |
|---|---|---|---|---|---:|
| `talisman` | Synthetic `.git` repo with committed synthetic RSA private key (`id_rsa`) vs clean `.git` repo (`hello.txt`) | `COMPLETED` | 2 (`talisman.filename`, `talisman.filecontent`) | `COMPLETED` | 0 |
| `codeql` | Missing pack / invalid pack dir / valid `qlpack.yml` mount | `NOT_VERIFIED` (`MISSING_QUERY_PACK` / `INVALID_QUERY_PACK`) | 0 (fail-closed) | Read-only mount verified (`:/intel/codeql-packs:ro`) | 0 |
| Offline SCA (`7` tools) | Missing snapshots under `SECURESCAN_OFFLINE_INTEL_DIR` | `NOT_VERIFIED` (`MISSING_VULN_DB_SNAPSHOT`) | 0 (fail-closed) | Valid snapshot sets `publisher_authenticated=False` | 0 |
