# WP-02AR Independent Benchmark Re-Verification

- **Candidate:** `c11a20e758d7d812108dbf30a535a6f45e36a26d` (`wo/wp02-capability-completeness`)
- **Verification Script:** `wp02ar_independent_closure.py` (live Docker execution, exit `0`)

---

## 1. Original 14 Labeled Benchmark Cases (100% Unchanged Fixtures)

| Tool | Positive Status | Positive Findings | Negative Status | Negative Findings | TP | FN | FP | TN |
|---|---|---:|---|---:|---:|---:|---:|---:|
| `bandit` | `COMPLETED` | 3 | `COMPLETED` | 0 | 1 | 0 | 0 | 1 |
| `custom` | `COMPLETED` | 1 | `COMPLETED` | 0 | 1 | 0 | 0 | 1 |
| `license-checker` | `COMPLETED` | 1 | `COMPLETED` | 0 | 1 | 0 | 0 | 1 |
| `bomctl` | `COMPLETED` | 1 | `COMPLETED` | 0 | 1 | 0 | 0 | 1 |
| `promptfoo` | `COMPLETED` | 2 | `COMPLETED` | 0 | 1 | 0 | 0 | 1 |
| `scancode` | `COMPLETED` | 2 | `COMPLETED` | 0 | 1 | 0 | 0 | 1 |
| `psalm` | `COMPLETED` | 2 | `COMPLETED` | 0 | 1 | 0 | 0 | 1 |
| **Total (`N = 14`)** | | | | | **7** | **0** | **0** | **7** |

### Independently Recalculated Metrics (Original `N = 14` Denominator)
- **Precision:** `100.0%` (`7 / 7`)
- **Recall:** `100.0%` (`7 / 7`) — both original false negatives (`scancode`, `psalm`) independently confirmed resolved.
- **Accuracy:** `100.0%` (`14 / 14`)
- **F1 Score:** `100.0%`
- **Scope & Sample-Size Caveat:** Controlled 14-case synthetic sample (`7` tools) demonstrating adapter execution, parsing, and persistence integrity; not a statistical accuracy claim across arbitrary real-world codebases.

---

## 2. Supplemental WP-02A Regression Fixture (Kept Separate From Original Denominator)

| Tool | Positive Fixture | Positive Status | Positive Findings | Negative Fixture | Negative Status | Negative Findings |
|---|---|---|---:|---|---|---:|
| `talisman` | Synthetic `.git` repo with committed `id_rsa` | `COMPLETED` | 2 | Clean `.git` repo (`readme.txt`) | `COMPLETED` | 0 |
