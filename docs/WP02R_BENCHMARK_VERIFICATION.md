# WP-02R Independent Benchmark & False-Negative Investigation

- **Candidate:** `e709c3254c34aa91909cf0597558bcd6c4689fed`
- **Source Reviewed:** `docs/WP02_BENCHMARK_RESULTS.md`
- **Independent Verification Script:** `wp02r_independent_audit.py` + `wp02r_rootcause.py` (live Docker execution, exit `0`)

---

## 1. Recalculated Benchmark Metrics (Reported 7-Tool Matrix, `N = 14` labeled cases)

| Metric | Formula | Value |
|---|---|---:|
| Sample Size (Positive / Negative / Total) | `7 pos + 7 neg` | **14** (`+ 7 non-applicable`) |
| True Positives (`TP`) | | **5** (`bandit`, `custom`, `license-checker`, `bomctl`, `promptfoo`) |
| False Negatives (`FN`) | | **2** (`scancode`, `psalm`) |
| False Positives (`FP`) | | **0** |
| True Negatives (`TN`) | | **7** |
| **Precision** | `TP / (TP + FP)` = `5 / 5` | **100.0%** |
| **Recall** | `TP / (TP + FN)` = `5 / 7` | **71.43%** (below proposed 90% recall target) |
| **Accuracy** | `(TP + TN) / (TP + TN + FP + FN)` = `12 / 14` | **85.71%** |
| **F1 Score** | `2 * TP / (2 * TP + FP + FN)` = `10 / 12` | **83.33%** |

> **Recall Target Statement:** The proposed 90% recall target has **NOT** been achieved (`71.43%` observed across 7 tools), and both false negatives were proven to be **blocking implementation defects** rather than native scanner limitations.

---

## 2. Root-Cause Investigation of Both False Negatives

### False Negative #1 — `psalm` (`PsalmAdapter`)
- **WP-02 Claim:** *"did not report a taint flow on a 3-line top-level `echo $_GET['id']` snippet without a Psalm-annotated taint sink/class structure."*
- **Independent Live Execution Proof:**
  1. Running `PsalmAdapter().build_command(...)` verbatim in `securescan-lang:local`:
     - Exit code: `1`
     - Stderr: `Problem parsing /tmp/psalm.xml: In <projectFiles>: Could not resolve config path to /repo/vendor`
     - Stdout: `""`
     - `PsalmAdapter.execute()` result: `status="COMPLETED"`, `0 findings` (because `acceptable_exit_codes = (0, 1, 2)` accepted exit `1`!).
  2. Running `psalm` in `securescan-lang:local` on the **exact same 3-line PHP fixture** without `<ignoreFiles><directory name="/repo/vendor"/></ignoreFiles>`:
     - Exit code: `2`
     - Stdout JSON: `[{"type":"TaintedHtml","message":"Detected tainted HTML","line_from":3,"file_path":"/repo/vuln.php","snippet":"echo $id;"}]`
- **Classification:** **Blocking Implementation Defect (`BLOCKER-01`)** — Adapter configuration error + overly permissive exit-code handling caused a real `TaintedHtml` finding to be lost and misreported as `COMPLETED (0 findings)`.

### False Negative #2 — `scancode` (`ScancodeAdapter`)
- **WP-02 Claim:** *"did not emit a high-confidence `AGPL-3.0` match for a 1-line synthetic `LICENSE` snippet lacking full AGPL preamble text."*
- **Independent Live Execution Proof:**
  - Running `scancode -l --json-pp /tmp/sc.json /repo/LICENSE` in `securescan-sast-heavy:local` (even with full `SPDX-License-Identifier: AGPL-3.0-only` + FSF preamble):
    - Exit code: `1`
    - Traceback tail: `Exception: libmagic not found. Please refer to the scancode-toolkit documentation on how to install libmagic for your operating system.`
    - `/tmp/sc.json` is never created.
    - `ScancodeAdapter.build_command()` appended `>/dev/null 2>&1 || true; cat /tmp/sc.json 2>/dev/null || echo "{}"`, silently returning `rc=0`, `status="COMPLETED"`, `0 findings`.
- **Classification:** **Blocking Implementation & Image Defect (`BLOCKER-02`)** — Missing `libmagic` runtime library in `securescan-sast-heavy:local` combined with `>/dev/null 2>&1 || true` error suppression turned a fatal crash into a fabricated `Pass`.

### Additional Live Defect Discovered — `talisman` (`TalismanAdapter`)
- Running `talisman --scan --reportdirectory=/tmp/talisman_rep` in `securescan-012b-static:local` on a `.git` repository containing a committed RSA private key (`id_rsa`) failed with `unknown flag: --reportdirectory`, masked by `>/dev/null 2>&1 || true` into `COMPLETED (0 findings)` (**`BLOCKER-03`**).
