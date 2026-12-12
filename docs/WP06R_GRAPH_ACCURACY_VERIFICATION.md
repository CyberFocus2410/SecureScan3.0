# WP-06R Graph Accuracy Verification

**Reviewed Candidate:** `cdab73d6e63ebfa22c5a8a72867ec54b4eb1839e` (`wo/wp06-advanced-atlas-intelligence`)  
**Reproduction Script:** `wp06r_independent_verify.py` (persisted in scratch directory, exit code `0`)  
**Application Source Modified:** `0` files

---

## 1. Benchmark Matrix Audit (Task 19)

WP-06 claimed a 20-case benchmark matrix in `docs/WP06_BENCHMARK_RESULTS.md` backed by `backend/tests/unit/test_wp06_atlas_intelligence.py` (`3` collected pytest functions). Independent inspection shows:
- The 3 pytest functions DO exercise ontology rejection, synthetic multi-language extraction, oversized/malformed file recording, dataflow/trust-boundary invocation, finding association, cycle safety, stale-lease rejection on `persist_atlas_with_fence`, immutable revision diff on `persist_atlas_with_fence`, cross-tenant denial, Swarm Tool Gateway `atlas_graph_summary`, and 5 of the 6 new `/api/v1/platform/atlas/*` HTTP endpoints.
- **Critical Coverage Gaps Identified Independently:**
  1. `GET /api/v1/platform/atlas` (consumed by `AtlasPage.tsx` to render nodes & edges) was NEVER tested with persisted rows — masking a live HTTP 500 `AttributeError` (`BLOCKER-04`).
  2. Production pipeline `materialize_platform_3_0_artifacts()` was NEVER tested across two revisions or with a revoked lease — masking `BLOCKER-01` (bypass of `persist_atlas_with_fence()` and destructive `replace_existing=True`).
  3. Negative/benign Python functions (`set.add(user_id)`, `print(user_id)`) were NEVER tested — masking `BLOCKER-02` (false-positive `OBSERVED` database `WRITES_TO` edges).
  4. Unrelated findings in the same file and short dependency names (`"re"`, `"os"`, `"io"`) were NEVER tested — masking `BLOCKER-03`.
  5. Directed blast-radius leakage and nonexistent revision comparison were NEVER tested — masking `MAJOR-01`.

---

## 2. Independent Accuracy Reproductions

### A. Static Data-Flow False Positives (Task 07 — `BLOCKER-02`)
Controlled negative fixture (`pure.py`, zero database or logging imports):
```python
def collect_users(user_id):
    seen = set()
    seen.add(user_id)
    filtered = [x for x in seen]
    print(user_id)
    return filtered
```
**Actual Output from `extract_bounded_static_dataflow()`:**
- `observed_flows: 2`
- Emitted `WRITES_TO` edge: `function:pure.py:collect_users` -> `database:static_sink:add` (`label="observed"`)
- Emitted `PROCESSES_DATA` edge: `function:pure.py:collect_users` -> `data_asset:log_sink:print` (`label="observed"`)

**Root Cause:** `backend/app/atlas/intelligence.py:47-55, 194-196, 259-302` matches generic method names (`add`, `filter`, `update`, `delete`, `find`, `query`, `execute`, `commit`) and parameter substrings (`user`, `email`, `input`) using unordered `ast.walk(fn)` without receiver-type or statement-order resolution, and emits `AtlasEdgeLabel.OBSERVED`.

### B. Finding Association & Correlation Defects (Task 09 — `BLOCKER-03`)
Controlled fixture:
1. Two completely unrelated findings in `app/big.py`: `ruff` `F401` (`Unused import json`, line 1, `LOW`) and `gitleaks` `generic-api-key` (`Hardcoded secret key`, line 450, `CRITICAL`).
   - `correlate_graph_findings()` grouped both into a `multi_observation_component` correlation solely because they share `file:app/big.py`, with zero line-overlap, rule, or CWE correspondence.
2. One `semgrep` `open-redirect` finding in unindexed `app/other.py` (`"Unvalidated redirect vulnerability"`) while graph contained dependency `dep:re`.
   - `associate_findings_to_graph()` (`intelligence.py:468-474`) linked the open-redirect finding to `dep:re` as `AFFECTED_BY` (`label="observed"`, `method="package_identity"`) solely because `"re"` is a substring of `"redirect"`.

### C. Directed Blast-Radius & Invalid Revision Comparison (Tasks 11 & 12 — `MAJOR-01`)
1. Directed graph: `route:A -> file:shared.py` and `route:B -> file:shared.py`.
   - `analyze_blast_radius(..., target_node_key="route:A")` returned `route:B@rev:rev-dir` (`direction="upstream"`, `hop_distance=2`) inside `potential_downstream_impact` because `intelligence.py:977-980` expands both `successors` and `predecessors` at every hop indiscriminately.
2. `compare_revisions(..., base_revision="nonexistent-rev-999", target_revision="also-nonexistent-888")` returned empty `added_nodes: []`, `removed_nodes: []` with no error instead of rejecting nonexistent/invalid revision identifiers.

---

## 3. Extraction Resource Governance Assessment (Task 04)

- **Verified Working:** `max_files`, `max_file_bytes`, `max_ast_nodes`, `max_nodes`, `max_edges`, symlink skipping (`followlinks=False`, `is_symlink()`), and syntax-error recording in `extract_bounded_static_dataflow()`.
- **Gap Noted:** `extract_bounded_static_dataflow()` does not enforce an extraction wall-clock deadline (`max_traversal_ms` / timeout) or a cumulative repository byte cap (`max_total_bytes`).
