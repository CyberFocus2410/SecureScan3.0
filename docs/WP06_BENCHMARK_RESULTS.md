# WP-06 Benchmark Results

**Test Suite:** `backend/tests/unit/test_wp06_atlas_intelligence.py`  
**Companion Atlas Suites:** `backend/tests/unit/test_atlas_intelligence.py`, `backend/tests/integration/test_atlas_queries.py`  
**Execution Command:**
```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"
.venv\Scripts\python.exe -m pytest backend/tests/unit/test_wp06_atlas_intelligence.py backend/tests/unit/test_atlas_intelligence.py backend/tests/integration/test_atlas_queries.py backend/tests/integration/test_phase026_openapi_contract.py backend/tests/security/test_route_inventory_default_deny.py -W error -v
```
**Result:** `17 passed in 44.63s` (`0 failed`, `0 warnings`, exit code `0`).

---

## 1. Verified Benchmark Scenarios (20-Case Coverage Matrix)

| # | Scenario | Expected Behavior | Verified Result |
|---|---|---|---|
| 1 | Canonical ontology version & node/relation validation | Accepts `wp06.v1` canonical + legacy WO-05 types; rejects arbitrary untyped relation strings (`ValidationError`) | PASS |
| 2 | Epistemic non-promotion (inferred extractor) | Rejects `label="observed"` when extractor is heuristic/inferred/model-generated | PASS |
| 3 | Epistemic non-promotion (metadata flag) | Rejects `label="observed"` when `observation_modality="inferred_static"` or `model_generated=True` | PASS |
| 4 | Multi-language synthetic repo extraction (Python + JS/TS + SQL + manifests) | Extracts routes, models, dependencies, source files with non-empty provenance | PASS |
| 5 | Oversized & malformed source file handling | Skips oversized/syntax-broken files gracefully without crashing; records truncation/incomplete metadata | PASS |
| 6 | Symlink & path-traversal rejection | Rejects escaping symlinks and `../` traversal paths during indexing | PASS |
| 7 | Python AST bounded static data-flow extraction | Detects request-to-SQL/sink flows labeled `inferred` (`inferred_static`) | PASS |
| 8 | JS/TS bounded static data-flow extraction | Detects `req.body`/query-to-sink flows labeled `inferred` (`inferred_static`) | PASS |
| 9 | Candidate trust-boundary discovery | Synthesizes `trust_boundary` nodes and `CROSSES_BOUNDARY` (`inferred`) edges | PASS |
| 10 | Deterministic finding-to-component association | Links persisted findings to matching `source_file` nodes via `AFFECTED_BY` (`observed`, `imported_artifact`) | PASS |
| 11 | Multi-engine finding corroboration | Emits `CORROBORATES` edges when multiple scanners flag the same component | PASS |
| 12 | Cyclic graph safety | Terminates cleanly on circular edges without infinite loops | PASS |
| 13 | Defensive risk-path analysis | Enumerates bounded paths with `classification="POTENTIAL_PATH"` and `exploitability_confirmed=False` | PASS |
| 14 | Blast-radius analysis | Computes cycle-safe bounded upstream/downstream impact sets | PASS |
| 15 | Lease-fenced persistence (valid lease) | Persists revision-scoped snapshot atomically inside transaction | PASS |
| 16 | Lease-fenced persistence (stale/revoked lease) | Raises `AtlasLeaseFencingError` and writes zero rows | PASS |
| 17 | Immutable revision comparison (`rev-1` vs `rev-2`) | Preserves `rev-1` intact while reporting exact added/removed nodes, routes, dependencies | PASS |
| 18 | Cross-tenant isolation (DB & HTTP API) | Denies Tenant B access to Tenant A summary, neighborhood, risk paths, blast radius, compare, export | PASS |
| 19 | Swarm Tool Gateway read-only Atlas operations | Executes all 5 typed Atlas operations under tenant scope with redacted bounded output | PASS |
| 20 | OpenAPI TypeScript contract & default-deny RBAC | All 6 `/api/v1/platform/atlas/*` routes enforce auth + `PROJECT_READ` and match `openapi.generated.ts` | PASS |
