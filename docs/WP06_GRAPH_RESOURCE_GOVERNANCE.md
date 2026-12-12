# WP-06 Graph Resource Governance

**Authoritative Implementation:** `backend/app/atlas/graph.py` (`AtlasGraphBudgets`), `backend/app/atlas/intelligence.py`, `backend/app/api/v1/platform.py`

---

## 1. Explicit Resource Budgets (`AtlasGraphBudgets`)

Every extraction, persistence, traversal, comparison, and API query enforces deterministic upper bounds:

| Budget Parameter | Default | Purpose |
|---|---|---|
| `max_files` | `500` | Caps static source files scanned per indexing pass |
| `max_file_bytes` | `262,144` (256 KiB) | Skips oversized/minified/binary files safely |
| `max_nodes` | `2,500` | Caps nodes in a single graph snapshot |
| `max_edges` | `10,000` | Caps edges in a single graph snapshot |
| `max_dataflow_edges` | `500` | Caps heuristic static data-flow edges |
| `max_traversal_depth` | `5` | Caps BFS/DFS/risk-path hop depth |
| `max_paths` | `50` | Caps enumerated defensive risk paths |
| `max_visited_nodes` | `500` | Caps nodes visited during any single traversal |
| `max_api_nodes` | `200` | Caps nodes returned in a single HTTP API response |
| `max_api_edges` | `400` | Caps edges returned in a single HTTP API response |

---

## 2. Deterministic Degradation & Truncation Reporting

When any budget is reached:
- Execution terminates cleanly without OOM, stack overflow, or unbounded CPU loops.
- The response explicitly sets `truncated: true` and records budget metadata so callers (UI, API consumers, Swarm agents) know the view is bounded rather than complete.
- Cyclic graphs are handled safely via explicit visited-set tracking in both `analyze_defensive_risk_paths()` and `analyze_blast_radius()`.
