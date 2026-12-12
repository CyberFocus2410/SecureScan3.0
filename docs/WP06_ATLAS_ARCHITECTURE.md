# WP-06 Atlas Architecture

**Work Package:** WP-06 — Advanced Atlas Intelligence, Application Knowledge Graph and Architectural Risk Analysis  
**Branch:** `wo/wp06-advanced-atlas-intelligence`  
**Ontology Version:** `wp06.v1`  
**Schema Migration Head:** `019_swarm_execution_leases` (no breaking schema migration required; revision-scoped snapshots use existing `AtlasNode` and `AtlasEdge` tables with `@rev:<revision>` node keys and structured `metadata_json`)

---

## 1. Architectural Role

Atlas is SecureScan 3.0's evidence-backed application knowledge graph subsystem. In WP-06, Atlas is upgraded from the foundational WO-05 repository indexer into a bounded architectural intelligence layer supporting:

1. **Versioned Canonical Ontology (`wp06.v1`)**: Unified node and edge vocabulary backward-compatible with all WO-05 node and relation types while strictly enforcing epistemic labels (`observed`, `inferred`, `contradicted`, `not_verified`) and observation modalities (`static_source`, `manifest`, `configuration`, `imported_artifact`, `runtime_observed`, `inferred_static`).
2. **Bounded Multi-Language Extraction**: Builds on `backend/app/atlas/indexer.py` (Python AST, JS/TS regex/manifest, SQL DDL, OpenAPI/dependency manifests) and adds `extract_bounded_static_dataflow()` in `backend/app/atlas/intelligence.py` for bounded source-to-sink data-flow edges.
3. **Trust-Boundary Discovery**: `discover_trust_boundaries()` identifies candidate `trust_boundary` nodes (public API ingress, auth/authz boundaries, database persistence boundaries, external egress boundaries, and sensitive/personal-data boundaries) without claiming runtime enforcement.
4. **Finding Association & Correlation**: `associate_findings_to_graph()` deterministically binds persisted findings to graph components via `AFFECTED_BY` edges; `correlate_graph_findings()` surfaces multi-engine corroboration (`CORROBORATES`) and component risk clusters.
5. **Defensive Risk-Path & Blast-Radius Analysis**: `analyze_defensive_risk_paths()` enumerates bounded `POTENTIAL_PATH` sequences (`exploitability_confirmed=False`) from public ingress to sensitive sinks; `analyze_blast_radius()` computes cycle-safe bounded upstream/downstream impact sets.
6. **Immutable Revision Intelligence**: `compare_revisions()` compares two immutable persisted revision snapshots (`rev_a` vs `rev_b`) to report added/removed nodes, edges, routes, dependencies, and trust-boundary shifts without mutating historical snapshots.
7. **Transactional Lease-Fenced Persistence**: `persist_atlas_with_fence()` validates authoritative lease ownership (`lease_validator`) before persisting revision-scoped snapshots atomically inside a database transaction.
8. **Assessment Pipeline, Swarm Gateway, API, and UI Integration**:
   - Wired into `backend/app/workers/platform_synthesis.py` during normal assessment synthesis.
   - Exposed read-only to the AI Swarm via `execute_typed_swarm_tool()` in `backend/app/swarm/intelligence.py`.
   - Served via bounded, default-deny authorized endpoints under `/api/v1/platform/atlas/*` in `backend/app/api/v1/platform.py`.
   - Rendered interactively in `frontend/src/pages/Platform/AtlasPage.tsx` with SVG + accessible table views, filters, neighborhood/blast-radius inspector, defensive risk paths, revision diff, and redacted JSON export.

---

## 2. Subsystem Component Map

| Layer | File | Responsibility |
|---|---|---|
| Core Ontology & Graph Model | `backend/app/atlas/graph.py` | `ONTOLOGY_VERSION`, `AtlasEdgeLabel`, `AtlasObservationModality`, `VALID_NODE_TYPES`, `VALID_RELATION_TYPES`, `AtlasGraphBudgets`, `AtlasNodeData`, `AtlasEdgeData`, `AtlasGraph` (NetworkX `MultiDiGraph` + SQLAlchemy persistence) |
| Static Repository Indexer | `backend/app/atlas/indexer.py` | Safe bounded Python AST, JS/TS, SQL, OpenAPI, and manifest extraction with symlink/traversal rejection |
| WP-06 Intelligence Engine | `backend/app/atlas/intelligence.py` | Data-flow extraction, trust-boundary discovery, finding association/correlation, lease-fenced persistence, summary, neighborhood, defensive risk paths, blast radius, revision comparison, redacted export |
| Authorized Queries | `backend/app/atlas/queries.py` | Centralized RBAC (`require_authorized`) and tenant-scoped query helpers |
| Pipeline Synthesis | `backend/app/workers/platform_synthesis.py` | Automatic WP-06 enrichment (data-flow, trust boundaries, finding association) during assessment synthesis |
| Swarm Tool Gateway | `backend/app/swarm/intelligence.py` | 5 read-only typed Atlas operations (`atlas_graph_summary`, `atlas_node_neighborhood`, `atlas_defensive_risk_paths`, `atlas_blast_radius`, `atlas_compare_revisions`) |
| HTTP API Surface | `backend/app/api/v1/platform.py` | 6 bounded authorized endpoints under `/api/v1/platform/atlas/*` with `PROJECT_READ` enforcement and read-boundary secret redaction |
| Frontend Workspace | `frontend/src/pages/Platform/AtlasPage.tsx`, `frontend/src/services/platformApi.ts` | Interactive bounded SVG + table viewer, filters, inspector, risk paths, revision diff, and JSON export |

---

## 3. Preserved Security Boundaries

- **WP-01 Isolation**: Atlas never executes customer repository code, never invokes host shells on untrusted code, and preserves fail-closed sandbox boundaries.
- **WP-02 Honesty**: Static extraction explicitly reports `analysis_incomplete` and coverage limitations when file/node/edge budgets are exceeded or unsupported constructs are encountered.
- **WP-03 Authorization**: Every `/api/v1/platform/atlas/*` endpoint requires authentication and explicit `PROJECT_READ` permission scoped to verified organization/project ownership.
- **WP-04 Restricted Engines**: Atlas never claims runtime-observed execution for restricted E03–E05 engines (`H-015`).
- **WP-05 Swarm Governance**: Models receive only bounded, redacted read-only Atlas outputs through the typed Swarm Tool Gateway and can never mutate canonical `observed` graph records.
