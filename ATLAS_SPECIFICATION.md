# Repository Intelligence & Atlas Specification (`ATLAS_SPECIFICATION.md`)

**Status:** Active design & implementation specification for WO-05 (`backend/app/atlas/`, `backend/app/models/atlas.py`, migration `016_repo_intelligence_atlas`).
**Governing invariants:** `AGENTS.md` (Permanent Invariants 1–10), `EVIDENCE_SPECIFICATION.md`, `autonomy/WORK_ORDERS.md` (WO-05).

---

## 1. Purpose & Scope

Atlas builds a deterministic, provenance-backed **Repository Intelligence Knowledge Graph** for each tenant project. It maps static source structure to architectural components, API routes, database models/tables, identity/authorization boundaries, package and internal dependencies, external services, and personal-data-flow candidates without ever executing untrusted repository code.

Implemented across:
- `backend/app/atlas/indexer.py` — Safe bounded static repository indexer + `DockerSandbox` integration
- `backend/app/atlas/graph.py` — NetworkX `MultiDiGraph` + SQLAlchemy persistence (`AtlasKnowledgeGraph`)
- `backend/app/atlas/queries.py` — Tenant-scoped graph query engine (`list_graph_for_project`, `affected_components`, `dependency_impact`, `root_cause_paths`)
- `backend/app/models/atlas.py` — `AtlasNode` and `AtlasEdge` ORM models
- `backend/migrations/versions/016_repo_intelligence_atlas.py` — Reversible Alembic migration (`015` -> `016`)

---

## 2. Knowledge Graph Schema

### 2.1 Persisted Tables (`backend/app/models/atlas.py`)

| Table | Primary Key | Tenant Scope & Foreign Keys | Key Constraints |
|---|---|---|---|
| `atlas_nodes` | `id` (UUID string) | `organization_id`, `project_id` -> `projects(id, organization_id)` (`ON DELETE RESTRICT`); optional `repository_id` -> `repositories(id)` (`ON DELETE CASCADE`) | `uq_atlas_nodes_tenant_node_key(organization_id, project_id, node_key)`; `ck_atlas_nodes_nonempty` |
| `atlas_edges` | `id` (UUID string) | `organization_id`, `project_id` -> `projects(id, organization_id)` (`ON DELETE RESTRICT`); `source_node_id`, `target_node_id` -> `atlas_nodes(id)` (`ON DELETE CASCADE`) | `ck_atlas_edges_label`, `ck_atlas_edges_provenance_nonempty`, `uq_atlas_edges_unique_provenance_edge` |

### 2.2 Node Types (`VALID_NODE_TYPES`)

- `repository` — Root indexed repository (`repo:<name>`)
- `language` — Detected programming/config language (`lang:<language>`)
- `framework` — Detected web/ORM framework (`framework:<framework>`)
- `component` — Logical service/module directory component (`component:<name>`)
- `source_file` — Indexed regular file (`file:<rel_posix_path>`)
- `route` — HTTP API endpoint (`route:<METHOD>:<path>`)
- `db_model` — ORM/schema model class (`db_model:<Name>`)
- `db_table` — Persistent table/collection (`db_table:<table>`)
- `auth_boundary` — Authentication/authorization guard or dependency (`auth:<name>`)
- `dependency` — Declared third-party package (`dep:<ecosystem>:<package>`)
- `external_service` — Third-party SDK or outbound HTTP host (`ext:<service>`)
- `personal_data` — Candidate PII/DPDP data category (`pii:<category>`)

### 2.3 Relation Types

- Structural: `contains`, `implements`, `written_in`, `uses_framework`
- API & Auth: `exposes`, `protected_by`, `contradicts`
- Data & PII: `defines_model`, `persists_to`, `reads_from`, `uses_model`, `processes_pii`, `potential_egress_to`
- Dependencies & External: `depends_on`, `declares_dependency`, `imports`, `calls_external`
- Security & Verification Gaps: `analysis_incomplete`, `rejected_untrusted_path`

---

## 3. Epistemic Edge Labels & Non-Promotion Rules

Every `AtlasEdge` MUST carry a `label` strictly from `{"observed", "inferred", "contradicted", "not_verified"}` (`AtlasEdgeLabel`):

| Label | Exact String | Meaning | Allowed Extractors |
|---|---|---|---|
| Observed | `observed` | Directly evidenced in parsed AST, manifest, OpenAPI spec, or SQL DDL/DML | `tree_layout`, `python_ast`, `static_regex`, `manifest_parser`, `openapi_parser` |
| Inferred | `inferred` | Derived heuristically across files/components, from router-wide middleware, or from config hints | `graph_inference`, `heuristic_inference`, `cross_file_inference` |
| Contradicted | `contradicted` | Two static artifacts conflict (e.g., OpenAPI requires `security` while code route lacks auth guard) | `openapi_cross_check`, `cross_check` |
| Not Verified | `not_verified` | Syntax error prevented AST parse, or path was rejected by traversal/symlink security guards | `python_ast`, `path_security_guard` |

### Strict Non-Promotion Invariants
1. **Inferred edges are NEVER returned or serialized as `observed`.**
   - `AtlasEdgeData` rejects any attempt to label an edge from an inference extractor (`graph_inference`, `heuristic_inference`, `cross_file_inference`) or with `origin="inferred"` as `observed`.
   - Serialized edges explicitly include `"label"`, `"is_observed"`, and `"is_inferred"` (`is_observed == (label == "observed")`, `is_inferred == (label == "inferred")`).
2. **Multi-hop path epistemic classification:**
   - In `affected_components`, `dependency_impact`, and `root_cause_paths`, a path's `path_label` is `"observed"` **only** when every edge along the path is `"observed"`.
   - Any path containing an `"inferred"` hop is labeled `"inferred"` (`is_observed = False`, `has_inferred_hop = True`).
   - Any path containing `"contradicted"` or `"not_verified"` propagates that status rather than `"observed"`.

---

## 4. Provenance Rules

Every `AtlasNode` and `AtlasEdge` MUST carry complete, non-empty `AtlasProvenance`:

| Field | Format / Constraint | Description |
|---|---|---|
| `source_file` | Non-empty POSIX relative path (no `..`, no null bytes) | Repository-relative file where artifact or relationship originated |
| `line_range` | Non-empty `"<start>-<end>"` | Exact 1-based line span in `source_file` |
| `extractor` | Non-empty identifier | Extractor module that produced the record (e.g., `python_ast`, `manifest_parser`, `graph_inference`) |
| `revision` | Non-empty commit SHA or tree digest | Repository revision or deterministic tree SHA-256 prefix |
| `digest` | 64-char lowercase hex SHA-256 | Cryptographic digest of `source_file` bytes (or tree digest for root/rejected entries) |

Provenance invariants are enforced at three layers:
1. Pydantic schema validation (`AtlasProvenance`, `AtlasEdgeData`)
2. Graph invariant checks (`AtlasKnowledgeGraph.assert_invariants()`)
3. Database `CHECK` constraints (`ck_atlas_edges_label`, `ck_atlas_edges_provenance_nonempty`)

---

## 5. Isolation, Safety & Redaction Guarantees

1. **Zero repository code execution:**
   - `index_repository()` never calls `importlib`, `exec()`, `eval()`, `compile()`+execute, or subprocesses on repository files.
   - Python files are parsed purely syntactically via `ast.parse()`.
   - Configuration/manifest files use `json.loads()`, `yaml.safe_load()`, and `tomllib.loads()`.
   - Regex scanning caps per-line length at 4,096 characters to prevent ReDoS.
2. **Symlink & path traversal containment:**
   - Directory traversal uses `os.walk(..., followlinks=False)` and `os.lstat()` / `Path.is_symlink()`.
   - Symlinks, junctions, `..` components, null bytes, and paths resolving outside `repo_root.resolve()` are rejected, recorded in `rejected_paths`, and flagged as `not_verified` (`rejected_untrusted_path`).
3. **Bounded resource consumption:**
   - Configurable caps on `max_files` (2,000), `max_file_bytes` (512 KB), and `max_total_bytes` (25 MB), plus automatic binary-file skipping.
4. **Sandboxed execution (`index_repository_in_sandbox`):**
   - Copies only verified non-symlink regular files to a temporary staging directory and runs inside `DockerSandbox` (`--read-only`, `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=1000:1000`, `-v <staging>:/repo:ro`).
   - Fails closed with `SandboxUnavailableError` when `require_sandbox=True` and no container runtime is available.
5. **Secret redaction at parser boundary:**
   - All node names, metadata dictionaries, error messages, and extracted excerpts are scrubbed via `redact_payload()` / `redact_evidence_text()` (`[REDACTED:<type>]`) prior to graph insertion, persistence, or serialization.

---

## 6. Tenant-Scoped Graph Queries (`backend/app/atlas/queries.py`)

All query functions require `(db, *, principal, organization_id, project_id, ...)` and enforce central default-deny RBAC before any DB read:
- `require_authorized(db, AuthorizationRequest(..., permission=Permission.REPOSITORY_READ, organization_id=organization_id, project_id=project_id, resource_type="atlas_graph"), not_found_on_deny=not_found_on_deny)`
- Anonymous (`principal=None`), inactive users, revoked sessions, wrong-tenant principals, and unprivileged principals are denied with `AuthorizationDeniedError` (`404` when `not_found_on_deny=True`, `403` when `False`).
- Database queries always filter `AtlasNode` and `AtlasEdge` by `(organization_id, project_id)` before loading into NetworkX, guaranteeing zero cross-tenant graph leakage.
