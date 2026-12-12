# WP-06 Graph Ontology (`wp06.v1`)

**Ontology Version:** `wp06.v1`  
**Authoritative Implementation:** `backend/app/atlas/graph.py`

---

## 1. Epistemic Edge Labels (`AtlasEdgeLabel`)

Every edge in Atlas MUST carry one of exactly four epistemic labels (enforced by Pydantic validation in `AtlasEdgeData` and database `CHECK` constraints on `atlas_edges`):

| Label | Meaning | Promotion Rule |
|---|---|---|
| `observed` | Directly evidenced in static source, manifest, configuration, or verified artifact with non-empty provenance (`source_file`, `line_range`, `extractor`, `revision`, `digest`). | Cannot be emitted by heuristic/inferred/model extractors. |
| `inferred` | Derived via heuristic, bounded static data-flow approximation, or candidate trust-boundary discovery. | **NEVER** promoted to `observed` on write, traversal, or serialization. |
| `contradicted` | Directly contradicted by conflicting authoritative evidence (e.g., documented spec vs implemented route). | Preserved explicitly; never silently dropped. |
| `not_verified` | Candidate or expected architectural link whose verification prerequisite is unavailable or incomplete. | Never treated as `observed` or `Pass`. |

---

## 2. Observation Modalities (`AtlasObservationModality`)

Each observation records how it was obtained:

- `static_source`: Extracted from AST or bounded static source parsing.
- `manifest`: Extracted from dependency or package manifests (`package.json`, `pyproject.toml`, `requirements.txt`, etc.).
- `configuration`: Extracted from configuration/IaC/OpenAPI artifacts.
- `imported_artifact`: Derived from persisted assessment findings or SBOM artifacts.
- `runtime_observed`: Reserved for verified runtime observation (currently unavailable where E03–E05 are `IMPLEMENTED_RESTRICTED`).
- `inferred_static`: Candidate static inference (e.g., bounded data-flow heuristic or candidate trust boundary).

---

## 3. Canonical Node Types (`VALID_NODE_TYPES`)

### Preserved WO-05 Node Types (12)
`repository`, `language`, `framework`, `component`, `source_file`, `route`, `db_model`, `db_table`, `auth_boundary`, `dependency`, `external_service`, `personal_data`

### Extended WP-06 Node Types (19)
`application`, `source_revision`, `package`, `module`, `service`, `function`, `api_endpoint`, `api_handler`, `auth_mechanism`, `authz_mechanism`, `database`, `data_asset`, `config_artifact`, `deployment_artifact`, `test_artifact`, `security_finding`, `engineering_diagnostic`, `compliance_observation`, `trust_boundary`

Total validated node types: **31**. Unknown node types are rejected at `AtlasNodeData` validation.

---

## 4. Canonical & Legacy Relation Types (`VALID_RELATION_TYPES`)

### Canonical WP-06 Upper-Case Relations (18)
`CONTAINS`, `IMPORTS`, `DEPENDS_ON`, `DECLARES`, `DEFINES`, `ROUTES_TO`, `CALLS`, `READS_FROM`, `WRITES_TO`, `AUTHENTICATES_WITH`, `AUTHORIZES_WITH`, `PROCESSES_DATA`, `REFERENCES`, `DEPLOYED_WITH`, `TESTED_BY`, `AFFECTED_BY`, `CORROBORATES`, `CROSSES_BOUNDARY`

### Backward-Compatible WO-05 Legacy Relations
Preserved verbatim in `LEGACY_RELATION_TYPES` so all existing WO-05 indexer rules and integration tests continue to operate without breaking historical records (e.g., `contains`, `imports`, `depends_on`, `declares_dependency`, `defines_model`, `exposes`, `implements`, `persists_to`, `potential_egress_to`, `protected_by`, `processes_pii`, `reads_from`, `uses_framework`, `uses_model`, `written_in`, `calls_external`, `contradicts`, `analysis_incomplete`, `rejected_untrusted_path`, etc.).

Arbitrary untyped relation strings outside `VALID_RELATION_TYPES` are rejected by Pydantic `ValidationError`.
