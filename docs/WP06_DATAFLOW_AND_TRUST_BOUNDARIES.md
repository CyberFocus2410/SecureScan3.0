# WP-06 Data-Flow and Trust Boundaries

**Authoritative Implementation:** `backend/app/atlas/intelligence.py` (`extract_bounded_static_dataflow`, `discover_trust_boundaries`)

---

## 1. Bounded Static Data-Flow Extraction (`extract_bounded_static_dataflow`)

`extract_bounded_static_dataflow()` performs bounded, non-executing static analysis over repository source files to identify candidate flows from untrusted input sources to sensitive sinks:

- **Python AST Analysis**: Parses `.py` files with `ast.parse()` under strict file-count (`max_files`), file-size (`max_file_bytes`), and edge-count (`max_dataflow_edges`) budgets. Detects HTTP request input sources (e.g., `request`, `query`, `body`, `params`, `headers`, `form`) flowing into sensitive sinks (SQL/database execution, subprocess/command execution, filesystem access, outbound HTTP calls, template rendering, or logging).
- **JavaScript / TypeScript Bounded Analysis**: Scans `.js/.ts/.jsx/.tsx` files under identical file and byte budgets for request/input tokens (`req.body`, `req.query`, `req.params`, `searchParams`) co-occurring with sensitive sinks (`db.query`, `sql`, `exec`, `eval`, `fetch`, `innerHTML`).
- **Epistemic Labeling**: All static data-flow edges are strictly labeled `label="inferred"` with `observation_modality="inferred_static"` and `extractor="wp06_static_dataflow"`. They are **never** labeled `observed`.
- **Safety & Completeness**: Symlinks escaping the repository root, binary files, oversized files, and syntax-broken files are safely skipped with explicit `truncated` / `skipped_files` telemetry recorded.

---

## 2. Candidate Trust-Boundary Discovery (`discover_trust_boundaries`)

`discover_trust_boundaries()` inspects the populated `AtlasGraph` to synthesize explicit `trust_boundary` nodes and `CROSSES_BOUNDARY` edges for five architectural boundary classes:

1. **Public API Ingress (`boundary:public_ingress`)**: Routes/endpoints exposed to external callers.
2. **Authentication / Authorization (`boundary:auth_enforcement`)**: Auth/authz mechanisms and protected routes.
3. **Database Persistence (`boundary:database_persistence`)**: Application-to-database/table read/write transitions.
4. **External Service Egress (`boundary:external_egress`)**: Outbound calls to third-party APIs or external services.
5. **Sensitive / Personal Data Handling (`boundary:personal_data`)**: Components processing PII or regulated personal data.

All synthesized `CROSSES_BOUNDARY` edges carry `label="inferred"` (`observation_modality="inferred_static"`) and provenance pointing back to the underlying observed nodes. Atlas explicitly communicates that trust boundaries are **static architectural candidates**, not proof of runtime enforcement.
