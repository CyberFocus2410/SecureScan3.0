# WP-06 Language Support Matrix

**Authoritative Implementation:** `backend/app/atlas/indexer.py`, `backend/app/atlas/intelligence.py`

---

## 1. Supported Languages & Static Extraction Capabilities

| Language / Artifact | Parser Mechanism | Extracted Nodes | Extracted Relationships | Static Data-Flow Support | Limitations |
|---|---|---|---|---|---|
| **Python** (`.py`) | Python `ast` module (no code execution) | `source_file`, `module`, `framework`, `route`, `api_endpoint`, `db_model`, `db_table`, `auth_boundary`, `personal_data`, `external_service`, `trust_boundary` | `CONTAINS`, `IMPORTS`, `DEFINES`, `ROUTES_TO`, `READS_FROM`, `WRITES_TO`, `PROCESSES_DATA`, `CROSSES_BOUNDARY`, `protected_by`, `calls_external` | **Yes** (`extract_bounded_static_dataflow` AST source-to-sink taint approximation, labeled `inferred`) | Dynamic `exec`/`eval`, metaprogramming, and cross-process RPC calls are not resolved statically; marked as static-only scope. |
| **JavaScript / TypeScript** (`.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`) | Bounded regex & manifest parsers (no `node` execution of repo code) | `source_file`, `framework`, `route`, `dependency`, `external_service`, `personal_data`, `trust_boundary` | `IMPORTS`, `ROUTES_TO`, `DEPENDS_ON`, `PROCESSES_DATA`, `CROSSES_BOUNDARY`, `calls_external` | **Yes** (bounded regex source-to-sink pattern detection for Express/Next/fetch/SQL sinks, labeled `inferred`) | Does not execute TypeScript compiler plugins or arbitrary Webpack/Vite configs; dynamic imports and complex AST control flow are approximate. |
| **SQL / Schema** (`.sql`, ORM models) | Bounded DDL / ORM static inspection | `db_table`, `db_model`, `personal_data`, `database` | `DEFINES`, `persists_to`, `PROCESSES_DATA` | Indirect via handler-to-table edges | Stored procedures and runtime migrations are not executed. |
| **Dependency Manifests** (`requirements.txt`, `pyproject.toml`, `package.json`, `pom.xml`, `go.mod`, `Cargo.toml`) | Structured text/JSON/TOML parsing | `dependency`, `package` | `DEPENDS_ON`, `declares_dependency` | N/A | Transitive lockfile resolution depends on committed lockfiles; network registry lookups are disabled in offline mode. |
| **OpenAPI / Config / IaC** (`openapi*.yaml/json`, `Dockerfile`, `compose*.yaml`) | Safe YAML/JSON parsing (`yaml.safe_load`) | `route`, `api_endpoint`, `config_artifact`, `deployment_artifact`, `trust_boundary` | `exposes`, `contradicts`, `DEPLOYED_WITH`, `REFERENCES` | N/A | Runtime environment variables and cloud IAM policies are outside static repository visibility. |

---

## 2. Explicit Non-Claims

- Atlas performs **static analysis only** in WP-06. It does NOT execute repository builds, startup scripts, or runtime instrumentation (those belong to restricted E03–E05 capabilities under `H-015`).
- Malformed or syntax-broken source files do not crash indexing; they are skipped gracefully with `analysis_incomplete` metadata recorded.
