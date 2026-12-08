# Atlas Specification

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Graph node identity: tenant/project/revision/type/stable symbol or asset ID. Edge: from/to, relationship, evidence IDs, observation status, confidence, parser version. Extract deterministic imports/routes/calls first; label dynamic or inferred links. Incremental reindex by content hash, remove stale relationships on revision changes, retain historical snapshots. Queries: endpoint-to-handler, handler-to-data-store, dependency reachability, personal data paths, related findings, patch impact. Retrieval must filter tenant and revision before ranking. Test cross-file and cross-service fixtures, unresolved dynamic calls and false correlations.

## Governing blueprint extracts

### SecureScan Atlas

Graph entities: repository/revision, file, function, class, API endpoint, authentication policy, database, table, redacted credential reference, dependency, infrastructure asset, personal data category, third-party service, vulnerability, runtime failure, performance issue, compliance control, financial risk and remediation. Extract imports, calls, routes and data flows, then retrieve relevant subgraphs per agent. Store graph records in PostgreSQL, compute using NetworkX and use pgvector for semantic retrieval; consider Neo4j only if justified. Label relationships observed, inferred, contradicted or not verified. Example: investigate whether a missing database index causes latency and errors and whether associated logging exposes personal data, linking all evidence without asserting unsupported causation.
