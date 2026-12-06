# Phase 05 — Repository intelligence and Atlas

Read AGENTS.md (merge with existing rules if needed), docs/MASTER_BLUEPRINT.md and planning/PROGRESS.md. Follow the phase-specific specs below. Inspect existing code before editing. Work only in a clean/reviewed branch; do not discard unrelated changes. Use local authorized fixtures, no paid resources or live scans. If predecessor is not PASS, stop and report blocker unless this is phase 01.

Before coding: produce a short change plan, file mapping and test plan. Then implement the actual phase, in small batches if necessary. No placeholder-only completion. Run relevant unit/integration/security/regression checks. For every requirement report evidence, exact test command, exit status and unresolved limitation. Write docs/phase-reports/PHASE_05.md and update planning/PROGRESS.md. If mandatory gate fails or requires external review, mark BLOCKED, not PASS. Stop after this phase; do not automatically proceed.

## Required files
- docs/ATLAS_SPECIFICATION.md
- docs/ARCHITECTURE.md
- docs/ENGINE_REGISTRY.md
- docs/THREAT_MODEL.md

## Implementation
Implement E01 snapshot ingestion, safe archive handling, parsing, symbol/import/route indexes, revision-aware graph, incremental indexing, tenant-scoped retrieval and evidence-linked data flow.

## Mandatory gate
Known fixture graph links correct; inferred links labeled; stale edges removed; cross-tenant retrieval denied.

## Deliverable report format
- Revision and changed files
- Requirements implemented / not implemented
- Tests and actual exit codes
- Evidence artifact paths
- Security and compatibility risks
- Remaining blockers / next action
- Status: PASS or BLOCKED (human review required)
