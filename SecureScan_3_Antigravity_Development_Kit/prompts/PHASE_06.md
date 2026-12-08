# Phase 06 — Swarm all 24 agents

Read AGENTS.md (merge with existing rules if needed), docs/MASTER_BLUEPRINT.md and planning/PROGRESS.md. Follow the phase-specific specs below. Inspect existing code before editing. Work only in a clean/reviewed branch; do not discard unrelated changes. Use local authorized fixtures, no paid resources or live scans. If predecessor is not PASS, stop and report blocker unless this is phase 01.

Before coding: produce a short change plan, file mapping and test plan. Then implement the actual phase, in small batches if necessary. No placeholder-only completion. Run relevant unit/integration/security/regression checks. For every requirement report evidence, exact test command, exit status and unresolved limitation. Write docs/phase-reports/PHASE_06.md and update planning/PROGRESS.md. If mandatory gate fails or requires external review, mark BLOCKED, not PASS. Stop after this phase; do not automatically proceed.

## Required files
- docs/AGENT_SPECIFICATION.md
- docs/AGENT_PERMISSION_MATRIX.md
- docs/ATLAS_SPECIFICATION.md
- docs/EVIDENCE_SPECIFICATION.md

## Implementation
Implement model gateway, local inference, typed manifests A01–A24, bounded task DAG, tool permission enforcement, retrieval, structured results and real events. Register unavailable engine dependencies explicitly. Test each role against fixture context; later phases activate real integrations.

## Mandatory gate
All 24 manifests and permission tests present; actual local model smoke test or BLOCKED; invalid model output rejected; prompt injection tests; no unrestricted shell.

## Deliverable report format
- Revision and changed files
- Requirements implemented / not implemented
- Tests and actual exit codes
- Evidence artifact paths
- Security and compatibility risks
- Remaining blockers / next action
- Status: PASS or BLOCKED (human review required)
