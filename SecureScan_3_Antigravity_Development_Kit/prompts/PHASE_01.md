# Phase 01 — Existing repository audit

Read AGENTS.md (merge with existing rules if needed), docs/MASTER_BLUEPRINT.md and planning/PROGRESS.md. Follow the phase-specific specs below. Inspect existing code before editing. Work only in a clean/reviewed branch; do not discard unrelated changes. Use local authorized fixtures, no paid resources or live scans. If predecessor is not PASS, stop and report blocker unless this is phase 01.

Before coding: produce a short change plan, file mapping and test plan. Then implement the actual phase, in small batches if necessary. No placeholder-only completion. Run relevant unit/integration/security/regression checks. For every requirement report evidence, exact test command, exit status and unresolved limitation. Write docs/phase-reports/PHASE_01.md and update planning/PROGRESS.md. If mandatory gate fails or requires external review, mark BLOCKED, not PASS. Stop after this phase; do not automatically proceed.

## Required files
- docs/MASTER_PRD.md
- docs/MASTER_FRD.md
- docs/ARCHITECTURE.md
- docs/ENGINE_REGISTRY.md
- docs/TOOL_INTEGRATION_SPEC.md
- docs/THREAT_MODEL.md

## Implementation
Inventory actual tree, git state, stack, routes, models, engines, UI, tests, migrations, environment variables (names only), deployment and licenses. Map all 24 engines and 24 agents to actual files or absent status. Establish baseline tests; run only safe local commands and existing tests after inspecting their scripts. Produce docs/audit/BASELINE.md, CAPABILITY_MATRIX.md, GAP_REGISTER.md and dependency/ownership register. Do not implement broad changes.

## Mandatory gate
Baseline commands and outputs recorded; every capability classified implemented/tested, documented only, absent or blocked; no secret values; blockers identified.

## Deliverable report format
- Revision and changed files
- Requirements implemented / not implemented
- Tests and actual exit codes
- Evidence artifact paths
- Security and compatibility risks
- Remaining blockers / next action
- Status: PASS or BLOCKED (human review required)
