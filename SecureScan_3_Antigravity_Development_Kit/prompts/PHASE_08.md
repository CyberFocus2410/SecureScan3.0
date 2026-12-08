# Phase 08 — Cybersecurity expansion

Read AGENTS.md (merge with existing rules if needed), docs/MASTER_BLUEPRINT.md and planning/PROGRESS.md. Follow the phase-specific specs below. Inspect existing code before editing. Work only in a clean/reviewed branch; do not discard unrelated changes. Use local authorized fixtures, no paid resources or live scans. If predecessor is not PASS, stop and report blocker unless this is phase 01.

Before coding: produce a short change plan, file mapping and test plan. Then implement the actual phase, in small batches if necessary. No placeholder-only completion. Run relevant unit/integration/security/regression checks. For every requirement report evidence, exact test command, exit status and unresolved limitation. Write docs/phase-reports/PHASE_08.md and update planning/PROGRESS.md. If mandatory gate fails or requires external review, mark BLOCKED, not PASS. Stop after this phase; do not automatically proceed.

## Required files
- docs/ENGINE_REGISTRY.md
- docs/TOOL_INTEGRATION_SPEC.md
- docs/THREAT_MODEL.md
- docs/AGENT_PERMISSION_MATRIX.md

## Implementation
Deliver E06–E08 and E10–E15: static, authorized bounded dynamic checks, auth, credentials, supply chain, IaC, cloud, transport, AI security. Reuse existing adapters. Use only controlled local fixtures for active checks. Provider credential status via supported authorized metadata, never use discovered secrets. Wire A12–A17.

## Mandatory gate
Each engine real fixture + clean/error tests; coverage by category; scope denial and redaction tests; no live targets or raw keys.

## Deliverable report format
- Revision and changed files
- Requirements implemented / not implemented
- Tests and actual exit codes
- Evidence artifact paths
- Security and compatibility risks
- Remaining blockers / next action
- Status: PASS or BLOCKED (human review required)
