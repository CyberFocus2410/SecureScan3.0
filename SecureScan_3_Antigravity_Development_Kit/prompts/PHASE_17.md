# Phase 17 — Production hardening

Read AGENTS.md (merge with existing rules if needed), docs/MASTER_BLUEPRINT.md and planning/PROGRESS.md. Follow the phase-specific specs below. Inspect existing code before editing. Work only in a clean/reviewed branch; do not discard unrelated changes. Use local authorized fixtures, no paid resources or live scans. If predecessor is not PASS, stop and report blocker unless this is phase 01.

Before coding: produce a short change plan, file mapping and test plan. Then implement the actual phase, in small batches if necessary. No placeholder-only completion. Run relevant unit/integration/security/regression checks. For every requirement report evidence, exact test command, exit status and unresolved limitation. Write docs/phase-reports/PHASE_17.md and update planning/PROGRESS.md. If mandatory gate fails or requires external review, mark BLOCKED, not PASS. Stop after this phase; do not automatically proceed.

## Required files
- docs/THREAT_MODEL.md
- docs/DEPLOYMENT_SPEC.md
- docs/BENCHMARK_SPEC.md
- docs/ACCEPTANCE_CRITERIA.md

## Implementation
Review SecureScan itself, isolation, tenant data, secrets, quotas, backups, restore, observability, failure modes, license inventory and dependency provenance. Run benchmark suite and document measured resource costs.

## Mandatory gate
Independent audit and restore drill evidence; no critical release blockers; benchmark results with denominator and limitations; external review gaps BLOCKED.

## Deliverable report format
- Revision and changed files
- Requirements implemented / not implemented
- Tests and actual exit codes
- Evidence artifact paths
- Security and compatibility risks
- Remaining blockers / next action
- Status: PASS or BLOCKED (human review required)
