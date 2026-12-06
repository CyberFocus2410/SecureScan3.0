# Remediation Spec

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Use exact revision and isolated worktree; scope patch to approved files; preserve base diff and patch hash. Run baseline tests first and record preexisting failures. Verification requires independent process, original finding retest and applicable build, functional, API, database, performance, privacy and dependency checks. Missing mandatory checks → inconclusive. A22 cannot approve; A23 cannot edit; developer reviews diff and evidence before authorized PR creation. No auto-merge/deploy. Test fix, non-fix, regression, canceled verification and stale base revision. Keep rollback instructions.

## Governing blueprint extracts

### Resolve — verified remediation

Lifecycle: validate finding → investigate root cause → identify affected components → generate proposed patch → isolated Git worktree → build and functional testing → security regression testing → performance and privacy impact review → independent verification → developer approval → GitHub pull request → post-deployment reassessment. Support code, configuration and dependency corrections plus compliance workflows. Required checks: original finding, functionality, compilation, API contracts, database integrity, performance, privacy and supply-chain risk. Missing or failed required checks prevent verified status. Remediation agents cannot approve their own changes; no automatic production deployment.
