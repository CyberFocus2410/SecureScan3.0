# Baseline security boundary

The boundary below applies to the reviewed worktree only. The development gate is **BLOCKED**. No production security acceptance was given.

| Entry or boundary | Verified state | Required restriction |
|---|---|---|
| Repository registration and upload metadata | Independent session-specific public registration and owner-only metadata, including uploads. Synthetic tests denied cross-session access. | Anonymous UUID sessions are bearer capabilities. Keep access scoped and private. Organization identity, expiry, revocation and project RBAC require Phase 02. |
| Audit, finding, report and remediation access | Owner and cross-session paths tested. Historical report bytes preserved. Expired report artifacts denied. | Legacy finding details and unknown provenance need explicit labels before relying on them. Scope tests do not establish general tenancy. |
| Operator tooling | Token-protected endpoint denied missing or incorrect credentials in tests. | Operator access only. Diagnostic availability does not prove sandbox or adapter execution. |
| Repository assessment submission and worker entry | Enabled. No verified isolation gate precedes queueing and importing. Version probe cannot establish namespace capability. There are hosted/shared and development execution alternatives. | Keep deployments from accepting untrusted repository assessments until dispatch, acquisition and execution fail closed. Do not enable this capability by changing Docker privileges or namespace policy without an isolated deployment design and evidence. |
| Runtime assessments | The runtime path refuses use without the isolated boundary. Defensive tests assert rejection before transport. | Keep unavailable. No target, active probe, or remote service was used in review. |
| Outbound HTTP | Fixed resolver ownership path and allowlisted webhooks use the guarded helper. Numeric destination, TLS identity, response bounds and redirect denial confirmed through unit fixtures. | Host egress for Git, OS and build/package clients remains a different boundary. No live public-target assessment or live certificate verification exercise was performed. |
| GitHub writes | Provider integration unavailable and no synthetic creation receipt. | No external PR. Scope the future provider, patch and developer approval contract under Phase 13. |
| Stored evidence and reports | Historic artifacts labeled while retaining bytes. CURRENT_PIPELINE denotes evaluation revision. | Audit confidence remains limited by open completion and provenance defects. No legal or security certification. |
| Infrastructure | Disposable PostgreSQL, Redis and Uvicorn passed scoped checks. Linux Bubblewrap probe failed. | Database and queue connectivity give no evidence of assessment isolation. Active jobs and scanner dispatch were excluded. |

Source and closure requirements are recorded in the [final source review](FINAL_BASELINE_REVIEW.md).

## Phase 01.6 independently verified changes to the boundary

- Audit intake, upload and worker dispatch enforce unavailable execution. The current implementation still has enabled DPDP routes that can hand source to an in-process parser. Treat this portion of the source boundary as open until FR-01 is independently closed.
- Historical artifact bytes, finding metadata and session authorization controls passed within local fixtures. Historical scanner-run claims and unsupported mandatory-coverage conclusions remain open.
- Liveness and control-plane readiness do not authorize assessment. This separation and 503 audit submission were verified with real local services. No deployment security acceptance follows.

[Independent closure review](FR_INDEPENDENT_CLOSURE_REVIEW.md)

## Phase 01.8 reviewed boundary

Current submission, upload, direct source services and stale RQ delivery refuse before prohibited I/O. DPDP history is persisted-only. A ready control plane does not imply runnable assessment. Historical artifact bytes remain preserved. Enabled scanner-run and SBOM export classifications and the CI startup/coverage contract remain open and are outside any acceptance recommendation. [Independent invariant signoff](FINAL_INVARIANT_SIGNOFF.md)
