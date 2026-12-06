# Source-analysis entry-point inventory

| Class | Operation | Enforcement and current state |
|---|---|---|
| A | Owner-scoped audit history, controls, findings, scanner runs, stored evidence, reports and artifacts | Session checks precede database/artifact access. Evidence provenance distinguishes recorded from current status. |
| A | DPDP data flows and readiness GET | Only the audit's persisted snapshot is returned. Missing evidence gives 503. No recomputation or fallback to fixtures or service files. |
| B | Repository registration and metadata; target scope, DNS ownership and questionnaire | Existing scope/ownership checks apply. Registration stores metadata. Questionnaire updates operate on stored observations and answers. Target DNS checks perform scoped ownership verification without reading repository source. |
| B | Liveness, dependency readiness, operator diagnostics, risk aggregation, schedule comparison and CI | Health and version probes do not authorize execution. Comparison and CI evaluate persisted rows. Positive scheduling/provider acceptance remains deferred. |
| C | Audit submit and repository upload | The centralized capability is checked before queue dispatch or body parsing. ZIP/folder service entry checks again. |
| C | RQ, retries, direct worker and repository importer | The worker checks before queued claim, worktree or scanner access; imports check before source transport. Current grant handling remains independent of capability. |
| C | Language inventory, DPDP evidence extraction and source-backed readiness subservices | Service-level checks prevent direct filesystem calls. Readiness without a source argument may aggregate persisted or questionnaire input. |
| C | SBOM and manifest inventory | The inventory service checks before path inspection, file reads and parsing. Scoped dependencies are classified before evidence can satisfy coverage. |
| C | Static adapters, adjunct analyzers and sandbox processes | The worker checks before invoking adapter internals. The shared process runner checks independently. Fixtures substitute the guard only for known inert local input. |
| C | Dynamic and runtime database assessment | Prior denial paths remain active. No runtime network or assessment was enabled. |

Future execution requires Phase 03 isolation and authorization evidence. Historical reads can operate with an unavailable runner. No earlier service version is covered by these controls.
