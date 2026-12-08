# Deferred capabilities register

These rows record future phase ownership. Phase 01.5 enforcement and verified corrections are recorded in the [blocker closure register](FR_BLOCKER_CLOSURE.md). Overall Phase 01 acceptance remains pending independent review and explicit human approval.

| Finding | Limitation | Current restriction and evidence | Phase | Future enabling gate |
|---|---|---|---|---|
| G05 / G22 | Org identity, OIDC, tenant/project RBAC and capability revocation missing | Existing access is session-scoped in API tests. Central management is absent. | 02 | Signed identity/session lifecycle, explicit project grants, tenant isolation and revocation tests from API through artifacts. |
| G02 / G03 / G06 / FR-01 | Scoped worker isolation, resource/egress limits and active cancellation missing | DAST refused before network and running-job cancellation returns 409. Static audit creation, upload and worker execution refuse under the baseline capability policy. | 03 | Before enabling, verify pre-import and pre-execution gates, namespace/alternatives, no host socket, leases, isolation, quotas, egress and worker kill semantics. |
| G08 / G18 | Complete evidence engine, integrity and retention/governance missing | Historical artifacts labeled and bytes retained in report fixture. Phase 01.5 reconciles required execution evidence and preserves unknown provenance. | 04 | Durable provenance, retention, immutable artifact authorization and verification at every export. |
| G11 | AI provider gateway and agents unavailable | Existing route uses deterministic answer path unless provider supplied internally. No tenant-configurable gateway or agent dispatch was established. | 06 | Scoped providers, data-boundary/permission tests and provenance under failures. |
| G02 / G21 | Dynamic assessment and broad scanner adapters unavailable or incomplete | Dynamic tests denied before networking. Managed tools enforce receipts. Standalone tests do not certify the application adapter. | 08 | After Phase 03 isolation, confirm authorization, bounded checks, per-adapter error contracts, verified versions and rule-level evidence with controlled fixtures. |
| G23 | Runtime database/API assurance | Runtime DB scanner gate rejects before transport. Positive assessment fixtures are held. | 09 | Authorized connectors/scopes with expiry, destination validation and deliberate refusal/termination checks. |
| G09 / IR-02 | Verified patch and actual provider writes | Unauthorized callers rejected and provider-unavailable service has no creation receipt. No external write. | 13 | Approved immutable patch, valid base commit, narrowly scoped provider, authorization receipt and explicit provider failure mapping. |
| G13 | Full monitoring/scheduling not validated | No review job was dispatched to a live provider. Existing scheduler remains source-reviewed only and through its own network/execution prerequisites. | 14 | Scoped timers, deduplication, backoff, failures and restricted webhook/worker interfaces. Confirm supported activation paths before enabling. |
| G06 / FR-02 | Full release gateway | The existing command requires persisted mandatory coverage and current assessment evidence alongside findings thresholds. | 15 | The full release gateway must account for missing coverage, authorization and outcome completeness. |
| G10 / G14 | Distribution/redistribution and supported production configurations | Local Docker and developer evidence only. Unresolved artifacts remain unverified and outside managed installation defaults. | 17 | Verify all package and binary sources, licenses/redistribution obligations, immutable builds and independent production isolation review. |

See the [Phase 01.5 test inventory](PHASE_01_5_TEST_INVENTORY.md) for exact fixture status.

## Phase 01.6 restriction review

| Phase | Boundary disposition |
|---|---|
| 02 | Organization identity, OIDC, RBAC, session lifecycle and central revocation remain absent. Existing session ownership checks passed within the baseline model. |
| 03 | Audit intake, uploads and worker execution stay disabled. Enabled DPDP source-reading paths must close under FR-01 before the static isolation restriction can support an acceptance deferral. Keep job leases, isolated ingestion, egress, resource limits and reactivation in Phase 03. |
| 04 | Existing artifact bytes are preserved. Historical scanner-run mislabeling is an enabled result-path defect under FR-03 and remains a baseline blocker. Full provenance governance, storage, lifecycle and retention stay here. |
| 06 | AI provider gateway remains future work. The existing deterministic fallback does not establish a production-provider workflow. |
| 08 | Dynamic execution is unavailable; external scanner adapters retain their verification gates. External OSV tests in this review are contracts only. |
| 09 | Runtime database scanner refusal passed. Full runtime API/DB assessment stays unavailable. The local static API fixture passed without runtime assessment. |
| 13 | The provider-unavailable regression passed. Live GitHub writes remain unavailable. |
| 14 | Stored-record comparison passed without scheduling or webhook delivery. Full continuous assessment and schedule activation remain future work. |
| 15 | The existing CI command is enabled. Unsupported applicability and malformed SBOM coverage are baseline defects under FR-02. Full gateway work stays here. |
| 17 | Deployment acceptance, licensing and redistribution remain future gates. No deployment egress or production isolation was verified. |

[Amendment proposal](BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md)

## Phase 01.7 remediation and activation gates

The three prior open FR findings have implementation evidence awaiting independent signoff. Phase 03 still owns isolated ingestion, source analysis and worker reactivation. Phase 04 owns expanded evidence governance. Phase 08 and 09 retain engine approval gates for external scanning, dynamic and API/database coverage. Phase 13 provider writes, Phase 14 scheduling and Phase 17 deployment/egress remain deferred. Organization and project authorization stays assigned to Phase 02. No capability was reactivated.

[Invariants and reactivation conditions](ARCHITECTURAL_INVARIANTS.md) | [Results](PHASE_01_7_REGRESSION_RESULTS.md)

## Phase 01.8 independent restriction review

The static/worker boundary remains disabled as intended. The open CI, dependency and provenance defects apply to the baseline and cannot be deferred as future feature work. Existing owners, enabling conditions and positive-path tests are retained. [Final controlled deferrals](FINAL_CONTROLLED_DEFERRALS.md) | [Open invariant evidence](FINAL_INVARIANT_SIGNOFF.md)
