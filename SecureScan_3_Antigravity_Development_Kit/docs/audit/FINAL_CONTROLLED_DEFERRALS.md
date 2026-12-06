# Final review of proposed controlled deferrals

Phase ownership is recorded below. Approval is withheld for this snapshot. The enabled CI and provenance defects and the SBOM evidence failures remain baseline blockers.

| Future phase and owner role | Current restriction | Evidence required before enabling |
|---|---|---|
| 02, identity/platform | Session-scoped access remains enforced. Organization identity, OIDC, centralized revocation and tenant/project RBAC are absent. | Trusted login and refresh lifecycle, tenant and project isolation, role enforcement and revocation propagation tests. |
| 03, execution/platform | Static submission, upload and worktree-backed assessment are unavailable. Direct source readers and stale jobs fail closed as tested. | Verified scoped acquisition and isolated workers, capability leases, resource and egress restrictions, cancellation and retained 15 isolation-dependent positive tests. |
| 04, evidence/platform | Existing artifact authorization and original byte preservation are supported. The live scanner-run and SBOM export provenance defects remain baseline blockers. | Durable evidence linkage, integrity, versioning, retention and export acceptance. |
| 06, AI/platform | Existing explanation entry has deterministic fallback and does not configure the full gateway or 24 production agents. No external model call was used. | Provider authorization and redacted data boundaries, provenance and scope tests, individual agent acceptance. |
| 08, security engines | Runtime/dynamic work remains disabled and managed external scanner claims are limited to existing evidence. Live OSV remains unverified. | Approved scanner distributions, bounded external adapter checks and isolated dynamic acceptance after Phase 03. |
| 09, runtime/API/database | Runtime DB refusal remains in force; API static fixtures do not enable runtime assessment. | Scoped connectors and live permission boundaries, safe runtime fixture tests after isolated runner availability. |
| 13, remediation/integrations | Real GitHub provider writes remain unavailable through the existing fail-closed provider path. | Verified patch and rollback flow, explicit provider authorization, valid receipt and human approval tests. |
| 14, continuous assessment | Existing scheduler compares persisted audits; no full continuous dispatch was enabled. | Scoped scheduled execution, deduplication, backoff, authorized notifications and failure tests. |
| 17, production/security operations | No production isolation, licensing or distribution acceptance was granted. | Independent deployment and egress validation, licensing and distribution checks, recovery rehearsal and review approval. |

The seven later-engine positive tests and all 15 isolation-dependent positive tests remain preserved. [Open invariant evidence](FINAL_INVARIANT_SIGNOFF.md) | [Draft amendment](BASELINE_ACCEPTANCE_AMENDMENT_PROPOSAL.md)

## Phase 01.10 disposition

The nine future phase assignments and their activation conditions remain in force as planned acceptance obligations. The 15 isolation-dependent and seven later runtime-engine cases remain in the suite, with their existing exclusions. The enabled dependency identity defect is a Phase 01 blocker. The controlled-deferral proposal remains unapproved, and the observed baseline restrictions remain in force. [Final baseline decision](FINAL_BASELINE_DECISION.md)

## Phase 01.17 disposition

All nine future phase assignments and all 22 deferred positive-path cases (15 isolation-dependent, 7 later runtime-engine) remain preserved without modification. Phase 01.17 resolves the root dependency scope reconciliation defect on the bounded npm contract while preserving all controlled deferrals pending independent closure and human approval.
