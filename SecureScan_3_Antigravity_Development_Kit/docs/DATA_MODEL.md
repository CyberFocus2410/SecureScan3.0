# Data Model

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Use UUID primary keys; tenant_id on customer-owned entities, composite tenant-aware foreign keys, timestamps and revision fields. Unique keys for job idempotency, finding fingerprint per project, webhook event ID and policy version. Use RLS or equivalent enforced tenant filters plus object-store authorization; verify cross-tenant negative tests. Encrypt artifacts; store vault refs only. Evidence is append-only with retention-aware deletion, not immutable forever. Migration tests: clean install, upgrade copy of existing DB, downgrade where supported, backup restore and tenant isolation. Index tenant/project/status, scan timestamps and stable fingerprint; pagination for large histories.

## Governing blueprint extracts

### Database architecture

| Domain | Principal tables |
|---|---|
| Identity | users, organizations, memberships, roles, permissions |
| Applications | projects, repositories, environments, assets |
| Authorization | scopes, ownership_verifications, execution_approvals |
| Assessments | scans, scan_tasks, engine_runs, tool_versions |
| AI | agent_runs, agent_tasks, model_usage, agent_events |
| Evidence | findings, evidence_artifacts, evidence_links, finding_history |
| Atlas | graph_nodes, graph_edges, code_index |
| Testing | test_suites, test_cases, test_runs, test_results |
| Performance | load_profiles, load_runs, performance_metrics |
| Privacy | data_categories, data_flows, processing_activities |
| Compliance | frameworks, policy_versions, controls, control_assessments |
| Risk | risk_scenarios, risk_estimates, remediation_costs |
| Resolve | patches, verification_runs, pull_requests |
| Monitoring | monitors, alerts, incidents, observations |
| Release | release_policies, release_decisions, approved_exceptions |
| Integrations | integrations, credential_refs, webhook_events |
| Governance | audit_logs, retention_policies, deletion_requests |

Tenant isolation applies to all customer-owned records and artifacts. Credentials are vault references, not plaintext fields.
