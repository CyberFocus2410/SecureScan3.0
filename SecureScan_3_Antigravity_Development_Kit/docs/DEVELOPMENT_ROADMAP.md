# Development Roadmap

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Phase order is dependency order. Phase 06 registers all agents and validates available roles; later phases integrate their real tool backends, with final acceptance only at Phase 18. Phase 04 defines adapters and verifies existing engines; newly added adapters must pass the same contract in their own phases. Phase 16 integrates and regression-tests all UI; earlier phases may expose incremental UI. Phase status is NOT_STARTED, IN_PROGRESS, BLOCKED or PASS; only actual evidence can justify PASS. Never skip blockers; split large phases into reviewable batches without changing final scope.

## Governing blueprint extracts

### Full development roadmap — 18 phases

| Phase | Deliverable | Completion gate |
|---|---|---|
| 01 Existing audit | Inventory, validate engines, regression baseline | Existing baseline tested |
| 02 Platform foundation | DB, identity, projects, authorization | Tenant isolation and permissions pass |
| 03 Execution infrastructure | Registry, workers, scheduling, cancellation, events | Safe reproducible jobs |
| 04 Evidence engine | Findings, artifacts, provenance, deduplication | Valid evidence from every engine |
| 05 Repository & Atlas | Parsing, retrieval, graphs, data flows | Traceable relationships |
| 06 Swarm | Gateway, task graph, all 24 agents, permissions | All roles pass evaluations |
| 07 Engineering assurance | Code, build, runtime, functional, browser | Broken fixtures identified |
| 08 Cybersecurity expansion | SAST, DAST, auth, secrets, supply chain, cloud, AI | Supported categories benchmarked |
| 09 API & database | Contracts, connectors, configuration | Authorized integration tests pass |
| 10 Performance & resilience | Load, capacity, recovery, resources | Reliable approved workload metrics |
| 11 Compliance | DPDP, privacy flows, policy packs, manual evidence | Official-source and legal review |
| 12 Risk | Loss scenarios and prioritization | Reproducible assumptions and calculations |
| 13 Resolve | Patches, verification, GitHub PRs | Cross-domain verification passes |
| 14 Sentinel | Monitoring, alerts, regression, schedules | Controlled changes detected |
| 15 Gateway | Release decisions, exceptions, CI | Failed/unknown mandatory gates block |
| 16 Frontend integration | All dashboards, reports, live events | Real backend data on every screen |
| 17 Production hardening | Security audit, scale, recovery, abuse testing | No unresolved critical release blockers |
| 18 Full production release | Docs, pilots, benchmarks, support | Full acceptance criteria met |

The complete vision may require multiple years for a small team. Implementation should follow dependency order and measurable gates, not one enormous AI coding prompt.

### Master engineering documentation (22 specifications)

| File | Scope |
|---|---|
| MASTER_PRD.md | Product requirements |
| MASTER_FRD.md | Functional requirements |
| ARCHITECTURE.md | Technical architecture |
| AGENT_SPECIFICATION.md | All 24 agents |
| AGENT_PERMISSION_MATRIX.md | Permissions |
| ENGINE_REGISTRY.md | All 24 engines |
| TOOL_INTEGRATION_SPEC.md | Adapters and execution contracts |
| DATA_MODEL.md | Database schema |
| API_SPECIFICATION.md | API contracts |
| EVIDENCE_SPECIFICATION.md | Evidence architecture |
| ATLAS_SPECIFICATION.md | Graph |
| DPDP_POLICY_SPEC.md | DPDP controls |
| COMPLIANCE_SPECIFICATION.md | Other frameworks |
| RISK_ENGINE_SPEC.md | Risk models |
| REMEDIATION_SPEC.md | Patch and verification |
| PERFORMANCE_SPEC.md | Load and resource metrics |
| THREAT_MODEL.md | Platform security |
| DEPLOYMENT_SPEC.md | Deployment editions |
| UI_DESIGN_SPEC.md | Interface |
| BENCHMARK_SPEC.md | Evaluation |
| ACCEPTANCE_CRITERIA.md | Release requirements |
| DEVELOPMENT_ROADMAP.md | Implementation phases |

Use this master blueprint as the governing reference for subsequent Antigravity implementation prompts and detailed specifications.
