# Agent Permission Matrix

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Default deny. All roles may read only redacted authorized project evidence and write own task observations. A01 may schedule allowlisted tasks, never grant scope. A02–A04 may read authorized snapshot/index. A05–A20 may request assigned engine checks only through policy broker; private connectors require explicit grants. A21 reads evidence and writes inferred graph links. A22 may write only disposable patch worktree; cannot approve, merge or deploy. A23 reads patch and runs independent approved tests; cannot modify patch or approve its own result. A24 read-only reporting. No agent may access raw vault secrets, execute arbitrary shell commands, widen target scope or send confidential data to unapproved providers. Human-only actions: grant scope, approve intrusive checks, approve PR submission, accept exceptions, deploy. Test every deny rule.

## Governing blueprint extracts

### SecureScan Swarm — all 24 agents

| ID / agent | Responsibility |
|---|---|
| A01 Master Orchestrator | Assessment planning, task dependencies, lifecycle coordination |
| A02 Architecture | Frameworks, services, boundaries and topology |
| A03 Repository Intelligence | Index, retrieve code, track changes |
| A04 Threat Modeling | Assets, trust boundaries, security requirements and scope |
| A05 Code Intelligence | Syntax, logic, types, maintainability and cross-file issues |
| A06 Build & Runtime | Installation, compilation, startup and runtime failures |
| A07 Functional Testing | Authorized test cases against expected behavior |
| A08 API Intelligence | Endpoints, schemas, contracts and integrations |
| A09 Database Intelligence | Models, configuration, query performance and permissions |
| A10 Performance | Capacity, bottlenecks and resource utilization |
| A11 Accessibility & UX | Browser errors, accessibility and frontend speed |
| A12 Application Security | Static and runtime security investigation |
| A13 Authentication & Authorization | Identity, sessions, roles and account boundaries |
| A14 Credential Intelligence | Exposure, permissions, expiry and rotation |
| A15 Supply Chain | Vulnerable packages, provenance, licensing and integrity |
| A16 Cloud & Infrastructure | Cloud, containers and deployment policies |
| A17 AI Security | LLM apps, tools, RAG and information boundaries |
| A18 Privacy & DPDP | Personal data flows, safeguards and organizational evidence |
| A19 Regulatory Compliance | Applicable versioned laws and standards |
| A20 Financial Risk | Loss scenarios, remediation costs and consequences |
| A21 Correlation | Related observations and likely root causes |
| A22 Remediation | Proposed patches and configuration corrections |
| A23 Independent Verification | Evidence validation and regression testing |
| A24 Assurance & Reporting | Reports, release blockers and limitations |

Groups: A01–A04 planning; A05–A11 engineering; A12–A17 cybersecurity; A18–A20 compliance and business; A21–A24 correlation and assurance. Agents share model infrastructure, not unrestricted privileges. The orchestrator builds a bounded dependency graph; specialists investigate relevant retrieved context; evidence and Atlas correlate findings; independent verification evaluates patches. No unlimited child agents, arbitrary shell execution or self-authorized testing.

### Production security

Mandatory controls: MFA, secure sessions, project/organization RBAC, tenant isolation, SSRF protection and DNS/egress restrictions, explicit scope authorization, disposable execution environments, CPU/RAM/storage/network/runtime budgets, archive validation and filesystem containment, short-lived scoped credentials, prompt-injection defenses, encryption, tamper-evident audit logs, rate limits and quotas, retention/deletion, pinned tool images, backup and verified restore. No host Docker socket in untrusted workers, raw secrets in reports or model prompts, unsafe fallback, unrestricted third-party scanning or automatic production patch deployment. Use read-only database connectors and synthetic staging data for mutation tests. Provider key verification requires permission and supported APIs. Load tests require verified ownership, approved endpoints and workload, independent traffic budgets, cancellation and abort thresholds; prefer staging.
