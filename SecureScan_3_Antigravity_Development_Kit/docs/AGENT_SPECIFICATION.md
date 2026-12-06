# Agent Specification

**Status:** Target requirements; implementation and external legal/tool compatibility verification pending. Preserve existing behavior. See MASTER_BLUEPRINT.md and ../AGENTS.md.

## Implementation requirements

Each agent manifest contains agent_id, version, system instructions, allowed operations, input/output schema, dependencies, model class, retrieval budget, timeout, token budget, max steps and evaluation fixture. Task output: status, observations, evidence IDs, proposed next steps, uncertainty, coverage and usage. A01 delegates only registered tasks; A02–A04 establish context; A05–A20 investigate; A21 correlates; A22 proposes patches; A23 independently verifies; A24 summarizes only persisted evidence. Agent failure must not suppress deterministic engine results. Use same model with sequential roles on low-memory systems. Evaluate structured output, unsupported claims, malicious repository instructions, missing evidence, bounded retries and permission denials for each role.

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

### AI model and inference infrastructure

Use LangGraph, OpenHands SDK (subject to evaluation), Pydantic schemas, Celery/Redis, Tree-sitter, Ripgrep, Sentence Transformers and PostgreSQL/pgvector. The custom gateway supports Ollama, llama.cpp, vLLM, OpenAI-compatible endpoints, optional Gemini/OpenAI/Anthropic and customer-hosted models. Default development uses local open-weight coding models such as Qwen Coder; select models by benchmark, RAM and latency. Small models or parsers classify files; embeddings retrieve context; stronger models reason across code and propose patches; deterministic tools validate results. Versioned rules govern compliance. Every agent has a task budget, typed tool permissions, structured outputs and context limits. Treat repository contents and tool output as untrusted data. Do not transmit secrets or proprietary code to unauthorized model providers.
