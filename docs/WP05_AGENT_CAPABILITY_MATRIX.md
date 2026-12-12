# WP-05 — 24-Agent Capability Matrix (A01–A24)

**Registry Source:** `agent-registry/agents.json`, `backend/app/swarm/contracts.py`, `backend/app/swarm/intelligence.py`

> **Honesty Notice:** Because no local Ollama model is pulled (`available_models: []`) and no remote model provider is authorized for customer data transfer (`H-016`), real live LLM inference is currently `CONFIGURATION_REQUIRED`. All 24 agents have strict Pydantic v2 contracts and deterministic/HTTP-mocked orchestration verification (`FIXTURE_VERIFIED` / `IMPLEMENTED_RESTRICTED`).

| Agent ID | Name | Group | WP-05 Disposition | Primary Operations & Restrictions |
|---|---|---|---|---|
| **A01** | Master Orchestrator | Planning | `FIXTURE_VERIFIED` | Adaptive specialist selection, deterministic DAG cycle/depth/count validation, persisted plan |
| **A02** | Architecture Analyst | Planning | `FIXTURE_VERIFIED` | Reads observed Atlas nodes/edges (`read_atlas_relationships`) |
| **A03** | Repository Analyst | Planning | `FIXTURE_VERIFIED` | Reads bounded repo metadata & source revision (`read_repository_context`) |
| **A04** | Threat Modeling Agent | Planning | `IMPLEMENTED_RESTRICTED` | Typed contract verified; evidence-supported threat modeling gated on model provider (`H-016`) |
| **A05** | Code Quality Agent | Engineering | `FIXTURE_VERIFIED` | Reads actual WP-04 E02 diagnostics (`read_engineering_diagnostics`) |
| **A06** | Build & Runtime Agent | Engineering | `IMPLEMENTED_RESTRICTED` | Respects `H-015` microVM restriction; `execute_app_build`/`runtime` denied |
| **A07** | Functional Testing Agent | Engineering | `IMPLEMENTED_RESTRICTED` | Respects `H-015`; never fabricates executed tests (`execute_app_test` denied) |
| **A08** | API Intelligence Agent | Engineering | `IMPLEMENTED_RESTRICTED` | Typed contract verified; separates observed vs inferred endpoints |
| **A09** | Database Intelligence Agent | Engineering | `IMPLEMENTED_RESTRICTED` | Typed contract verified; read-only authorized schema evidence |
| **A10** | Performance Agent | Engineering | `IMPLEMENTED_RESTRICTED` | Typed contract verified; never fabricates latency/load metrics |
| **A11** | Accessibility Agent | Engineering | `IMPLEMENTED_RESTRICTED` | Typed contract verified; reports `NOT_VERIFIED` without runtime DOM evidence |
| **A12** | Application Security Agent | Cybersecurity | `FIXTURE_VERIFIED` | Investigates persisted E06 SAST findings (`read_assessment_evidence`) |
| **A13** | Auth & Authz Agent | Cybersecurity | `FIXTURE_VERIFIED` | Investigates auth/session/RBAC findings (`read_assessment_evidence`) |
| **A14** | Credential Security Agent | Cybersecurity | `FIXTURE_VERIFIED` | Investigates redacted secret findings; zero access to raw credentials |
| **A15** | Supply Chain Agent | Cybersecurity | `FIXTURE_VERIFIED` | Investigates SBOM/dependency/license findings; respects `H-014` advisory freshness |
| **A16** | Cloud Security Agent | Cybersecurity | `IMPLEMENTED_RESTRICTED` | Typed contract verified; respects `H-013`/`H-014` connector restrictions |
| **A17** | AI Security Agent | Cybersecurity | `IMPLEMENTED_RESTRICTED` | Typed contract verified; investigates AI/LLM findings |
| **A18** | DPDP Compliance Agent | Compliance | `IMPLEMENTED_RESTRICTED` | Typed contract verified; maps observations to DPDP controls with legal qualifications |
| **A19** | Regulatory Compliance Agent | Compliance | `IMPLEMENTED_RESTRICTED` | Typed contract verified; never claims certification |
| **A20** | Financial Risk Agent | Compliance | `IMPLEMENTED_RESTRICTED` | Typed contract verified; explicit FAIR assumptions, never sums statutory maxima |
| **A21** | Evidence Correlation Agent | Correlation | `FIXTURE_VERIFIED` | Cross-tool corroboration, duplicates, contradictions (`edge_label="inferred"`) |
| **A22** | Remediation Agent | Correlation | `FIXTURE_VERIFIED` | Evidence-backed Fix Pack proposals (`requires_human_approval=True`, `auto_apply=False`) |
| **A23** | Independent Verifier | Correlation | `FIXTURE_VERIFIED` | Independent DB evidence lookup; deterministic failure overrides model agreement |
| **A24** | Reporting Agent | Correlation | `FIXTURE_VERIFIED` | Evidence-backed report with zero unsupported numerical scores |
