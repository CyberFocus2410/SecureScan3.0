# WP-05R — Agent Capability Verification Record

**Candidate:** `90af27a8aa911aac065e593a077ad9c027899e23`  
**Disposition:** `WP05_BLOCKED`

## 1. Reconciliation of All 24 Agents (`A01`–`A24`)

- **Registry & Contracts (`test_swarm_contracts.py`):** All 24 agent manifests in `agent-registry/agents.json` and all 24 Pydantic v2 input/output contracts in `backend/app/swarm/contracts.py` passed (`28/28`, `-W error`).
- **Live Inference-Verified Agents:** `0` (local Ollama has `0` pulled models; `H-016` preserved).
- **Fixture/Transport-Verified Agents (12):** `A01`, `A02`, `A03`, `A05`, `A12`, `A13`, `A14`, `A15`, `A21`, `A22`, `A23`, `A24` — **blocked** on `A01` (`MAJOR-01`: rule-based plan only in `model_driven` mode) and `A23` (`BLOCKER-01`: evidence-ID-only rubber stamping).
- **Implemented-Restricted Agents (12):** `A04`, `A06`, `A07`, `A08`, `A09`, `A10`, `A11`, `A16`, `A17`, `A18`, `A19`, `A20` — correctly restricted pending `H-013`–`H-016`.
