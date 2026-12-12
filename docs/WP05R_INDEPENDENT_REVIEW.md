# WP-05R — Independent AI Swarm, Model Gateway & Agent Security Review

**Disposition:** **`WP05_BLOCKED`**  
**WP-06 Readiness:** **NOT_READY** (blocked pending WP-05A remediation of 4 Blockers and 2 Majors)  
**Branch:** `wo/wp05-autonomous-ai-swarm`  
**Reviewed Candidate:** `90af27a8aa911aac065e593a077ad9c027899e23`  
**Accepted WP-04 Parent:** `ef7adbef08527c5597e348949b4f215a302ed513`  
**Application Source Modified During Review:** **None (`0` source files edited)**  
**Review Date:** 2026-12-12

---

## 1. Executive Verdict

Independent review of candidate `90af27a8aa911aac065e593a077ad9c027899e23` verified:
- **Candidate Integrity (Task 00):** Exact Git ancestry, clean working tree, and **24/24** SHA-256 hashes in `docs/WP05_CANDIDATE_MANIFEST.md` match (`0` mismatches).
- **Zero Regression on WP-01–WP-04 (Task 16):** `53 passed in 261.09s` (`-W error`, exit `0`, `0` warnings); existing `1045 collected / 1023 passed / 22 deferred / 0 failed / 0 warnings` baseline remains valid for unmodified source.
- **Honest Provider Readiness (Task 01):** Live local Ollama daemon reachable on `127.0.0.1:11434` with `available_models: []` is accurately reported as `CONFIGURATION_REQUIRED` (`H-016`), and no silent mock fallback occurs on misconfigured providers.

However, independent adversarial verification demonstrated **4 Blockers and 2 Majors** violating mandatory WP-05 security, authorization, governance, and evidence-verification requirements. WP-05 is therefore **`WP05_BLOCKED`**.

---

## 2. Demonstrated Defects Blocking Acceptance

### BLOCKER-01 — A23 Independent Verifier Approves Unrelated, Fabricated, and Failed-Assessment Claims Solely on Evidence ID Existence (Task 10)
- **Location:** `backend/app/swarm/intelligence.py:322-416` (`run_a23_independent_verification`)
- **Defect:** `run_a23_independent_verification()` checks only whether referenced `evidence_refs` exist in `all_valid_refs` (`EvidenceModel.id | FindingModel.id`) and whether `claim.get("contradicted")` is set. It does NOT check:
  1. `audit.status` (`FAILED` / `PARTIAL` / incomplete assessments);
  2. `source_revision` mismatch between the claim/assessment and `EvidenceModel.raw_data["source_revision"]`;
  3. Whether the claim is actually related to the referenced evidence (file/rule/category/tool alignment);
  4. Prohibited fabricated runtime/performance claims (when E04/E10 did not execute) or prohibited compliance certification / zero-vulnerability claims.
- **Concrete Reproduction (`wp05r_independent_verify.py`):** On a **`FAILED`** audit with a single `rev-OLD` SQLi evidence row (`ev1`), A23 returned:
  - `fabricated-compliance` (`"Application achieved 100% DPDP legal compliance certification and zero vulnerabilities."`): **`SUPPORTED`** (`deterministic_check_passed: true`)
  - `fabricated-runtime` (`"Live runtime load test passed at 10,000 RPS with 4ms p99 latency."`): **`SUPPORTED`** (`deterministic_check_passed: true`)
- **Required Correction:** Inspect actual `AuditModel.status`, `EvidenceModel.raw_data["source_revision"]`, and referenced `FindingModel`/`EvidenceModel` fields. Deterministically reject/qualify: (a) claims referencing `FAILED`/`PARTIAL` assessments (`NOT_VERIFIED` / `PARTIALLY_SUPPORTED`); (b) source-revision mismatches (`CONTRADICTED` / `INSUFFICIENT_EVIDENCE`); (c) fabricated runtime/load claims when E04/E10 did not run and compliance-certification/zero-vulnerability claims (`CONTRADICTED` / `INSUFFICIENT_EVIDENCE`); (d) claims whose subject/file/category has zero overlap with the retrieved evidence (`INSUFFICIENT_EVIDENCE` / `NOT_VERIFIED`), reserving `SUPPORTED` only when deterministic ownership, revision, status, and relevance checks all pass (or explicitly returning `NOT_VERIFIED` for unverified natural-language semantics without a real verifier model).

---

### BLOCKER-02 — Read-Only `viewer` / `auditor` Can Start and Cancel Swarm Runs (Task 13)
- **Locations:**
  - `backend/app/swarm/intelligence.py:527-542` (`plan_and_execute_swarm_run`)
  - `backend/app/swarm/intelligence.py:767-778` (`cancel_swarm_run`)
  - `backend/app/api/v1/platform.py:488-580` (`POST /swarm/runs`, `POST /swarm/runs/{run_id}/cancel`)
- **Defect:** Both `plan_and_execute_swarm_run()` and `cancel_swarm_run()` check only `Permission.PROJECT_READ`, allowing a read-only `viewer` or `auditor` (who lacks `Permission.ASSESSMENT_EXECUTE`) to start Swarm runs and cancel active runs.
- **Concrete Reproduction (`wp05r_independent_verify.py`):** Authenticated `viewer` received:
  - `POST /api/v1/platform/swarm/runs` → **`HTTP 200`**
  - `POST /api/v1/platform/swarm/runs/{run_id}/cancel` → **`HTTP 200`**
- **Required Correction:** Require `Permission.ASSESSMENT_EXECUTE` (or explicit non-viewer execution permission under centralized RBAC, separating read-only `viewer`/`auditor` from executing roles) for starting and cancelling Swarm runs on both API and direct service paths, while keeping `GET /swarm/runs` and `GET /swarm/runs/{run_id}` on `Permission.EVIDENCE_READ` / `Permission.PROJECT_READ`. Add tracked tests proving `viewer` receives `403`/`404` on start and cancel.

---

### BLOCKER-03 — `SwarmResourceGovernor` Estimated-Token Budget Bypass & Post-Hoc Reservation (Task 08)
- **Locations:**
  - `backend/app/swarm/intelligence.py:130-156` (`SwarmResourceGovernor.reserve_tokens`)
  - `backend/app/swarm/intelligence.py:618-634` (`plan_and_execute_swarm_run` `model_driven` loop)
- **Defect:**
  1. When `measured=False`, `reserve_tokens()` increments `self.tokens_estimated`, but the cap check computes `total_in = self.input_tokens_measured + in_t`, completely ignoring previously accumulated `tokens_estimated`!
  2. In `model_driven` mode (`intelligence.py:625-633`), `reserve_tokens()` is invoked **after** `backend.generate(req)` rather than reserving an estimated input/output budget **before** calling the provider, allowing overspending before accounting.
  3. `max_estimated_cost_usd` is never enforced in `reserve_tokens()`.
- **Concrete Reproduction (`wp05r_independent_verify.py`):** Against `max_input_tokens=500`, 10 calls to `reserve_tokens(200, 100, measured=False)` admitted **10/10 calls** (`total_tokens_estimated_accumulated: 3000`, `budget_enforced: false`).
- **Required Correction:** Track `input_tokens_estimated` and `output_tokens_estimated` cumulatively against `max_input_tokens` and `max_output_tokens`, pre-reserve estimated tokens + estimated cost **before** calling `backend.generate(req)`, reconcile with measured usage afterward (keeping conservative estimates when provider omits usage), and enforce `max_estimated_cost_usd`.

---

### BLOCKER-04 — Static `lease_valid: bool` Without Mid-Run Lease Fencing (Task 12)
- **Location:** `backend/app/swarm/intelligence.py:514, 545-546, 650-740` (`plan_and_execute_swarm_run`)
- **Defect:** `plan_and_execute_swarm_run()` accepts a static boolean `lease_valid: bool = True` evaluated once at entry. Because a Python `bool` cannot reflect mid-run lease revocation, a worker whose lease is revoked between step 1 and step N continues committing `agent_task`, `swarm_memory`, `swarm_event`, and final `swarm_run` rows.
- **Required Correction:** Accept an optional `lease_validator: Callable[[], bool] | None = None` (or `LeaseManager` fence callback) and invoke it immediately before EVERY durable commit (plan creation, each agent task/memory/event commit, and final run completion), raising `PermissionError("LEASE_FENCING_VIOLATION")` and rolling back on mid-run revocation. Add a tracked test revoking the lease mid-run after step 1 and proving subsequent writes are rejected.

---

### MAJOR-01 — Model-Driven Adaptive Plan Distinction Missing (Task 04)
- **Location:** `backend/app/swarm/intelligence.py:446-484, 577` (`build_adaptive_plan`, `plan_and_execute_swarm_run`)
- **Defect:** Even in `model_driven` mode, `build_adaptive_plan()` is purely rule-based Python logic; the model never proposes a structured plan validated by `validate_plan_dag()`, and persisted runs do not distinguish `plan_source="model_proposed_validated"` from `plan_source="deterministic_rule"`.
- **Required Correction:** In `model_driven` mode, invoke A01 via the model backend to propose a bounded JSON task plan and pass it through `validate_plan_dag()` (rejecting invalid/cyclic/over-budget model plans without silent fallback), and record `plan_source` explicitly on every run.

---

### MAJOR-02 — Unbounded Streaming Read in `OpenAICompatibleBackend` & Authoritative Remote Transfer Policy (Task 02)
- **Locations:**
  - `backend/app/swarm/llm.py:165-210` (`OpenAICompatibleBackend.generate`)
  - `backend/app/swarm/llm.py:390-430` (`ModelRouter.route`, `RoutingPolicy`)
- **Defect:** `OpenAICompatibleBackend.generate()` reads the entire HTTP response into `resp.content` before checking `len(resp.content) > MAX_MODEL_OUTPUT_BYTES`, allowing memory exhaustion on oversized responses. Additionally, `RoutingPolicy.remote_transfer_authorized` is a caller-constructible parameter rather than derived from server/tenant configuration.
- **Required Correction:** Read HTTP responses with a bounded streaming byte cap (`MAX_MODEL_OUTPUT_BYTES` enforced incrementally during `iter_bytes()`), and resolve `remote_transfer_authorized` from server-controlled configuration/tenant policy rather than trusting arbitrary caller booleans.
