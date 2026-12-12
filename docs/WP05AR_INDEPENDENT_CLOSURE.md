# WP-05AR — Final Targeted AI Swarm Security & Governance Closure

**Disposition:** **`WP05_BLOCKED`**  
**WP-06 Readiness:** **NOT_READY** (blocked pending closure of 2 demonstrated unresolved blockers)  
**Branch:** `wo/wp05-autonomous-ai-swarm`  
**Reviewed WP-05A Candidate:** `c52f24aafc4f7c1d7ea54754d6131868ad5a5fad`  
**Preserved Checkpoints:**
- WP-05R Review: `a72a3f961b6a5f01b510e070bb384c101c3e6c36`
- Original WP-05 Candidate: `90af27a8aa911aac065e593a077ad9c027899e23`
- Accepted WP-04 Checkpoint: `ef7adbef08527c5597e348949b4f215a302ed513`
**Application Source Modified During Review:** **None (`0` source files edited)**  
**Review Date:** 2026-12-12

---

## 1. Executive Verdict

Independent verification of WP-05A candidate `c52f24aafc4f7c1d7ea54754d6131868ad5a5fad` confirmed:
- **Candidate Integrity (Task 00):** Exact Git ancestry, clean working tree, and **`18/18` SHA-256 hashes** in `docs/WP05A_CANDIDATE_MANIFEST.md` match (`0` mismatches; minor non-blocking typo on line 6 omitting the leading `a` of `a72a3f96...`). Existing `1056 collected, 1034 passed, 22 controlled deferrals, 0 failed, 0 warnings` baseline and successful frontend build remain valid for unmodified source.
- **Independently Closed Defects (4 of 6):**
  - **BLOCKER-02 (Swarm Authorization — Task 02):** **CLOSED.** `viewer` (`403`), `auditor` (`403`), `developer` (`403`), `cross_tenant` (`404`), `revoked_session` (`401`), `missing_csrf` (`403`); `security_engineer` (`200`) and `org_owner` (`200`).
  - **BLOCKER-03 (Resource Governance — Task 03):** **CLOSED** (for single-process execution). Pre-execution reservation blocks before `backend.generate()` (`provider_http_calls: 0`), preserved `max_input_tokens=500` repro admits `2` calls (`budget_enforced: true`), unknown pricing fails closed, cost caps & concurrency verified. (Note: `SwarmResourceGovernor` uses process-local `threading.Lock`; distributed multi-worker budget atomicity is not claimed.)
  - **MAJOR-01 (Model-Proposed Planning — Task 05):** **CLOSED.** Distinct model-proposed JSON plans produce distinct specialist DAG selections (`plan_source == "model_proposed_validated"`), cyclic/invalid plans rejected without deterministic fallback, A01 consumes governor budget.
  - **MAJOR-02 (Bounded Provider Responses & Authoritative Consent — Task 06):** **CLOSED.** Chunked stream without `Content-Length` aborted early at chunk `33/100` (`OVERSIZED_OUTPUT`), gzip decompression bomb (`435` compressed -> `412,144` decompressed bytes) rejected (`OVERSIZED_OUTPUT`), `302` redirect rejected (`UNAPPROVED_DESTINATION`), and server-side `RemoteTransferConsentStore` blocks caller-supplied `remote_transfer_authorized=True` without an active grant.

However, independent adversarial verification demonstrated **2 unresolved blockers** in Tasks 01 and 04. WP-05 therefore remains **`WP05_BLOCKED`**.

---

## 2. Demonstrated Unresolved Blockers

### UNRESOLVED BLOCKER-01 — No Production Lease Binding & Unconditional Finalization Overwrites Concurrent Cancellation (Task 04)
- **Locations:**
  - `backend/app/api/v1/platform.py:525-535` (`POST /api/v1/platform/swarm/runs`)
  - `backend/app/swarm/intelligence.py:1236-1251, 1590-1594` (`plan_and_execute_swarm_run`)
- **Defect:**
  1. The production execution path (`POST /api/v1/platform/swarm/runs`) invokes `plan_and_execute_swarm_run()` without acquiring a `JobLeaseModel`/authoritative lease or passing `lease_validator`; `lease_valid: bool = True` and `lease_validator = None` default to permissive no-ops.
  2. Finalization (`run_row.status = "completed"; run_row.result_json = final_payload; db.commit()`) performs an unconditional ORM update rather than a transactional conditional fenced `UPDATE` (`WHERE id = :run_id AND status = 'running' AND lease_token = :lease_token`), and does not verify authoritative DB state inside the commit transaction.
- **Concrete Reproduction (`wp05ar_independent_closure.py`, `task04_concurrent_cancel_overwrite`):**
  - Invoked `cancel_swarm_run()` in a separate DB session while specialist `A12` inference was in-flight (`cancelled_mid_run: true`).
  - `plan_and_execute_swarm_run()` completed with `run_exception: null` and **overwrote `status = "cancelled"` with `final_persisted_status = "completed"`** (`cancelled_state_overwritten_by_completed: true`).
- **Required Correction:**
  1. Bind every production Swarm run (including `POST /api/v1/platform/swarm/runs`) to an authoritative persisted lease/attempt token (`lease_token` / `attempt_id` / `JobLeaseModel`) rather than permissive default booleans/callbacks.
  2. Enforce transactional conditional fenced `UPDATE`s (`WHERE id = :run_id AND status = 'running' AND lease_token = :token`, asserting `rowcount == 1`) on every durable step, memory, and finalization commit so a concurrently cancelled or lease-revoked run can never be overwritten by a stale worker or late inference response.

### UNRESOLVED BLOCKER-02 — A23 Approves Paraphrased & Anchor-Spoofed Unverified Prose as `SUPPORTED` (Task 01)
- **Location:** `backend/app/swarm/intelligence.py:807, 874-916` (`run_a23_independent_verification`)
- **Defect:**
  1. Line `807` sets `has_structured_check = True` whenever `claim_category in ("static_security_finding", "code_quality_diagnostic", "dependency_vulnerability")` even when `file_path` and `rule_id` are omitted (`None`), bypassing Layer 10's natural-language guard and marking arbitrary fabricated prose as `SUPPORTED`.
  2. Lines `874-882` bypass the conservative `NOT_VERIFIED` check whenever free-form prose merely contains a linked finding's `file_path` or `rule_id` substring (`"app/auth.py"`), allowing paraphrased fabricated claims to receive `SUPPORTED` without semantic verification.
- **Concrete Reproduction (`wp05ar_independent_closure.py`, `task01_a23.paraphrased_on_completed_audit`):**
  - `para-with-file-anchor` (`"app/auth.py passed dynamic penetration testing and handles peak holiday traffic smoothly."`, `evidence_refs=[f_ok.id]`): returned **`SUPPORTED`** (`det_ok: true`).
  - `typed-cat-fabricated-prose` (`claim_category="static_security_finding"`, `"The Kubernetes cluster passed CIS benchmark and all TLS certificates are valid."`, `evidence_refs=[f_ok.id]`): returned **`SUPPORTED`** (`det_ok: true`).
- **Required Correction:**
  1. Require explicit matching structured fields (`file_path` AND `rule_id`, or exact finding attributes) before `has_structured_check` can pass, and NEVER treat a `file_path`/`rule_id` substring inside free-form prose as semantic verification.
  2. Without an actual semantic verifier model, any free-form natural-language `summary`/`statement` that asserts claims beyond structured finding fields must return **`NOT_VERIFIED`** (never `SUPPORTED`), reserving `SUPPORTED` strictly for structured observations whose fields match persisted evidence and do not carry unverified free-form assertions.
