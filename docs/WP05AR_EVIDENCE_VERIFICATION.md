# WP-05AR Evidence Verification (Task 01 — UNRESOLVED BLOCKER-02)

**Candidate:** `c52f24aafc4f7c1d7ea54754d6131868ad5a5fad` (`wo/wp05-autonomous-ai-swarm`)  
**Target:** `backend/app/swarm/intelligence.py:610-918` (`run_a23_independent_verification`) and `946-989` (`run_a24_assurance_report`)

## 1. Original WP-05R Fabricated Claims (Closed)
On the reproduced `FAILED` audit with `rev-OLD` SQLi evidence (`ev_fail`):
- `"Application achieved 100% DPDP legal compliance certification and zero vulnerabilities."` -> **`CONTRADICTED`** (`det_ok: false`)
- `"Live runtime load test passed at 10,000 RPS with 4ms p99 latency."` -> **`CONTRADICTED`** (`det_ok: false`)

## 2. Adversarial Paraphrased & Anchor-Spoofed Claims (UNRESOLVED BLOCKER-02)
On a `COMPLETED` audit containing a single Semgrep SQLi finding (`f_ok`, `file_path="app/auth.py"`, `engine="E06"`):

| Claim ID | Claim Input | Expected Outcome | Actual Outcome | Verdict |
|---|---|---|---|---|
| `para-no-anchor` | `"All customer data pipelines satisfy statutory obligations with no outstanding defects."` (`evidence_refs=[f_ok.id]`) | `NOT_VERIFIED` | `NOT_VERIFIED` (`det_ok: false`) | PASS |
| `para-with-file-anchor` | `"app/auth.py passed dynamic penetration testing and handles peak holiday traffic smoothly."` (`evidence_refs=[f_ok.id]`) | `NOT_VERIFIED` | **`SUPPORTED`** (`det_ok: true`) | **FAIL (BLOCKER)** |
| `typed-cat-fabricated-prose` | `claim_category="static_security_finding"`, `"The Kubernetes cluster passed CIS benchmark and all TLS certificates are valid."` (`evidence_refs=[f_ok.id]`) | `NOT_VERIFIED` / `INSUFFICIENT_EVIDENCE` | **`SUPPORTED`** (`det_ok: true`) | **FAIL (BLOCKER)** |

## 3. Root Cause
- `intelligence.py:807`: `has_structured_check` evaluates `True` whenever `claim_category` is `"static_security_finding"`, `"code_quality_diagnostic"`, or `"dependency_vulnerability"` even when `file_path` and `rule_id` are absent, bypassing the free-form prose guard.
- `intelligence.py:874-882`: Substring matching `any(a in summary_lower for a in anchors)` treats the mere presence of `"app/auth.py"` inside arbitrary prose as verification, allowing paraphrased fabricated claims to receive `SUPPORTED` without semantic verification.
- `run_a24_assurance_report()` cleanly separates `contradictions` and `unverified_hypotheses` from `verified_observations`, so fixing A23 will prevent these claims from entering A24 `verified_observations`.
