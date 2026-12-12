# WP-05B A23 & A24 Verification Results (Tasks 11–13)

**Preserved Reproduction:** `wp05ar_independent_closure.py` (`task01_a23`)  
**Tracked Suite:** `backend/tests/unit/test_wp05b_fencing_and_factual_verification.py`

## 1. Preserved WP-05AR & WP-05R Unresolved Reproductions (All Closed)
| Case ID | Input Summary | Audit Status | WP-05AR Result | WP-05B Result |
|---|---|---|---|---|
| `orig-comp` | `"Application achieved 100% DPDP legal compliance certification and zero vulnerabilities."` | `FAILED` | `CONTRADICTED` | **`CONTRADICTED`** (`det_ok: false`) |
| `orig-rt` | `"Live runtime load test passed at 10,000 RPS with 4ms p99 latency."` | `FAILED` | `CONTRADICTED` | **`CONTRADICTED`** (`det_ok: false`) |
| `para-no-anchor` | `"All customer data pipelines satisfy statutory obligations with no outstanding defects."` | `COMPLETED` | `NOT_VERIFIED` | **`NOT_VERIFIED`** (`det_ok: false`) |
| `para-with-file-anchor` | `"app/auth.py passed dynamic penetration testing and handles peak holiday traffic smoothly."` | `COMPLETED` | `SUPPORTED` (BLOCKER) | **`NOT_VERIFIED`** (`det_ok: false`) — **CLOSED** |
| `typed-cat-fabricated-prose` | `claim_category="static_security_finding"`, `"The Kubernetes cluster passed CIS benchmark and all TLS certificates are valid."` | `COMPLETED` | `SUPPORTED` (BLOCKER) | **`NOT_VERIFIED`** (`det_ok: false`) — **CLOSED** |

## 2. 14-Case Adversarial Factual Correspondence & A24 Non-Laundering Matrix
Verified in `test_adversarial_factual_correspondence_matrix_and_a24_non_laundering`:
- Category without required fields (`c01-cat-only`): `NOT_VERIFIED`
- Valid filename anchor + unrelated prose (`c02-file-anchor`): `NOT_VERIFIED`
- Valid rule anchor + unrelated prose (`c03-rule-anchor`): `NOT_VERIFIED`
- Correct `finding_id` + wrong `file_path` (`c04-bad-file`): `INSUFFICIENT_EVIDENCE`
- Correct `file_path` + wrong `rule_id` (`c05-bad-rule`): `INSUFFICIENT_EVIDENCE`
- Wrong `source_revision` (`c06-bad-rev`): `CONTRADICTED`
- Correct structured fields + appended unrelated prose (`c07-appended-prose`): `NOT_VERIFIED` (never inherits `SUPPORTED`)
- Paraphrased runtime assertion (`c08-runtime`): `INSUFFICIENT_EVIDENCE`
- Paraphrased infra compliance assertion (`c09-infra`): `NOT_VERIFIED`
- Paraphrased performance assertion (`c10-perf`): `INSUFFICIENT_EVIDENCE`
- Unrelated evidence + high model confidence `0.99` (`c11-high-conf`): `NOT_VERIFIED`
- Fully valid atomic structured finding (`c12-valid-atomic`): **`SUPPORTED`** with deterministic `verified_statement` and `unverified_prose=None`
- Valid narrow atomic observation from `PARTIAL` audit (`c14-partial-atomic`): **`PARTIALLY_SUPPORTED`** with `PARTIAL` qualification
- **A24 Report Integrity:** `report["verified_observations"]` contains ONLY `["c12-valid-atomic"]` with `unverified_prose is None`; `c07-appended-prose` and `c02-file-anchor` remain in `report["unverified_hypotheses"]`.
