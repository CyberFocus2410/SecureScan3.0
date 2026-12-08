# ACCEPTANCE_GATES.md — what "completed and verified" means

## A. Per-work-order gate (all must be true)
- [ ] Spec/invariants/tests written before implementation (tests-first list in the WO's commit history or PR notes)
- [ ] Implementation complete for the WO scope — no stubs presented as features; unfinished parts are labeled and tracked
- [ ] Meaningful tests tracked in git: unit + integration + adversarial for every security boundary touched
- [ ] `gate_check.py phase <id>` green; evidence JSON stored in `planning/evidence/<id>.json` with command, exit code, output digest
- [ ] Regression ratchet: passed ≥ high-water mark; 0 unexpected failures/errors; warnings not increased
- [ ] Independent review file exists, Blockers/Majors resolved, Minors in DEBT.md
- [ ] ISSUES.md updated; no open Critical/High that affects this WO's area
- [ ] Docs/spec updated; no claim without proof
- [ ] Migrations tested up/down on SQLite and PostgreSQL (if any)
- [ ] Candidate manifest (files changed, digest) recorded; working tree clean; commit SHA in PROGRESS.md
- [ ] Limitations stated explicitly

## B. Security boundary checklist (re-checked at every integration gate)
- [ ] Unauthenticated → 401, unauthorized → 403/404 on every route (route inventory test enumerates ALL routes; new route without a test fails the build)
- [ ] No cross-tenant access via API, export, report, queue, worker, cache, log, or evidence blob
- [ ] No raw secret in DB, logs, reports, prompts, artifacts, or git history (canary-secret test across all sinks)
- [ ] No operational execution outside the capability registry; denial tests for each disabled capability
- [ ] Tool failure/timeout/malformed output → `Error`; unavailable engine → `Not Verified`; never Pass
- [ ] Agent authority bounded and expiring; no self-approval
- [ ] All outbound requests pass the SSRF guard
- [ ] Every statutory/legal output carries the "not a legal opinion / ceiling not prediction" caveat

## C. Measurable targets (report ACTUAL measured values; they are targets, not claims, until measured)
| Metric | Target | Measured on |
|---|---|---|
| Precision (supported benchmark subset) | ≥ 95% | defined in BENCHMARK_SPEC.md |
| Recall (supported benchmark subset) | ≥ 90% | same |
| Functional / build classification accuracy | ≥ 95% | fixtures |
| Duplicate reduction | ≥ 80% | fixture corpus |
| False-positive reduction vs baseline | ≥ 30% | defined baseline |
| Provenance coverage / schema validity | 100% | all stored findings |
| Remediation retest classification | ≥ 95% | fixtures |
| Release-gate correctness | 100% | gate matrix |
| Unauthorized execution / cross-tenant exposure / raw-credential leakage / fabricated success | 0 observed | full adversarial suite |
If a target is missed: do not edit the target. Fix the cause, or report the real number and add an ISSUES.md entry.

## D. Phase 03 activation rule
An engine's capability state may move `fixture_only → verified → active` only when: (1) the sandbox escape suite passes,
(2) the adapter's crash/timeout/malformed tests pass, (3) its output normalizes to schema-valid evidence, (4) a reviewer
signs. Each of the 15 isolation-dependent deferrals is revisited individually and either activated-and-passing or kept with
a written unmet prerequisite.

## E. Items no agent may self-certify (go to HANDOFF.md)
Independent third-party security assessment/pen test; legal interpretation (DPDP applicability, penalties, certifications);
production deployment and formal release approval; real credentials/secrets/cloud accounts; any real GitHub write or
third-party target testing; licence sign-off for restricted tools (e.g., CodeQL) and reuse of CyberRiskIQ code.

## F. FINAL VERIFICATION (WO-F3) — run from a fresh clone, record every output
1. `git clone` + checkout the final integration branch; fresh venv; `pip install`; `npm ci`.
2. `python scripts/gate_check.py baseline` → green (tests ≥ high-water, 0 failures, 0 unsuppressed warnings).
3. `python scripts/gate_check.py all` → every phase gate re-executed, all green.
4. Alembic: empty DB → head, head → base → head, on SQLite and PostgreSQL.
5. Frontend: typecheck, lint, unit, build, Playwright full user journey (create account → org/project → connect app →
   scope/capabilities → coordinated assessment on fixtures → review evidence → remediation approval → monitoring → release gate).
6. Adversarial suites across all subsystems; canary-secret sweep; cross-tenant sweep; SSRF sweep; sandbox escape suite.
7. Self-scan of SecureScan with its own scanners + `bandit`/`semgrep`/`gitleaks`/`pip-audit`/`npm audit`: zero open Critical/High.
8. `docker compose up` on a clean machine profile → health endpoints, readiness separated from health, capability table shows
   only verified engines active.
9. Docs truth pass: every claim in README/SUMMARY/GUIDE has a passing command or test behind it.
10. Final report: per-WO status table, measured metrics, open Medium/Low items with owners, `HANDOFF.md` summary, and an
    explicit list of limitations. State plainly: not certified secure, not legally certified, not independently assessed.
Only after steps 1–10 pass (or are explicitly `BLOCKED_HUMAN` with a HANDOFF entry) may the run stop as DONE.
