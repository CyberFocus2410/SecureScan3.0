# RUN_PROTOCOL.md — how the autonomous run operates

## 1. Work order states
`NOT_STARTED → IN_PROGRESS → IN_REVIEW → VERIFIED`
Side states: `REOPENED` (regression or new blocker found later), `BLOCKED_HUMAN` (needs a person; see §4),
`BLOCKED_DEP` (waiting for another WO; pick other work). Only `scripts/gate_check.py phase <id>` may move a WO to
`VERIFIED`, and only if all its gate commands pass and the reviewer has signed off in PROGRESS.md.

## 2. Selection rule (what to do next, never ask the user)
1. Reopened WOs first. 2. Then the lowest-numbered WO whose dependencies are `VERIFIED`.
3. If several are unblocked and independent, run them in parallel lanes (§5).
4. If everything left is `BLOCKED_HUMAN`, run the final verification (ACCEPTANCE_GATES §F), write HANDOFF.md, stop.

## 3. Decisions without asking
Ambiguity, design choices, tool/library selection, naming, test strategy, flaky tools, missing local dependencies:
decide, write a 3-line entry in `planning/DECISIONS.md` (context / decision / reversal cost), continue.
Choose the more secure and more conservative option when in doubt. Prefer retaining existing technologies
(FastAPI, SQLAlchemy, Alembic, React/Vite, RQ, pytest) over replacements.
If a choice is expensive to reverse AND security-relevant, get the independent reviewer to challenge it before building.

## 4. Hard stops (the complete list)
Park the item as `BLOCKED_HUMAN`, add a precise entry to `HANDOFF.md` (what, why, exact action needed, how to resume),
then **continue with all other unblocked work**. Stop the whole run only when nothing unblocked remains.
- H1 A real secret/credential/API key, OIDC client secret, cloud account, or paid service is required.
- H2 Production/public deployment, DNS changes, or anything that touches the live site or real users.
- H3 Merge/force-push to a protected branch, rewriting accepted history, deleting remote data.
- H4 Legal interpretation or sign-off (DPDP applicability, penalties, certifications, licensing decisions).
- H5 Independent third-party assessment, formal release approval, or human review that the plan requires
     (e.g., Resolve human approval of a PR, Phase 17 independent readiness review, Phase 18 release approval).
- H6 Intrusive testing or load generation against any target you do not own (never do this; park it).
- H7 A security invariant cannot be satisfied by any available design after two independent review cycles.
- H8 Baseline missing (branch/checkpoint not found anywhere).
A failing test, a red CI, a refactor, a missing local package, or "I'm not sure" are NEVER hard stops.

## 5. Parallel lanes (Antigravity Agent Manager: one agent per lane, separate branch/workspace)
| Lane | Owns | Typical WOs |
|---|---|---|
| L1 Platform | auth, RBAC, tenancy, APIs, migrations | 02.6–02.8, later API additions |
| L2 Execution | sandbox, workers, leases, quotas, network policy | 03 |
| L3 Evidence/Atlas | canonical findings, provenance, graph | 04, 05 |
| L4 AI | agent contracts, orchestration, model gateway | 06 |
| L5 Engines | quality/build/runtime/functional, security adapters, API/DB, perf | 07–10 |
| L6 Compliance/Risk | DPDP/global packs, risk models | 11, 12 |
| L7 Frontend | dashboard, workspace UX | 02.6 UI, 16 |
| L8 DevOps | CI, disposable test infra, observability | CI items in 03, 15, 17 |
| QA | adversarial review, regression, acceptance | every WO (never the author) |
Rules: lanes touch disjoint paths where possible; shared files (models, migrations, API router, `PROGRESS.md`) are
changed via small rebased commits on the integration branch; migrations are serialized by taking the next revision
number from `alembic heads` at merge time. **Specs, adapters (disabled), fixtures and UI against accepted APIs may
start early; operational activation must wait for its gate.**

## 6. Independent review (every WO, no exceptions)
The reviewer is a different agent/fresh context given only: the WO text, the invariants, the diff, and permission to
run code. It must try to break the work: authz bypass, cross-tenant access, replay, race conditions, injection,
secret leakage, fabricated-success paths, path traversal, SSRF, resource exhaustion, unsafe defaults.
Output: `planning/reviews/<wo>.md` with findings classified **Blocker / Major / Minor**. Blockers and Majors are fixed
and re-tested before VERIFIED; Minors go to `planning/DEBT.md` with an owner phase. Do not restart unrelated historical
audits without regression evidence.

## 7. Issue handling ("find and resolve all issues")
- Every defect found anywhere (tests, reviews, scanners on our own code, docs that overclaim) is logged in
  `planning/ISSUES.md`: id, severity (Critical/High/Medium/Low), area, evidence, status, WO that fixes it.
- Critical/High auth, authorization, tenant isolation, evidence integrity or execution issues block the affected
  activation and the current WO's VERIFIED state. Medium/Low are scheduled, never silently dropped.
- Each fix needs a regression test that fails before and passes after (show both runs in evidence).
- Final sweep (WO-F1) must end with zero open Critical/High and every Medium either fixed or explicitly accepted in
  DECISIONS.md with a reason.

## 8. Context and resume discipline
Update PROGRESS.md after every checkpoint (current WO, branch, last green SHA, test counts, open issues, parked
items, next action). Keep working notes in files, not in chat. When context grows long, write the state, then continue
from the files. A new session needs only the one-line resume in MASTER_PROMPT §5.

## 9. Regression ratchet
Test counts may only go up. Baseline: 374 passed / 22 deferred / 0 unexpected failures. `gate_check.py baseline`
fails the gate if passed < previous high-water mark, if any unexpected failure/error exists, if warnings increase
(without a DEBT.md entry), or if the working tree is dirty at checkpoint.
