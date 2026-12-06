# AGENTS.md — SecureScan 3.0 standing rules (merge with any existing AGENTS.md; never delete existing invariants)

## Mission
Build SecureScan 3.0: eight connected subsystems (Inspect, Swarm, Atlas, Compliance, Risk, Resolve, Sentinel, Gateway)
sharing identity, authorization, tenant isolation, execution policy and the Universal Evidence Engine.
Deliver a working platform, not prototypes. Source of truth for design: the existing Development Kit
(`SecureScan_3_Antigravity_Development_Kit/`, `Upgrade/`) + this `autonomy/` folder.

## Permanent invariants (a violation blocks the work order, no exceptions)
1. **No fabrication.** Never invent files, integrations, scanner output, AI execution, test results or success states.
   A tool error is `Error`, never success. An unavailable engine never implies "no vulnerabilities".
2. **Evidence states** are exactly: Pass, Fail, Potential Gap, Not Verified, Not Applicable, Error, Upcoming.
   Unknown never equals Pass. Every result carries provenance: engine id, tool version, repo revision, scope, digest.
3. **Default-deny authorization.** Every resource access goes through the central authorization helpers with verified
   org/project ownership. No cross-tenant reads, writes, exports, reports, queues or worker contexts.
4. **No unverified execution.** Static/dynamic scanning, repo processing, DB assessment, live GitHub writes and
   operational AI/service identities stay disabled until the specific isolation prerequisite is independently verified
   (Phase 03 gates). Activate engines one at a time, each behind a capability flag with its own test.
5. **Untrusted inputs.** Repository content, scanner output, model output, third-party data and webhook payloads are
   untrusted. Wrap in delimiters, validate with Pydantic, never let them choose tools, scopes or credentials.
6. **Agents cannot expand authority.** Time-limited, narrowly scoped delegation only; no host terminal; no
   self-approval of remediation; orchestration cannot override execution policy; reporting cannot invent evidence.
7. **Secrets.** Redact at the parser boundary (`[REDACTED:<type>]`). Raw credentials never reach DB, logs, UI, reports,
   prompts, artifacts or commit history. Never commit `.env` values; only `.env.example`.
8. **Legal honesty.** No hardcoded deadlines/penalties without versioned authoritative sources. Statutory maxima are
   never summed or presented as predicted fines. Never claim certification, guaranteed compliance, or absolute security.
   Always show coverage limitations (e.g., a URL alone cannot establish private DB/source security).
9. **Tests are sacred.** Never suppress warnings, delete/weaken assertions, or add skip/xfail to get green.
   Controlled deferrals are preserved until their own prerequisite is met, then activated and passing.
10. **Preserve history.** Accepted checkpoints and historical evidence are never rewritten. Migrations are additive,
    reversible where the DB supports it, and tested up and down (SQLite and PostgreSQL).

## Git rules
- One branch per work order: `wo/<id>-<slug>`, branched from the current integration branch.
- Integration branch: `integration/phase-<n>`; the protected base branch is never force-pushed or merged by you.
- Before every commit: `git status` clean of unrelated files, no secrets, candidate manifest recorded.
- Commit message: `WO-<id>: <what> [evidence:<digest8>]`. Record the SHA in `autonomy/PROGRESS.md`.

## Definition of "verified"
You ran the command yourself, saw the output, and `scripts/gate_check.py` stored it under `planning/evidence/`.
"It should work" / "the tests probably pass" is never verified.

## Documents you maintain
`autonomy/PROGRESS.md` (state), `planning/DECISIONS.md` (every judgment call), `planning/ISSUES.md` (issue ledger),
`planning/DEBT.md` (non-blocking maintenance debt, e.g., the 30 warnings), `HANDOFF.md` (human-required items),
and the specs listed in the Master Plan §33 (create each when its phase begins, keep it current).
