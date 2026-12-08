# WORK_ORDERS.md — everything to build, in dependency order

Format per WO: **Depends** · **Build** · **Must-pass security/adversarial tests** · **Exit gate** (evidence required).
Every WO also requires: updated docs/spec, tracked tests, independent review file, regression ratchet, DEBT/ISSUES updates,
PROGRESS.md entry. Add that WO's gate commands to `planning/gates.json` *before* building (tests-first).

---
## WO-00 — Ground truth, baseline reconciliation, and full issue sweep  (Lane: QA + all)
**Depends:** none.
**Build / do:**
1. Locate the baseline: `git branch -a`, `git log --all`, reflog, stashes. Confirm branch
   `feature/phase02-platform-foundation`, checkpoint `8413241f…`, `alembic heads` = `014_resource_tenant_isolation`,
   tests = 396 collected / 374 passed / 22 deferred / 0 unexpected failures / 30 warnings. If the workspace differs
   (e.g., only 2.0 code with ~164 tests as on public `main`), record the real numbers; if Phase 02.1–02.5 code is
   absent everywhere → H8.
2. Read the existing kit, `Upgrade/`, prompts (`prompt.md`, `prompt2_0.md`), `rules.md`, `decision.md`, `memory.md`,
   `SECURITY_REPORT.md`, `tools.lock`, workflows. Produce `planning/BASELINE.md`: what exists, what is missing, conflicts.
3. **Claims audit.** For every capability claimed in README/SUMMARY/GUIDE/SECURITY_REPORT (e.g., "10 tool areas",
   "100% test coverage", "100% up fallback chain", DAST/BOLA/TLS/DB/LLM engines, benchmark timings, test counts, clone
   URLs pointing at the wrong repo) classify: *proven by test/command* / *exists but untested* / *not implemented* /
   *contradicts the execution-limitations table*. Fix docs or code so docs match reality; any engine that exists but
   violates "no execution before isolation" must be gated off by the central execution denial, with a test.
4. **Self-scan sweep** (read-only, on our own repo, no network targets): `bandit`, `semgrep` (offline rules), `gitleaks`,
   `pip-audit`/OSV on lockfiles, `npm audit`, `ruff`, `mypy`, `eslint`, `tsc --noEmit`, Dockerfile/compose/workflow review.
   Every confirmed issue → `planning/ISSUES.md`. Rotate-and-remove any committed secret (record as H1 if rotation is external).
5. Clean-checkout reproducibility: fresh venv + `npm ci` → backend tests, frontend typecheck/build/test, `docker compose config`.
6. Create missing scaffolding: `planning/{DECISIONS,ISSUES,DEBT}.md`, `planning/evidence/`, `planning/reviews/`,
   `HANDOFF.md`, `scripts/gate_check.py`, `planning/gates.json` (provided in this kit; adapt commands to the real layout).
7. Triage the 30 warnings into DEBT.md (anyio BlockingPortal ×1, Pydantic deprecations ×4, Starlette TestClient cookie ×25)
   and schedule them for WO-02.8 (fix properly; do not filter them out).
**Must-pass:** baseline numbers recorded from real command output; zero fabricated numbers in BASELINE.md.
**Exit gate:** `gate_check.py baseline` green; BASELINE.md, ISSUES.md populated; clean-checkout test run evidence stored.

---
## Phase 02 — Platform foundation (Lane L1 + L7 + QA)

### WO-02.6 — API and frontend integration
**Depends:** WO-00.
**Build:** Frontend OIDC login/logout/session-renew UI on the accepted cookie+CSRF model (no tokens in localStorage);
workspace/org/project switcher; membership & role management UI; scoped resource APIs (repositories, targets,
assessments list/detail, audit log view) using the central authorization helpers; typed API client generated from OpenAPI;
consistent error model (no internal detail leakage); CORS/CSP/security headers; rate limits on auth endpoints;
TanStack Query server state, Zustand only where needed; capability-status banner showing execution features are unavailable
(honest state, never fake "scan complete"). Playwright e2e against a disposable stack with a mock OIDC provider.
**Must-pass:** every endpoint has a default-deny test (anonymous, wrong org, wrong project, insufficient role, expired/revoked
session, CSRF missing); UI never displays illustrative values as real; cross-tenant IDs return 404/403 without existence leak;
session fixation/rotation covered in browser; accessibility smoke (axe) on core pages.
**Exit gate:** backend suite ≥ baseline; Playwright suite green; OpenAPI contract test; security-header test.

### WO-02.7 — Adversarial foundation verification
**Depends:** 02.6. **Run by QA lane only (not the authors).**
**Build:** a tracked adversarial suite covering: OIDC (state/nonce/PKCE tamper, replayed code, alg=none/algorithm confusion,
JWKS rotation/poisoning, issuer/audience mismatch, SSRF via discovery/JWKS URLs incl. DNS rebinding and redirects),
sessions (fixation, concurrent renew/logout race, CSRF bypass, cookie flags, idle/absolute expiry, user-wide revoke),
RBAC (privilege escalation, last-owner removal, role-confusion, mass-assignment, IDOR on every resource type, bulk
endpoints, export/report paths, worker ownership context), migrations (014 upgrade/downgrade on SQLite and PostgreSQL,
partial-transition failure, concurrent claiming), audit log integrity, error leakage, timing differences.
**Must-pass:** zero unresolved Blocker/Major; each found defect fixed with a failing-then-passing regression test.
**Exit gate:** `planning/reviews/02.7.md` signed; ISSUES.md has no open Critical/High foundation items.

### WO-02.8 — Foundation acceptance and checkpoint
**Depends:** 02.7.
**Build:** fix the 30 warnings properly (upgrade to Pydantic v2 idioms; per-client cookie handling in TestClient; fix the
anyio portal usage); finalize migration chain test (empty → head on both DBs); candidate manifest + digest; tag checkpoint.
**Exit gate:** full regression green with **0 unsuppressed warnings**, deferrals unchanged (22) or reduced only by legitimately
met prerequisites; PROGRESS.md records checkpoint SHA + digest.

---
## WO-03 — Secure execution infrastructure (Lane L2 + L8)  — gate for all scanner activation
**Depends:** 02.8 (specs/contracts may start earlier).
**Build:** (a) repository ingestion: ownership check, size caps, archive safety (zip-slip, symlink/hardlink escape,
decompression bombs, path normalization, special files), pinned commit SHA; (b) persistent job scheduler on Redis/RQ with
states, cancellation, retries, idempotency; (c) job leases + stale-job reaper; (d) worker isolation: evaluate rootless
containers vs gVisor vs microVM in DECISIONS.md with a threat-model-backed choice; implement the chosen one as a
disposable environment per job: read-only root, no host mounts, dropped capabilities, seccomp, non-root, PID/mem/CPU/disk/
time quotas, `--network=none` by default; (e) egress policy: allowlist only, DNS pinning, block loopback/RFC1918/link-local/
metadata, redirect revalidation; (f) short-lived scoped credentials (OpenBao or managed-secret interface + local dev impl);
(g) execution receipts (tool + version, job id, tenant, inputs digest, outputs digest); (h) guaranteed cleanup and
tamper-evident teardown record; (i) per-tenant quotas and abuse limits; (j) per-engine capability registry
(`engine-registry/`) with states `unavailable|fixture_only|verified|active` — the **only** way an engine becomes runnable.
**Must-pass (escape/abuse suite, run inside the sandbox with hostile fixtures):** path traversal, symlink escape, fork bomb,
memory/disk exhaustion, network egress attempts (incl. metadata IP, DNS rebinding), reading other tenants' job dirs,
env/secret exfiltration, long-running job timeout, cancellation mid-run, crash cleanup, lease expiry takeover race.
**Exit gate:** all hostile fixtures contained with evidence; the 15 isolation-dependent deferrals individually re-evaluated —
each is activated and passing, or kept deferred with a written unmet prerequisite; independent review signed.
**Note:** if the host cannot run the chosen isolation (no Docker/gVisor in the Antigravity environment), implement against
the interface, verify with the strongest available local runtime, mark production-grade isolation verification
`BLOCKED_HUMAN` (H5) in HANDOFF.md, and keep operational activation OFF. Never fake isolation results.

---
## WO-04 — Universal Evidence Engine (Lane L3)
**Depends:** 02.8 (schemas can start now); activation of storage with 03.
**Build:** canonical finding model with every field in Master Plan §16; the seven evidence states and the lifecycle
(Discovered→Investigating→Corroborated→Validated→Patch proposed→Retesting→Verified fixed/Still vulnerable/Inconclusive)
as an enforced state machine (illegal transitions rejected); scanner-output normalizers per adapter; evidence store (S3/MinIO
interface + local FS impl) with encryption at rest, retention, redaction at ingest, SHA-256 digests and a hash-chained
tamper-evident log; provenance coverage checker; deduplication/correlation preserving contradictory evidence; migrations 015+.
**Must-pass:** tool error never yields Pass; missing engine never yields Pass; schema validity 100% on fixtures; tampering with
an evidence blob or chain entry is detected; raw secrets never persisted (property tests with synthetic secrets); tenant isolation
on all evidence reads/exports; duplicate-reduction ≥80% and provenance coverage 100% on the defined fixture corpus.
**Exit gate:** `EVIDENCE_SPECIFICATION.md` complete; benchmark script output stored.

## WO-05 — Repository Intelligence and Atlas (Lane L3)
**Depends:** 04, 03 for execution.
**Build:** Tree-sitter/Ripgrep indexer (inside isolation), language/framework/component/route/DB/identity/dependency/
external-service/personal-data-flow extraction; knowledge graph in PostgreSQL (+NetworkX) with edge labels
`observed|inferred|contradicted|not_verified`; graph queries (affected components, dependency impact, root-cause paths);
React Flow/Cytoscape view later in WO-16.
**Must-pass:** every edge has provenance and a label; inferred edges never displayed as observed; graph queries tenant-scoped;
malicious repo content cannot execute or exfiltrate during indexing.
**Exit gate:** verified source-to-component relationships on controlled fixtures (ground truth file compared automatically).

## WO-06 — AI Swarm: 24 agents (Lane L4)
**Depends:** 04, 05, 03; operational identities depend on 02.4 delegation policy hardened in 02.7.
**Build:** typed Pydantic input/output contract for each of A01–A24 (registry in `agent-registry/`); permission matrix
(`AGENT_PERMISSION_MATRIX.md`) enforced by a tool/permission gateway; LangGraph (or equivalent) orchestration with a task graph;
shared OpenAI-compatible model gateway with Ollama/llama.cpp/vLLM backends + optional approved providers, per-tenant quotas,
prompt/response logging with redaction; time-limited scoped agent/service identities (only now issued, only through the
delegation policy); persistent human-approval workflow; deterministic **mock model** for tests.
**Must-pass:** prompt injection via repo content/scanner output cannot change tools, scopes or credentials; agent cannot
self-escalate, approve own remediation, or override execution policy; A24 cannot emit a finding without evidence references;
output schema violations are rejected, not repaired silently; kill-switch + budget limits work.
**Exit gate:** authorized end-to-end workflow runs on fixtures with the mock model; contract tests for all 24 agents.

## WO-07 — Engineering assurance engines E01–E05 (Lane L5)  *Depends: 03, 04, 05*
Adapters (declared inputs, capabilities, timeouts, failure semantics, version pinning in `tools.lock`) for Ruff, mypy, Radon,
ESLint, TypeScript compiler, build/dependency-resolution diagnostics, runtime log/exception analysis, Playwright/pytest/Vitest
functional runs — all inside isolation. **Gate:** reproducible results on fixtures; build/functional classification ≥95%.

## WO-08 — Cybersecurity engines E06–E08, E10–E12, E14, E15 (Lane L5)  *Depends: 03, 04*
Semgrep, Bandit, CodeQL (where licence permits), Gitleaks, TruffleHog, OSV-Scanner, Grype, Syft, Trivy, Hadolint, Checkov,
TLS/DNS/header checks, Promptfoo/AI-app checks; existing custom AST rules migrated to adapters. DAST (ZAP) and credential
validity checks only against **verified-ownership targets with recorded consent**; BOLA matrix requires two owned test accounts.
**Gate:** OWASP Benchmark/Juice Shop/WebGoat/crAPI-style fixtures where runnable locally; precision ≥95%, recall ≥90% on the
*defined supported* subset (report actual numbers, never rounded up); every adapter has crash/timeout/malformed-output tests
mapping to `Error`; redaction proven.

## WO-09 — API and database assurance E09, E16, E21 (Lane L5)  *Depends: 03, 04, 08*
Schemathesis/Newman API testing, connector framework with authorization and tenant isolation, DB configuration/permission/
encryption/backup checks (read-only credentials, never write), external-service health. **Gate:** connector authorization
and isolation tests; no write capability exists in DB connectors (test asserts it).

## WO-10 — Performance and resilience E17–E20 (Lane L5)  *Depends: 03, 09*
k6/Locust load testing with approved traffic limits, ownership verification, hard caps, instant cancellation; Lighthouse; axe-core;
resilience/recovery checks. **Gate:** limits and cancellation proven against a local fixture server; refusal tests for unverified targets.

## WO-11 — DPDP and global compliance E22, E23 (Lane L6)  *Depends: 04*
Versioned, signed policy packs (`policies/`) with authoritative source citations and effective dates; commencement computed
from `as_of_date` — **re-verify the dates against the Gazette/MeitY sources via web search; do not trust the README**
(note: as of 6 Dec 2026 the 13 Nov 2026 phase is already in force and 13 May 2027 is upcoming). Modules per Master Plan §19;
frameworks §20 (CERT-In, ASVS, OWASP Top10/API/LLM, GDPR, ISO 27001, SOC 2, NIST CSF, PCI DSS, HIPAA, CCPA/CPRA).
Distinguish technical vulnerability / missing privacy control / unverified organizational obligation / legally established failure.
Legal-review escalation flag. **Gate:** 100% controls cite a versioned source; no summed or predicted penalties (test); legal
interpretation items listed in HANDOFF.md (H4).

## WO-12 — Financial and operational risk E24 (Lane L6)  *Depends: 04, 11*
Expected annual loss = frequency × loss, distributions/scenarios/ranges, assumptions and uncertainty shown, statutory maxima kept
separate from expected loss, remediation ROI scenarios, reproducible seeds. CyberRiskIQ concepts only if reuse rights are
confirmed (else H4). **Gate:** reproducible estimates; no output without stated assumptions.

## WO-13 — Verified AI remediation / Resolve (Lane L4 + L5)  *Depends: 06, 07, 08*
Verified finding → root cause → patch in isolated worktree → build/type/functional tests → independent security verification
→ perf/privacy/compat regression → **human approval** → PR. Live GitHub writes enabled only via a GitHub App with least
privilege, behind approval, and tested against a recorded fake GitHub (real writes = H1/H2). Patch comparison, dependency
updates, config changes, test generation. **Gate:** remediation cannot approve itself; retest classification ≥95% on fixtures;
failed/unverifiable patches end as Inconclusive, never Fixed.

## WO-14 — Continuous monitoring / Sentinel (Lane L5 + L8)  *Depends: 04, 06, 03*
Explicit enrollment, scoped credentials, scheduler, OpenTelemetry/Prometheus/Grafana, all monitoring categories in §23, alert
routing with dedupe, reappearance detection of verified findings. **Gate:** unenrolled targets are never touched (test);
alerts reliable on fixtures; cost/quotas enforced.

## WO-15 — Release gates / Gateway (Lane L1 + L8)  *Depends: 04, 07–12*
Decisions: Ready within assessed scope / Conditionally ready / Blocked / Insufficient evidence. Mandatory gates are never
averaged away. CI/CD integration (`securescan ci`), SARIF, CycloneDX, SPDX, JSON, PDF exports, policy-as-code.
**Gate:** release-gate correctness 100% on the defined fixture matrix (include the Master Plan illustrative case → Blocked).

## WO-16 — Complete frontend (Lane L7)  *Depends: 02.6, then each backend WO as it lands*
All 25 pages in Master Plan §25 wired to real APIs with honest empty/unavailable/limited-coverage states; Atlas graph view;
evidence drawer; remediation approval UI; monitoring dashboards; reports. Accessibility (axe) and keyboard flows.
**Gate:** Playwright e2e of the full user journey (§37) on fixtures; accessibility and usability checks; no illustrative data shown as real.

## WO-17 — Production hardening (Lane L8 + QA)  *Depends: 03–16*
Full threat model (`THREAT_MODEL.md`), STRIDE per subsystem, encrypted storage, secrets management, network policy, backup +
**restore test**, scaling/resilience tests, observability, vulnerability-disclosure policy, incident-response runbook, abuse
prevention, licence review of every integrated tool, SBOM of SecureScan itself, SecureScan self-assessment (non-independent).
**Gate:** all evidence stored; independent third-party assessment and penetration test → H5 (prepare scope and test pack in HANDOFF.md).

## WO-18 — Controlled release package (Lane L8)  *Depends: 17*
Release candidate, documentation, install/upgrade/rollback guides, editions (Community self-hosted first), support runbooks,
`securescan.bat`/CLI parity, Docker Compose. Deployment and formal release approval are H2/H5: prepare everything, execute nothing.

---
## WO-F1 — Final adversarial sweep and regression
Run every adversarial suite across subsystems together (cross-subsystem attacks: agent→execution, evidence→report, tenant→export,
repo content→prompt→tool). Re-run all scanners on our own repo. Zero open Critical/High; Mediums fixed or accepted with reasons.
## WO-F2 — Documentation truth pass
Every spec in Master Plan §33 exists and matches the code; README/SUMMARY/GUIDE have no unproven claim; metrics tables show real
measured numbers or are labeled targets.
## WO-F3 — Final verification and handoff
Execute ACCEPTANCE_GATES §F end to end from a clean clone; write `HANDOFF.md` (human-required items, how to resume each);
print the final report; stop.
