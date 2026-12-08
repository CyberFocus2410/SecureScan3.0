# README_FACTS.md — Verified Ground-Truth Facts for SecureScan 3.0

**Generated:** 2026-12-08  
**Branch:** `chore/publish-prep` (from `feature/phase02-platform-foundation`)

## 1. Test & Verification Numbers
- **Backend (`scripts/gate_check.py baseline`):** `871 passed`, `24 skipped` (`22` controlled deferrals + `2` PostgreSQL-gated tests when `POSTGRES_URL` env var is unset), `0 failed`, `0 errors`, `0 warnings` (`895` collected).
- **Frontend:** `tsc --noEmit` + `vite build` (`PASS`), `npm test` (`PHASE026_FRONTEND_SECURITY_TESTS_PASSED`), `npx playwright test` (`28 passed`).
- **Alembic Head:** `017_audit1_persistence_tables (head)` (SQLite `empty -> head -> base -> head` verified; PostgreSQL 16 not run locally due to unavailable Docker Desktop daemon, see `HANDOFF.md` `H-010`).
- **API Routes:** `84` HTTP method+path endpoints in FastAPI OpenAPI (`85` including `GET /`).
- **Frontend Pages:** `25` Master Plan §25 pages (`frontend/src/App.tsx`).

## 2. Engine Capability Registry (`engine-registry/registry.json`)
- **Total Engines:** `24` (`E01`–`E24`)
- **Active Engines:** `0 / 24`
- **State Breakdown:** `5` `verified` (`E06, E10, E11, E12, E15`), `4` `fixture_only` (`E01, E08, E22, E23`), `15` `unavailable` (`E02, E03, E04, E05, E07, E09, E13, E14, E16, E17, E18, E19, E20, E21, E24`).
- **Execution Capabilities (`backend/app/core/assessment_execution.py`):** `static=UNAVAILABLE`, `dynamic=UNAVAILABLE`, `runtime_database=UNAVAILABLE`.

## 3. Subsystem Code vs. Spec Status
- **24 Agents (`A01`–`A24`):** Implemented in `agent-registry/agents.json` and `backend/app/swarm/` (`contracts.py`, `registry.py`, `gateway.py`, `llm.py` using `MockModelBackend`, `orchestrator.py`).
- **17 Cybersecurity Adapters:** Implemented in `backend/app/scanners/` (`sast/`, `secrets/`, `sca/`, `iac/`, `ai_security/`, etc.); gated OFF by default (`0 active engines`).
- **Live GitHub PR Writes:** Implemented in `backend/app/remediation/github_pr.py` with `RecordedFakeGitHubClient`; live writes disabled (`RemediationCapabilities.live_github_writes=False`, `H-008`/`H-009`).

## 4. Fixture-Measured Metrics (Not Independently Benchmarked)
- **Cybersecurity Adapters (`WO-08`):** Precision `1.0000`, Recall `0.9630` on `16` synthetic fixture cases (`backend/tests/integration/test_security_engine_benchmarks.py`) — *fixture-measured, not independently benchmarked*.
- **Evidence Deduplication (`WO-04`):** `83.33%` duplicate reduction, `100%` provenance coverage on `scripts/benchmark_evidence.py` synthetic fixture — *fixture-measured, not independently benchmarked*.
- **Engineering Build/Functional Classification (`WO-07`):** `40/40` on `backend/tests/unit/test_engineering_engines.py` synthetic fixture — *fixture-measured, not independently benchmarked*.
- **Remediation Retest Classifier (`WO-13`):** `32/32` on `backend/tests/unit/test_remediation.py` synthetic fixture — *fixture-measured, not independently benchmarked*.

## 5. Open `HANDOFF.md` Items
- `H-001`: Rotate `WEBHOOK_SECRET` from historical commit `5966152:.env.render` (removed in `675d19d`).
- `H-002..H-006`: Human legal counsel & accredited assessor sign-offs (DPDP Act/Rules, CERT-In, GDPR, CCPA/CPRA, HIPAA, PCI DSS, SOC 2, ISO/IEC 27001).
- `H-007`: IP/licensing clearance before any future import of external CyberRiskIQ code/models.
- `H-008..H-009`: GitHub App scoped secret provisioning & human authorization for `live_github_writes=True`.
- `H-010`: Independent external penetration test, production container isolation (gVisor/Firecracker), and PostgreSQL 16 migration parity + backup/restore drill.
- `H-011`: GitHub push-protection unblock clicks for 2 synthetic test strings (`6666027`, `8823ccf`).
