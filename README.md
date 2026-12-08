# SecureScan 3.0

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## What SecureScan 3.0 Is
SecureScan 3.0 is a multi-tenant software security, architecture intelligence, compliance mapping, financial risk modeling, and release-gating platform. It combines a FastAPI/SQLAlchemy/Alembic backend (`backend/`), a React/Vite TypeScript frontend (`frontend/`), signed compliance policy packs (`policies/`), and a capability-gated execution and evidence engine.

## Status
- **Pre-release (`3.0.0-rc1`):** SecureScan 3.0 has **not** been independently security-assessed or penetration-tested, and is **not production-ready**.
- **Engines disabled by default:** `0 / 24` engines are `active` in [`engine-registry/registry.json`](engine-registry/registry.json). Static, dynamic, and runtime database execution capabilities return `UNAVAILABLE` until production container isolation (e.g., gVisor or Firecracker) and PostgreSQL 16 migration parity are independently verified (`HANDOFF.md` `H-010`).

## What Works Today
- **Control Plane & Auth (`backend/app/auth/`, `backend/app/authorization/`):** OIDC authentication with `alg=none`/HS256 rejection and SSRF URL checks, HTTP-only cookie sessions with CSRF/Origin enforcement, and default-deny RBAC across organizations and projects (`84` API routes verified).
- **Universal Evidence & Atlas (`backend/app/evidence/`, `backend/app/atlas/`):** 7-state evidence model (`Pass`, `Fail`, `Potential Gap`, `Not Verified`, `Not Applicable`, `Error`, `Upcoming`), encrypted hash-chained artifact storage, and AST/NetworkX+SQLAlchemy Atlas graph (`observed` vs `inferred` edges).
- **Persistence (`017_audit1_persistence_tables`):** 17 reversible Alembic migrations verified `empty -> head -> base -> head` on SQLite (PostgreSQL 16 verification remains parked in `HANDOFF.md` `H-010`).
- **25-Page Web UI (`frontend/`):** All 25 Master Plan §25 pages wired to `/api/v1/*` endpoints with honest empty/unavailable states and Playwright + axe-core smoke coverage (`28` Playwright tests).
- **Release Gate CLI & Deterministic Exports (`backend/app/gateway/`):** 4-state gate evaluator (anti-averaging) and SARIF 2.1.0, CycloneDX, SPDX, JSON, and PDF exports.

## What Is Not Yet Active
- **Live Scanner & DAST/BOLA/DB/LLM Execution:** Implemented behind capability gates (`backend/app/scanners/`, `backend/app/dast/`, `backend/app/execution/`), **disabled by default** (`0 / 24` engines `active`).
- **Live AI Model Calls & Live GitHub PR Writes:** `backend/app/swarm/` runs against `MockModelBackend`; `RemediationCapabilities.live_github_writes` is `False` (`HANDOFF.md` `H-008`, `H-009`).
- **PostgreSQL 16 Staging Parity:** Not run locally (Docker Desktop daemon unavailable); SQLite only verified locally.

## Architecture Overview
- **Backend (`backend/app/`):** FastAPI (`0.165.2`), SQLAlchemy (`2.0.36`), Alembic (`1.14.0`), Pydantic (`2.10.4`). Detailed specs: [`Architecture.md`](Architecture.md), [`EVIDENCE_SPECIFICATION.md`](EVIDENCE_SPECIFICATION.md), [`ATLAS_SPECIFICATION.md`](ATLAS_SPECIFICATION.md), [`AGENT_PERMISSION_MATRIX.md`](AGENT_PERMISSION_MATRIX.md), [`THREAT_MODEL.md`](THREAT_MODEL.md).
- **Frontend (`frontend/src/`):** React 18, TypeScript, Vite 6, TanStack Query, React Router 7.
- **CLI:** [`securescan.py`](securescan.py) / [`securescan.bat`](securescan.bat).

## Capability Table (`engine-registry/registry.json`)
| Engine ID | Name | Category | State |
|---|---|---|---|
| `E01` | Repository Intelligence | `static` | `fixture_only` |
| `E02` | Code Quality | `static` | `unavailable` |
| `E03` | Build Intelligence | `static` | `unavailable` |
| `E04` | Runtime Intelligence | `runtime` | `unavailable` |
| `E05` | Functional Testing | `runtime` | `unavailable` |
| `E06` | Static Security | `static` | `verified` |
| `E07` | Dynamic Security | `dynamic` | `unavailable` |
| `E08` | Auth & Authorization | `dynamic` | `fixture_only` |
| `E09` | API Assurance | `dynamic` | `unavailable` |
| `E10` | Credentials | `static` | `verified` |
| `E11` | Supply Chain | `static` | `verified` |
| `E12` | Container & IaC | `static` | `verified` |
| `E13` | Cloud Security | `cloud` | `unavailable` |
| `E14` | Domain & Transport | `dynamic` | `unavailable` |
| `E15` | AI Security | `static` | `verified` |
| `E16` | Database Assurance | `runtime_database` | `unavailable` |
| `E17` | Load & Capacity | `performance` | `unavailable` |
| `E18` | Frontend Performance | `performance` | `unavailable` |
| `E19` | Accessibility & Compatibility | `performance` | `unavailable` |
| `E20` | Resilience & Recovery | `resilience` | `unavailable` |
| `E21` | External Services | `external` | `unavailable` |
| `E22` | DPDP & Privacy | `compliance` | `fixture_only` |
| `E23` | Global Compliance | `compliance` | `fixture_only` |
| `E24` | Financial & Operational Risk | `risk` | `unavailable` |

*Note: `verified` and `fixture_only` engines remain non-executable in runtime (`0 / 24` `active`).*

## Compliance Disclaimer
Compliance outputs (`E22`, `E23`, [`policies/`](policies/)) provide **technical evidence mapping only** and are **not legal advice, audit attestation, or regulatory certification**.
- **Verified citations (`policies/manifest.json`):** DPDP Act 2023 commencement schedule (`G.S.R. 843(E)` & `G.S.R. 846(E)`, notified 2025-11-13) and CERT-In Directions (`No. 20(3)/2022-CERT-In`, effective 2022-06-27).
- **Unverified citations:** Other global frameworks (`OWASP-ASVS`, `GDPR`, `CCPA-CPRA`, `HIPAA`, `PCI-DSS`, `SOC2`, `ISO-27001`, `NIST-800-53`, `OWASP-LLM`, `MITRE-ATLAS`, `CIS-BENCHMARKS`) are marked `unverified - legal review required`. Statutory penalty maxima are never summed or presented as predicted fines.

## Install and Run
Verified in a clean-room clone (`planning/evidence/AUDIT6_CLEANROOM.md`):

```bash
git clone https://github.com/CyberFocus2410/SecureScan3.0.git
cd SecureScan3.0
python -m venv .venv
```
Install dependencies (Windows PowerShell shown; use `.venv/bin/python` on Linux/macOS):
```powershell
.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
cd frontend
npm ci
npm run build
cd ..
```
Run database migrations (SQLite) and start the API + UI:
```powershell
cd backend
..\.venv\Scripts\python.exe -m alembic upgrade head
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
In a second terminal (`frontend/`): `npm run dev`.

## Testing
- **Backend baseline (`python scripts/gate_check.py baseline`):** `871 passed`, `24 skipped` (`22` controlled deferrals + `2` PostgreSQL-gated tests), `0 failed`, `0 errors`, `0 warnings` (`895` collected).
- **Frontend (`frontend/`):** `npm test` (`PHASE026_FRONTEND_SECURITY_TESTS_PASSED`), `npx playwright test` (`28 passed`).
- **Benchmark caveat:** Adapter precision (`1.0000`) / recall (`0.9630`) on 16 synthetic cases, evidence dedupe (`83.33%`), engineering classification (`40/40`), and remediation retest (`32/32`) are **fixture-measured, not independently benchmarked**.

## Security
See [`SECURITY.md`](SECURITY.md) for vulnerability disclosure and [`docs/TOOL_LICENSES.md`](docs/TOOL_LICENSES.md) for third-party tool licenses.

## Contributing
1. Branch from the active integration branch (`wo/<id>-<slug>`).
2. Add failing-then-passing regression tests for every fix and verify zero secrets (`gitleaks detect --no-git --redact`).
3. Never commit `.env` files (use `.env.example` templates only).

## License
Apache License 2.0 — see [`LICENSE`](LICENSE).
