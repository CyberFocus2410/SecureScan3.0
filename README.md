# SecureScan 3.0

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## What SecureScan 3.0 Is
SecureScan 3.0 is a multi-tenant software security, architecture intelligence, compliance mapping, financial risk modeling, and release-gating platform. It combines a FastAPI/SQLAlchemy/Alembic backend (`backend/`), a React/Vite TypeScript frontend (`frontend/`), signed compliance policy packs (`policies/`), and a capability-gated execution and evidence engine.

## Honest Status Summary (Verified Truth)
- **Pre-release (`3.0.0-rc1`):** SecureScan 3.0 has **not** been independently penetration-tested and is **not production-ready** for untrusted public multi-tenant hosting.
- **Default Fail-Closed Policy:** In default `.env` / `config.py`, `EXECUTION_ENABLED=False` and `DAST_ENABLED=False`, and `0 / 24` engines are marked `active` in [`engine-registry/registry.json`](engine-registry/registry.json).
- **Local Live Sandbox Mode (`EXECUTION_ENABLED=true` + Docker image `securescan-012b-static:local`):** When opted in with the `securescan-012b-static:local` container image available, **4 external security scanners** (`gitleaks`, `trufflehog`, `semgrep`, `bandit`) **plus 5 built-in static analyzers** (`custom`, `iac_config`, `db_static`, `api_security`, `ai_security`), **32 Security Controls**, **18 DPDP Act 2023 Controls**, **SecureScan 3.0 synthesis** (Canonical Findings, Atlas, Swarm DAG tasks, Risk Scenarios, Remediation Proposals, Release Gate Decisions), and **scan-driven Markdown/Fix-Pack/SARIF/JSON/PDF/SBOM exports** all execute and persist real per-scan data.

---

## 1. What Is Present AND Running Properly
- **Control Plane, Multi-Provider Auth & Tenant RBAC (`backend/app/auth/`, `backend/app/authorization/`):**
  - OIDC authentication (Google, GitHub, Enterprise OIDC, Keycloak) with `alg=none`/HS256 rejection and SSRF URL checks.
  - HTTP-only cookie sessions with CSRF/Origin enforcement and default-deny RBAC across organizations and projects.
  - 18 Alembic migrations (`018_multi_provider_auth_constraints`) verified on SQLite and PostgreSQL 16.
- **Containerized Static Security Scanners (when `EXECUTION_ENABLED=true` and `securescan-012b-static:local` is present):**
  - **`Gitleaks` (`8.21.2`)**: Runs in `--network=none --read-only --user=1000:1000` Docker sandbox (`COMPLETED`, `fallback=False`).
  - **`TruffleHog`**: Runs in Docker sandbox against `/repo` (`COMPLETED`, `fallback=False`) plus git-history inspection.
  - **`Semgrep` (`1.102.0`)**: Runs in Docker sandbox with offline multi-language YAML rules (`/tmp/semgrep_rules.yml`, `COMPLETED`, `fallback=False`).
  - **`Bandit` (`1.8.0`)**: Runs in Docker sandbox against `/repo` (`COMPLETED`).
- **Built-in Static & Domain Analyzers (run on every audit):**
  - `custom` (Custom Security Rule Engine), `builtin_iac_config` (IaC/Dockerfile/YAML checks), `db_static` (Database static analyzer), `api_security` (OWASP API Top 10 / BOLA / pagination static checks), `ai_security` (OWASP LLM Top 10 static checks).
- **Security Controls (`32` controls) & India DPDP Act 2023 Readiness (`18` controls):**
  - Both evaluators execute automatically on every audit and persist `ControlResultModel` rows (`FAIL_EVIDENCED`, `POTENTIAL_GAP`, `NOT_VERIFIED`, `NOT_APPLICABLE`, `ERROR`).
  - Controls requiring organizational/legal attestation or runtime proof remain honestly marked `NOT_VERIFIED` until questionnaire/policy evidence is supplied (`Unknown` is never `Pass`).
- **SecureScan 3.0 Synthesis & Dynamic Reporting (`backend/app/workers/platform_synthesis.py`, `backend/app/reporting/`, `backend/app/services/fix_pack.py`):**
  - Every completed audit synthesizes `CanonicalFindingModel`, `AtlasNode`/`AtlasEdge` (AST + dependency graph), `SwarmTaskModel`, `RiskScenarioModel`, `RemediationProposalModel`, and `ReleaseGateDecisionModel`.
  - Dynamic Markdown reports (`# SecureScan 3.0 — Security & DPDP Readiness Audit Report`), Fix Packs (`# SecureScan 3.0 — Remediation Fix Pack` with `redacted_snippet` diffs, PASS filtering, and rule-specific verification commands), SARIF 2.1.0, CycloneDX 1.6, SPDX 2.3, JSON, and PDF exports.
- **25-Page React/Vite Frontend (`frontend/`):**
  - Wired to `/api/v1/*` with `SecureScan 3.0` branding, human-readable engine names, GitHub URL + local ZIP/folder upload, and empty/unavailable states.

---

## 2. What Exists in Code, But Is NOT Running Live
- **`OSV-Scanner` (`E11` Dependency Scanning):** Adapter and lockfile parser are implemented (`backend/app/scanners/osv.py`), but the `osv-scanner` binary is **not installed** inside `securescan-012b-static:local`. Dependency scanning falls back to `builtin_dependency_advisories` and honestly reports `NOT_VERIFIED`.
- **Dynamic Security / DAST (`E07`, `backend/app/dast/`):** ZAP/DAST pipeline is implemented behind `DAST_ENABLED=False` and remains **disabled by default**.
- **Runtime Database Assurance (`E16`):** Read-only database assessment code exists (`backend/app/scanners/database_runtime.py`), returning `UNAVAILABLE` by default.
- **Live LLM Model Calls (`backend/app/swarm/`):** The 24-agent DAG orchestrator and permission gateway exist, running against **`MockModelBackend`** (no external LLM API calls enabled).
- **Live GitHub PR Creation (`backend/app/remediation/`):** Patch synthesis and PR adapter exist, with `RemediationCapabilities.live_github_writes = False` (no automated writes to GitHub).
- **Default Production Flag (`EXECUTION_ENABLED=False`):** Static execution is disabled unless explicitly enabled (`EXECUTION_ENABLED=true`) with Docker sandbox verification.

---

## 3. What Is Static / Fixture-Only / Unavailable in Runtime
These subsystems exist as registry definitions, schemas, policy fixtures, or synthesized/empty UI views rather than live external tool runners:
- **Unavailable Engines (`engine-registry/registry.json`):** `E02` (Code Quality), `E03` (Build Intelligence), `E04` (Runtime Intelligence), `E05` (Functional Testing), `E07` (Dynamic Security), `E09` (API Assurance), `E13` (Cloud Security), `E14` (Domain & Transport), `E16` (Database Assurance), `E17` (Load & Capacity), `E18` (Frontend Performance), `E19` (Accessibility & Compatibility), `E20` (Resilience & Recovery), `E21` (External Services), `E24` (Financial & Operational Risk — UI/API uses bounded synthesized estimates rather than live telemetry).
- **Fixture-Only Registry Entries:** `E01` (Repository Intelligence — Atlas AST indexer runs in `platform_synthesis.py`), `E08` (Auth & Authorization), `E22` (DPDP & Privacy — rule/profile evaluator runs per audit), `E23` (Global Compliance).
- **Global Compliance Citations (`policies/manifest.json`):** Only DPDP Act 2023 commencement (`G.S.R. 843(E)` & `G.S.R. 846(E)`, notified 2025-11-13) and CERT-In Directions (`No. 20(3)/2022-CERT-In`, effective 2022-06-27) have verified legal sources. Other frameworks (`OWASP-ASVS`, `GDPR`, `CCPA-CPRA`, `HIPAA`, `PCI-DSS`, `SOC2`, `ISO-27001`, `NIST-800-53`, `OWASP-LLM`, `MITRE-ATLAS`, `CIS-BENCHMARKS`) remain marked `unverified - legal review required`.

---

## Capability Table (`engine-registry/registry.json` vs Actual Runtime)
| Engine ID | Name | Registry State | Actual Local Runtime Status |
|---|---|---|---|
| `E01` | Repository Intelligence | `fixture_only` | **Synthesized** via Atlas AST/graph indexer (`platform_synthesis.py`) |
| `E02`–`E05` | Code Quality, Build, Runtime, Functional | `unavailable` | **Not running** (no external runner active) |
| `E06` | Static Security | `verified` | **Running** (`Semgrep 1.102.0`, `Bandit 1.8.0` in Docker + `custom`) when `EXECUTION_ENABLED=true` |
| `E07` | Dynamic Security | `unavailable` | **Not running** (`DAST_ENABLED=False`) |
| `E08` | Auth & Authorization | `fixture_only` | **Static checks only** via `api_security` |
| `E09` | API Assurance | `unavailable` | **Static checks only** via `api_security` |
| `E10` | Credentials | `verified` | **Running** (`Gitleaks 8.21.2`, `TruffleHog` in Docker) when `EXECUTION_ENABLED=true` |
| `E11` | Supply Chain | `verified` | **Partial / `NOT_VERIFIED`** (`osv-scanner` missing in image; builtin fallback only) |
| `E12` | Container & IaC | `verified` | **Running** (`builtin_iac_config` static analyzer) |
| `E13`–`E14` | Cloud Security, Domain & Transport | `unavailable` | **Not running** |
| `E15` | AI Security | `verified` | **Running** (`ai_security` static analyzer; Swarm uses `MockModelBackend`) |
| `E16`–`E21` | DB Runtime, Perf, Accessibility, Resilience, External | `unavailable` | **Not running** (`db_static` runs static SQL/ORM checks only) |
| `E22` | DPDP & Privacy | `fixture_only` | **Running** (`18` DPDP controls evaluated per audit) |
| `E23` | Global Compliance | `fixture_only` | **Static policy mapping** (`unverified - legal review required`) |
| `E24` | Financial & Operational Risk | `unavailable` | **Synthesized** bounded estimate (`RiskScenarioModel` per audit) |

---

## Architecture Overview
- **Backend (`backend/app/`):** FastAPI (`0.165.2`), SQLAlchemy (`2.0.36`), Alembic (`1.14.0`), Pydantic (`2.10.4`). Detailed specs: [`Architecture.md`](Architecture.md), [`EVIDENCE_SPECIFICATION.md`](EVIDENCE_SPECIFICATION.md), [`ATLAS_SPECIFICATION.md`](ATLAS_SPECIFICATION.md), [`AGENT_PERMISSION_MATRIX.md`](AGENT_PERMISSION_MATRIX.md), [`THREAT_MODEL.md`](THREAT_MODEL.md).
- **Frontend (`frontend/src/`):** React 18, TypeScript, Vite 6, TanStack Query, React Router 7.
- **CLI:** [`securescan.py`](securescan.py) / [`securescan.bat`](securescan.bat).

## Install and Run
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
# Enable Docker-sandboxed static scanners locally (requires Docker + securescan-012b-static:local):
$env:EXECUTION_ENABLED = "true"
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8800
```
In a second terminal (`frontend/`):
```powershell
$env:VITE_API_PROXY_TARGET = "http://127.0.0.1:8800"
npm run dev -- --host 127.0.0.1 --port 3000
```

## Testing (Verified)
- **Backend full suite (`python scripts/gate_check.py baseline`):** **`898 passed`**, `22 skipped` (controlled deferrals), **`0 failed`**, **`0 errors`**, **`0 warnings`**.
- **Frontend (`frontend/`):** `npm test` (`PHASE026_FRONTEND_SECURITY_TESTS_PASSED`), `npm run build` (`tsc && vite build` clean).
- **Live Docker Sandbox Scanners (`securescan-012b-static:local`):** `GitleaksAdapter`, `TruffleHogAdapter`, `SemgrepAdapter`, and `BanditAdapter` verified returning `COMPLETED`.

## Security & Compliance Disclaimer
Compliance outputs (`E22`, `E23`, [`policies/`](policies/)) provide **technical evidence mapping only** and are **not legal advice, audit attestation, or regulatory certification**. Statutory penalty maxima are never summed or presented as predicted fines. See [`SECURITY.md`](SECURITY.md) for vulnerability disclosure and [`docs/TOOL_LICENSES.md`](docs/TOOL_LICENSES.md) for third-party tool licenses.

## License
Apache License 2.0 — see [`LICENSE`](LICENSE).
