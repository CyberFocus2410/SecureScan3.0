# SecureScan 3.0

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## What SecureScan 3.0 Is
SecureScan 3.0 is a multi-tenant software security, live-web assessment, architecture intelligence, India DPDP Act 2023 readiness, financial risk modeling, and release-gating platform. It combines a FastAPI/SQLAlchemy/Alembic backend (`backend/`), a React/Vite TypeScript frontend (`frontend/`), signed compliance policy packs (`policies/`), Docker-sandboxed multi-tool runners (`infrastructure/docker/`), and a fail-closed evidence engine (`AGENTS.md`).

## Honest Status Summary (Verified Truth)
- **Pre-release (`3.0.0-rc1`):** SecureScan 3.0 has **not** been independently penetration-tested and is **not production-ready** for untrusted public multi-tenant hosting without external security sign-off.
- **Default Fail-Closed Policy:** In default config (`EXECUTION_ENABLED=False`, `DAST_ENABLED=False`), static and dynamic execution stays disabled until opted in with a verified sandbox (`securescan-012b-static:local`).
- **105-Tool Security & DPDP Matrix (`backend/app/scanners/tool_catalog.py`):**
  - When running with `EXECUTION_ENABLED=true`, `DAST_ENABLED=true`, `SANDBOX_IMAGE=securescan-012b-static:local`, and the local sidecar images built, live runtime `catalog_status()` reports:
    - **`95` `[Live]`**: Real pinned CLI binaries across `securescan-012b-static:local` and 7 dedicated sidecar images (`securescan-iac-heavy:local`, `securescan-image:local`, `securescan-dast-heavy:local`, `securescan-lang:local`, `securescan-ai:local`, `securescan-mobile:local`, `securescan-cloud:local`, `securescan-dast-browser:local`, `securescan-sast-heavy:local`, `securescan-zap:local`), deterministic built-in analyzers, and OpenVEX/EPSS/KEV/MITRE ATT&CK enrichers — running in parallel with **zero fabricated outputs**.
    - **`10` `[Credential-Gated]`**: Real CLI binaries installed in containers (`ggshield`, `scorecard`, `socket-cli`, `scorecard-gate`, `prowler`, `scoutsuite`, `steampipe`, `cartography`, `garak`, `pyrit`) that strictly return `NOT_VERIFIED / CREDENTIALS_NOT_CONFIGURED` until their external API keys, cloud credentials, or AI red-team target endpoints are supplied in `.env`.
    - **`0` `[Not Implemented]`**: Every entry across `1..105` has a registered adapter and explicit gate contract.
- **Intensity Tiers (`QUICK` / `STANDARD` / `DEEP`):** Selectable on audit creation (`POST /api/v1/audits` and the Home UI) so quick PR feedback stays fast while `DEEP` engages the full multi-container suite.
- **Code + Live Website Combined Audits (`BOTH`, `WEBSITE`, `REPO`):** Static repo engines run strictly offline (`--network=none --read-only --user=1000:1000`); passive DAST (`DastPipeline`, `httpx`, `nuclei`, `katana`, `testssl.sh`, `sslyze`, `checkdmarc`, `cryptolyzer`, CSP/CORS/Technology/CT checks) runs against SSRF-validated public targets (`assert_safe_target_url`); active probes/fuzzers (`owasp-zap`, `schemathesis`, `restler`, `feroxbuster`, `arjun`, `subjack`) refuse unverified targets (`NOT_APPLICABLE / TARGET_NOT_VERIFIED`) until DNS TXT target ownership verification succeeds.
- **Real-Time Repo + Live Website DPDP Act 2023 Readiness:** `DpdpReadinessEngine`, `LiveSiteDpdpAuditor`, Microsoft `presidio`, and headless Chromium `playwright-dpdp` inspect all **18 DPDP controls** alongside **32 Security Controls**.
- **8-Agent Swarm Synthesis (`platform_synthesis.py`), Fix Pack (`fix_pack.py`), OpenVEX / EPSS / CISA KEV (`wave4_integrations.py`), Atlas graph, FAIR-bounded Risk Scenarios, and SARIF 2.1.0 / CycloneDX 1.6 / SPDX 2.3 / Markdown / PDF / JSON exports** all materialize from real per-scan evidence.

---

## 1. Tools Present & Running Properly

### A. Core Static & DAST Binaries (`securescan-012b-static:local`)
Built from [`infrastructure/docker/sandbox-tools.Dockerfile`](infrastructure/docker/sandbox-tools.Dockerfile) + [`infrastructure/docker/sandbox-wave1-2.Dockerfile`](infrastructure/docker/sandbox-wave1-2.Dockerfile). Offline repo tools run with `--network=none --read-only --user=1000:1000`:

- **Core Pipeline Engines (`backend/app/scanners/`):** `gitleaks` (`8.21.2`), `trufflehog` (`3.88.3`), `semgrep` (`1.102.0`), `bandit` (`1.8.0`), `osv-scanner` (`1.9.2`, offline + PyPI/OSV-aware), `httpx` (`1.13.1`), `nuclei` (`3.11.1`, `14,965` templates `v10.5.4`), `custom`, `builtin_iac_config`, `db_static`, `api_security`, `ai_security`.
- **Extended Core & Wave 1/2 Adapters (`extended_tools.py`, `wave1_tools.py`, `wave2_tools.py`):** `trivy` (`0.77.0`), `syft` (`1.57.2`), `grype` (`0.122.1`), `hadolint` (`2.16.1`), `zizmor` (`1.33.1`), `actionlint` (`1.7.12`), `checkov` (`3.2.355`), `kubescape` (`4.0.21`), `kube-linter` (`0.8.3`), `conftest` (`0.71.1` + [`security.rego`](infrastructure/docker/rego/security.rego)), `gosec` (`2.30.0`), `pip-audit` (`2.7.3`), `sqlfluff` (`3.3.0`), `katana` (`1.9.0`), `testssl.sh` (`3.2`), `cppcheck`, `govulncheck` (`v1.1.4`), `bearer` (`v2.1.3`), `kingfisher` (`v2.22.0`), `cargo-audit` (`v0.23.0`), `bomctl` (`v0.4.3`), `terrascan` (`v1.19.9`, pre-initialized offline Rego packs), `polaris` (`v10.2.8`), `pluto` (`v5.24.7`), `pinact` (`v5.0.2`), `webanalyze` (`v0.4.6`), `talisman` (`v1.37.0`), `cosign` (`v3.1.6`), `tfsec` (`v1.28.14`), `checkmake` (`v0.3.2`), `ruff`, `detect-secrets`, `whispers`, `picklescan`, `pip-licenses`, `checkdmarc`, `sslyze`, `arjun`, `graphql-cop`, `schemathesis`, `guarddog`, `cryptolyzer`, `eslint` (`8.57.1` + `eslint-plugin-security` / `no-unsanitized`), `yarn` (`1.22.22`).

### B. Dedicated Local Sidecar Images (`scripts/build_sidecars.ps1`)
| Image Tag | Dockerfile / Source | Wired Live / Credential-Gated Tools |
|---|---|---|
| `securescan-iac-heavy:local` | [`sidecar-iac-image-dast.Dockerfile`](infrastructure/docker/sidecar-iac-image-dast.Dockerfile) | `kics` (`v2.2.3`), `kyverno` (`v1.20.0` + [`kyverno-pss.yaml`](infrastructure/docker/rego/kyverno-pss.yaml)), `falcoctl` (`v0.14.3`) |
| `securescan-image:local` | [`sidecar-iac-image-dast.Dockerfile`](infrastructure/docker/sidecar-iac-image-dast.Dockerfile) | `dockle` (`v0.4.15`), `dive` (`v0.13.1`), `osqueryi` (`v5.24.1`), `lynis` |
| `securescan-dast-heavy:local` | [`sidecar-iac-image-dast.Dockerfile`](infrastructure/docker/sidecar-iac-image-dast.Dockerfile) | `feroxbuster` (`v2.14.0`), `restler` (active probes gated on target verification) |
| `securescan-lang:local` | [`sidecar-lang.Dockerfile`](infrastructure/docker/sidecar-lang.Dockerfile) | `brakeman`, `bundler-audit`, `psalm` (`7.35.0`), `cinc-auditor` |
| `securescan-ai:local` / `securescan-mobile:local` / `securescan-cloud:local` | [`sidecar-ai-mobile-cloud.Dockerfile`](infrastructure/docker/sidecar-ai-mobile-cloud.Dockerfile) | Live: `mobsfscan`, `presidio-cli` (Indian PAN/Aadhaar/IFSC + spaCy NER), `modelscan`, `promptfoo` (`0.127.0`). Credential-gated: `prowler`, `scout`, `steampipe` (`v2.6.0`), `cartography`, `garak`, `pyrit-cli` |
| `securescan-dast-browser:local` | [`sidecar-browser.Dockerfile`](infrastructure/docker/sidecar-browser.Dockerfile) | `playwright` (`1.49.1`) headless Chromium pre-consent tracker & cookie audit (`playwright-dpdp`) |
| `securescan-sast-heavy:local` | [`sidecar-sast-heavy.Dockerfile`](infrastructure/docker/sidecar-sast-heavy.Dockerfile) | `codeql` (`2.27.6`), `spotbugs` (`4.10.5` + `findsecbugs-plugin 1.13.0`), `joern` (`4.0.706`), `dependency-check` (`12.1.0`), `scancode` (`33.0.0`) |
| `securescan-zap:local` | `ghcr.io/zaproxy/zaproxy:stable` | `owasp-zap` baseline daemon (strictly gated on DNS TXT target ownership verification) |

### C. Deterministic Built-in Analyzers, Web Evaluators & Threat-Intel Enrichers
- Built-in analyzers (`wave1_tools.py`): `sops-validator`, `key-entropy`, `omnibor`, `harden-runner`, `pre-commit-posture`, `cbomkit`, `quantum-safe`, `openpii-classifier`, `nosql-hardening`, `llm-guard`, `ai-bom`.
- Passive HTTP evaluators (`wave2_tools.py`): `csp-evaluator`, `corsy`, `crtsh`, `subjack` (ownership-gated).
- Post-scan enrichers & DB verifier (`wave4_integrations.py`): `pgaudit-rls`, `dependency-track` + `openvex` (OpenVEX v0.2.0 + CycloneDX VEX documents), `epss-kev-attack` (FIRST EPSS, CISA KEV, MITRE ATT&CK / ATLAS tactic mapping).
- Multi-Provider Auth & Tenant RBAC: Google, GitHub, Enterprise OIDC, Keycloak, HTTP-only cookie sessions with CSRF/Origin checks, 18 Alembic migrations.

---

## 2. Conditional, Credential-Gated, or Human-Required Items
- **Credential-Gated Tools (`10` tools in `tool_catalog.py`):** Real binaries are installed and return `NOT_VERIFIED / CREDENTIALS_NOT_CONFIGURED` until `.env` provides:
  - `GITGUARDIAN_API_KEY` (`#16 ggshield`)
  - `GITHUB_AUTH_TOKEN` (`#33 scorecard`, `#62 scorecard-gate`)
  - `SOCKET_CLI_API_TOKEN` (`#36 socket-cli`)
  - `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (`#84 prowler`, `#85 scoutsuite`)
  - `STEAMPIPE_CLOUD_TOKEN` (`#86 steampipe`)
  - `CARTOGRAPHY_NEO4J_URI` (`#87 cartography`)
  - `GARAK_TARGET_ENDPOINT` (`#96 garak`)
  - `PYRIT_TARGET_ENDPOINT` (`#98 pyrit`)
- **Active DAST Probes (`owasp-zap`, `schemathesis`, `restler`, `feroxbuster`, `arjun`, `subjack`, `BackendExposureTester`):** Refuse execution (`NOT_APPLICABLE / TARGET_NOT_VERIFIED`) unless **DNS TXT target ownership verification** has passed (`targets.py`). Unverified public URLs run passive DAST and live DPDP inspection only.
- **External Swarm LLM Calls (`SWARM_LLM_PROVIDER`):** Defaults to `deterministic_playbook` unless OpenAI-compatible or Ollama credentials are configured.
- **Runtime Database Assurance (`E16`, `database_runtime.py`):** Capability-gated behind `RUNTIME_DB_ENABLED=true` and user-supplied read-only target DB credentials.
- **Live GitHub PR Writes (`LIVE_GITHUB_WRITES_ENABLED`):** Disabled by default (`False`); remediation patches stay local until approved.
- **Legacy `engine-registry/registry.json` Non-Security Placeholders:** Generic non-security domains (`E02`–`E05` build/functional runners, `E17`–`E21` load/accessibility suites) remain `unavailable` in `registry.json` unless provided externally.
- **Legal / Compliance Citations (`policies/manifest.json`):** Only India DPDP Act 2023 commencement (`G.S.R. 843(E)` & `G.S.R. 846(E)`, notified 2025-11-13) and CERT-In Directions (`No. 20(3)/2022-CERT-In`) have verified statutory sources; non-DPDP frameworks remain marked `unverified - legal review required`.

---

## 3. Capability Table (`engine-registry/registry.json` vs Actual Runtime)
| Engine ID | Name | Registry State | Actual Local Runtime Status |
|---|---|---|---|
| `E01` | Repository Intelligence | `fixture_only` | **Running** via Atlas AST/graph & file indexer (`platform_synthesis.py`, `extended_tools.py`) |
| `E02`–`E05` | Code Quality, Build, Runtime, Functional | `unavailable` | **Planned / Not running** |
| `E06` | Static Security | `verified` | **Running Live** (`semgrep`, `bandit`, `gosec`, `codeql`, `bearer`, `eslint-security`, `brakeman`, `spotbugs`, `psalm`, `cppcheck`, `mobsf`, `joern`, `ruff-security`, `custom`) |
| `E07` | Dynamic Security | `unavailable` | **Running Live** (Passive: `DastPipeline`, `httpx`, `nuclei`, `katana`, `csp-evaluator`, `corsy`, `webanalyze`, `playwright-dpdp`; Active ownership-gated: `owasp-zap`, `schemathesis`, `restler`, `feroxbuster`, `arjun`, `subjack`) |
| `E08` | Auth & Authorization | `fixture_only` | **Running** (`api_security` + RBAC runtime guards) |
| `E09` | API Assurance | `unavailable` | **Running** (`api_security`, `httpx`, `katana`, `graphql-cop`, `schemathesis`, `restler`) |
| `E10` | Credentials | `verified` | **Running Live** (`gitleaks`, `trufflehog`, `detect-secrets`, `whispers`, `kingfisher`, `talisman`, `sops-validator`, `key-entropy`; `#16 ggshield` credential-gated) |
| `E11` | Supply Chain & SBOM | `verified` | **Running Live** (`osv-scanner`, `trivy`, `syft`, `grype`, `pip-audit`, `npm-audit`, `yarn-audit`, `cargo-audit`, `govulncheck`, `bundler-audit`, `dependency-check`, `cosign-slsa`, `guarddog`, `scancode`, `license-checker`, `dependency-track`, `bomctl`, `omnibor`; `#33 scorecard`, `#36 socket-cli` credential-gated) |
| `E12` | Container, CI/CD & IaC | `verified` | **Running Live** (`hadolint`, `checkov`, `kubescape`, `kube-linter`, `conftest`, `tfsec`, `terrascan`, `kics`, `dockle`, `dive`, `polaris`, `pluto`, `kyverno`, `falcoctl`, `zizmor`, `actionlint`, `harden-runner`, `pinact`, `checkmake`, `pre-commit-posture`, `builtin_iac_config`; `#62 scorecard-gate` credential-gated) |
| `E13` | Cloud Security | `unavailable` | **Credential-Gated** (`prowler`, `scoutsuite`, `steampipe`, `cartography` built in `securescan-cloud:local`, gated on cloud/Neo4j creds) + **Live** host/compliance (`cinc-auditor`, `osquery-posture`, `lynis`) |
| `E14` | Domain & Transport | `unavailable` | **Running Live** (`testssl.sh`, `sslyze`, `checkdmarc`, `cryptolyzer`, `cbomkit`, `quantum-safe`, `crtsh`) |
| `E15` | AI Security & Threat Intel | `verified` | **Running Live** (`ai_security`, `promptfoo`, `llm-guard`, `modelscan`, `picklescan`, `ai-bom`, `openvex`, `epss-kev-attack`, 8-agent `Swarm`; `#96 garak`, `#98 pyrit` credential-gated) |
| `E16` | Database Assurance | `unavailable` | **Static Live** (`db_static`, `sqlfluff`, `openpii-classifier`, `pgaudit-rls`, `nosql-hardening`); runtime DB gated on `RUNTIME_DB_ENABLED` + target creds |
| `E17`–`E21` | Performance, Accessibility, Resilience | `unavailable` | **Planned / Not running** |
| `E22` | DPDP & Privacy | `fixture_only` | **Running Live** (`DpdpReadinessEngine`, `LiveSiteDpdpAuditor`, `presidio`, `playwright-dpdp`, `openpii-classifier` across 18 DPDP controls) |
| `E23` | Global Compliance | `fixture_only` | **Static policy mapping** (`unverified - legal review required`) |
| `E24` | Financial & Operational Risk | `unavailable` | **Synthesized** FAIR-inspired bounded estimate (`RiskScenarioModel`) |

---

## 4. Roadmap: Top 105 Defensive Cybersecurity Tools (Verified Runtime Status)

Status tags match live runtime `catalog_status()` (`GET /api/v1/tools/catalog`):
- **`[Live]`** (`95` tools) — Adapter wired + verified binary in sandbox/sidecar image (or deterministic built-in/enrichment analyzer).
- **`[Credential-Gated]`** (`10` tools) — Adapter wired + real binary built; fails closed with `NOT_VERIFIED / CREDENTIALS_NOT_CONFIGURED` until credentials/endpoints are set.

### 1. SAST & Deep Dataflow / Taint Analysis (12 / 12 Live)
1. **Semgrep CLI (`1.102.0`)** `[Live]` (`QUICK`, core) — Multi-language pattern & intra-file taint SAST.
2. **Bandit (`1.8.0`)** `[Live]` (`QUICK`, core) — Python AST security analyzer.
3. **Gosec (`2.30.0`)** `[Live]` (`STANDARD`, core) — Go AST vulnerability scanner.
4. **CodeQL CLI (`2.27.6`)** `[Live]` (`DEEP`, `securescan-sast-heavy:local`) — Multi-language semantic code analyzer.
5. **Bearer CLI (`v2.1.3`)** `[Live]` (`STANDARD`, core) — Privacy & DPDP-focused SAST mapping PII data flows from source to storage/egress sinks.
6. **ESLint Security (`8.57.1`)** `[Live]` (`STANDARD`, core) — DOM XSS, prototype pollution, and Node.js sink checks (`eslint-plugin-security`, `no-unsanitized`).
7. **Brakeman** `[Live]` (`STANDARD`, `securescan-lang:local`) — Ruby on Rails static security scanner.
8. **SpotBugs + FindSecBugs (`4.10.5` / `1.13.0`)** `[Live]` (`DEEP`, `securescan-sast-heavy:local`) — Java / Kotlin / Scala JVM bytecode security scanner.
9. **Psalm Taint Analysis (`7.35.0`)** `[Live]` (`DEEP`, `securescan-lang:local`) — Static type & taint verification for PHP applications.
10. **Cppcheck** `[Live]` (`STANDARD`, core) — C/C++ memory safety & buffer-overflow SAST.
11. **MobSF Static Engine (`mobsfscan`)** `[Live]` (`DEEP`, `securescan-mobile:local`) — Android/iOS mobile security & manifest analyzer.
12. **Joern (`4.0.706`)** `[Live]` (`DEEP`, `securescan-sast-heavy:local`) — Code Property Graph vulnerability discovery.

### 2. Secret Scanning & Credential Hygiene (8 / 9 Live, 1 Credential-Gated)
13. **Gitleaks (`8.21.2`)** `[Live]` (`QUICK`, core) — High-speed regex & entropy secret scanner across code & commits.
14. **TruffleHog (`3.88.3`)** `[Live]` (`QUICK`, core) — Secret discovery across files & git commit history.
15. **Detect-Secrets** `[Live]` (`QUICK`, core) — Baseline-aware secret scanner.
16. **GitGuardian `ggshield`** `[Credential-Gated: GITGUARDIAN_API_KEY]` (`DEEP`, core) — Policy-driven commit & IaC secret scanning.
17. **Whispers** `[Live]` (`STANDARD`, core) — Hardcoded credentials in structured configs (YAML, JSON, XML, `.npmrc`, `.pypirc`).
18. **Kingfisher (`v2.22.0`)** `[Live]` (`STANDARD`, core) — High-throughput secret discovery & classification.
19. **Talisman (`v1.37.0`)** `[Live]` (`DEEP`, core) — Suspicious file & key pattern detection.
20. **SOPS / Plaintext Secret Validator** `[Live]` (`QUICK`, builtin) — Detects plaintext `.env`/secret files vs SOPS-encrypted secrets.
21. **Key-Entropy / PEM Checker** `[Live]` (`QUICK`, builtin) — Detects exposed private keys, weak key sizes, and high-entropy secrets.

### 3. SCA, SBOM & Dependency Verification (12 / 13 Live, 1 Credential-Gated)
22. **OSV-Scanner (`1.9.2`)** `[Live]` (`QUICK`, core) — Google OSV vulnerability scanner across lockfiles.
23. **Trivy (`0.77.0`)** `[Live]` (`QUICK`, core) — Filesystem CVE, misconfiguration, and dependency scanner.
24. **Syft (`1.57.2`)** `[Live]` (`QUICK`, core) — CycloneDX & SPDX SBOM generator.
25. **Grype (`0.122.1`)** `[Live]` (`STANDARD`, core) — High-speed CVE matching against SBOMs and repo trees.
26. **pip-audit (`2.7.3`)** `[Live]` (`QUICK`, core) — PyPA OSV vulnerability check for Python dependencies.
27. **npm audit (offline package/lock audit)** `[Live]` (`STANDARD`, core) — JS/TS `package-lock.json` dependency & advisory check.
28. **Yarn Audit (`1.22.22`)** `[Live]` (`DEEP`, core) — Workspace-aware Yarn dependency advisory check.
29. **Cargo-audit (`v0.23.0`)** `[Live]` (`STANDARD`, core) — RustSec advisory checks for `Cargo.lock`.
30. **Govulncheck (`v1.1.4`)** `[Live]` (`STANDARD`, core) — Call-graph reachability analysis for Go modules.
31. **Bundler-audit** `[Live]` (`STANDARD`, `securescan-lang:local`) — Ruby `Gemfile.lock` CVE verification.
32. **OWASP Dependency-Check (`12.1.0`)** `[Live]` (`DEEP`, `securescan-sast-heavy:local`) — NVD CPE matching for Java/Maven/Gradle/.NET/C++.
33. **OpenSSF Scorecard (`v5.7.0`)** `[Credential-Gated: GITHUB_AUTH_TOKEN]` (`DEEP`, core) — Branch protection, signed releases, pinned workflows, and maintainer posture.
34. **Sigstore Cosign + SLSA Verifier (`v3.1.6`)** `[Live]` (`STANDARD`, core) — Verifies OCI signatures, SLSA attestations, and `cosign` posture.

### 4. Malicious Package, License & Code Provenance (6 / 7 Live, 1 Credential-Gated)
35. **GuardDog (Datadog)** `[Live]` (`STANDARD`, core) — Detects malicious PyPI/npm package metadata, typosquatting, and unsafe install hooks.
36. **Socket.dev CLI** `[Credential-Gated: SOCKET_CLI_API_TOKEN]` (`DEEP`, core) — Supply-chain behavior risk analysis.
37. **ScanCode Toolkit (`33.0.0`)** `[Live]` (`DEEP`, `securescan-sast-heavy:local`) — License & copyright compliance scanning.
38. **License Policy Checker (`pip-licenses`)** `[Live]` (`STANDARD`, core) — Copyleft vs permissive OSS license policy enforcement.
39. **Dependency-Track / VEX Enricher** `[Live]` (`STANDARD`, enrichment) — Continuous CycloneDX VEX / exploitability state enrichment.
40. **BOMCTL (`v0.4.3`)** `[Live]` (`DEEP`, core) — Cross-format CycloneDX/SPDX SBOM inspection & conversion.
41. **Git BOM / OmniBOR** `[Live]` (`DEEP`, builtin) — Deterministic `gitoid:blob:sha256` artifact lineage graph across tracked repo files.

### 5. Containers, Kubernetes, IaC & GitOps (14 / 14 Live)
42. **Hadolint (`2.16.1`)** `[Live]` (`QUICK`, core) — Dockerfile AST & shellcheck security linter.
43. **Checkov (`3.2.355`)** `[Live]` (`STANDARD`, core) — Multi-cloud IaC policy scanner (Terraform, K8s, Helm, CloudFormation, Bicep).
44. **Kubescape (`4.0.21`)** `[Live]` (`STANDARD`, core) — NSA/CISA/MITRE Kubernetes manifest posture auditing.
45. **KubeLinter (`0.8.3`)** `[Live]` (`QUICK`, core) — Production readiness, rootless, and capability drop checks for K8s YAML.
46. **OPA Conftest (`0.71.1`)** `[Live]` (`QUICK`, core) — Rego policy-as-code validation via [`security.rego`](infrastructure/docker/rego/security.rego).
47. **tfsec (`v1.28.14`)** `[Live]` (`STANDARD`, core) — Terraform HCL static security scanner.
48. **Terrascan (`v1.19.9`)** `[Live]` (`STANDARD`, core) — Offline Rego compliance scanning across K8s and Dockerfiles.
49. **Checkmarx KICS (`v2.2.3`)** `[Live]` (`DEEP`, `securescan-iac-heavy:local`) — Query-driven IaC checks for Kubernetes, Terraform, Docker, Compose, and CI/CD.
50. **Dockle (`v0.4.15`)** `[Live]` (`DEEP`, `securescan-image:local`) — CIS Docker Benchmark image linter.
51. **Dive (`v0.13.1`)** `[Live]` (`DEEP`, `securescan-image:local`) — Container layer efficiency & accidental secret-layer inspection.
52. **Polaris (`v10.2.8`)** `[Live]` (`STANDARD`, core) — Kubernetes deployment security, network policy, and probe scoring.
53. **Pluto (`v5.24.7`)** `[Live]` (`QUICK`, core) — Deprecated Kubernetes API version detector.
54. **Kyverno CLI (`v1.20.0`)** `[Live]` (`DEEP`, `securescan-iac-heavy:local`) — Kubernetes ValidatingPolicy evaluation via [`kyverno-pss.yaml`](infrastructure/docker/rego/kyverno-pss.yaml).
55. **Falco Rules Linter (`falcoctl v0.14.3`)** `[Live]` (`DEEP`, `securescan-iac-heavy:local`) — Validates runtime Falco rule YAML syntax.

### 6. CI/CD Pipeline & Supply-Chain Hardening (6 / 7 Live, 1 Credential-Gated)
56. **Zizmor (`1.33.1`)** `[Live]` (`QUICK`, core) — GitHub Actions workflow injection, excessive token scope, and unpinned-action analyzer.
57. **Actionlint (`1.7.12`)** `[Live]` (`QUICK`, core) — GitHub Actions YAML & embedded shellcheck security validator.
58. **Harden-Runner Workflow Permissions Analyzer** `[Live]` (`QUICK`, builtin) — Detects missing `permissions:` blocks, egress hardening gaps, and unpinned third-party actions.
59. **Pinact (`v5.0.2`)** `[Live]` (`QUICK`, core) — Verifies/checks unpinned GitHub Actions `uses:` references.
60. **Checkmake (`v0.3.2`)** `[Live]` (`QUICK`, core) — Makefile hygiene & security lint.
61. **Pre-commit Security Posture** `[Live]` (`QUICK`, builtin) — Validates `.pre-commit-config.yaml` secret/SAST hook coverage.
62. **Scorecard CI Gate Evaluator** `[Credential-Gated: GITHUB_AUTH_TOKEN]` (`DEEP`, core) — Continuous CI posture enforcement.

### 7. Live Web, API Discovery & Active/Passive DAST (13 / 13 Live; active probes ownership-gated)
63. **ProjectDiscovery httpx (`1.13.1`)** `[Live]` (`QUICK`, core) — Live HTTP fingerprinting, technology detection, and header audit.
64. **ProjectDiscovery Nuclei (`3.11.1`)** `[Live]` (`STANDARD`, core) — 14,965 defensive misconfiguration, exposure, and SSL templates.
65. **ProjectDiscovery Katana (`1.9.0`)** `[Live]` (`STANDARD`, core) — Headless/JS-aware live endpoint & sensitive-route crawler.
66. **OWASP ZAP** `[Live, Verified-Target-Only]` (`DEEP`, `securescan-zap:local`) — Baseline spider & passive/active scanner (requires DNS TXT target ownership verification).
67. **Schemathesis** `[Live, Verified-Target-Only]` (`DEEP`, core) — OpenAPI/Swagger schema fuzzing (requires DNS TXT verification).
68. **Microsoft RESTler** `[Live, Verified-Target-Only]` (`DEEP`, `securescan-dast-heavy:local`) — Stateful OpenAPI REST fuzzer (requires DNS TXT verification).
69. **GraphQL-Cop** `[Live]` (`STANDARD`, core) — Safe read-only GraphQL introspection, batching limit, and authz inspection.
70. **Feroxbuster** `[Live, Verified-Target-Only]` (`DEEP`, `securescan-dast-heavy:local`) — Safe verified-owner content discovery (requires DNS TXT verification).
71. **Arjun** `[Live, Verified-Target-Only]` (`DEEP`, core) — Hidden parameter discovery (requires DNS TXT verification).
72. **CSP Evaluator** `[Live]` (`QUICK`, core) — Content-Security-Policy bypass, `unsafe-inline`, and directive weakness grading.
73. **CORSy Safe Origin Probe** `[Live]` (`QUICK`, core) — Pre-flight reflection, `null`-origin, and credentials misconfiguration check.
74. **Webanalyze (`v0.4.6`)** `[Live]` (`QUICK`, core) — Client/server framework & library fingerprinting.
75. **DNS / Subdomain Takeover Checker** `[Live, Verified-Target-Only]` (`STANDARD`, core) — Dangling CNAME / subdomain takeover check on verified domains.

### 8. TLS, Cryptography, DNS & Network Posture (7 / 7 Live)
76. **testssl.sh (`3.2`)** `[Live]` (`STANDARD`, core) — TLS 1.0–1.3 protocol, weak cipher, certificate chain, and OCSP verification.
77. **SSLyze** `[Live]` (`STANDARD`, core) — Fast TLS certificate, HSTS, and cipher-suite grading API.
78. **CheckDMARC** `[Live]` (`QUICK`, core) — SPF, DKIM, DMARC, DNSSEC, and MTA-STS domain verification.
79. **Cryptolyzer** `[Live]` (`DEEP`, core) — Cryptographic handshake & key-exchange hardness audit.
80. **CBOMkit** `[Live]` (`STANDARD`, builtin) — Cryptographic Bill of Materials asset inventory across repository code.
81. **Quantum-Safe PQC Scanner** `[Live]` (`STANDARD`, builtin) — Detects RSA-1024/SHA-1/MD5/RC4 primitives slated for post-quantum deprecation.
82. **Certificate Transparency Watcher (`crt.sh`)** `[Live]` (`STANDARD`, core) — Public CT log inspection for unexpected subdomains/certificates.

### 9. Cloud Posture (CSPM), Database Security & Privacy/DPDP (9 / 13 Live, 4 Credential-Gated)
83. **SQLFluff (`3.3.0`)** `[Live]` (`STANDARD`, core) — SQL lint & dialect verification across migration/query files.
84. **Prowler CSPM** `[Credential-Gated: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY]` (`DEEP`, `securescan-cloud:local`) — AWS/cloud CIS & DPDP posture auditing.
85. **ScoutSuite** `[Credential-Gated: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY]` (`DEEP`, `securescan-cloud:local`) — Multi-cloud IAM and storage exposure inspection.
86. **Steampipe (`v2.6.0`)** `[Credential-Gated: STEAMPIPE_CLOUD_TOKEN]` (`DEEP`, `securescan-cloud:local`) — SQL-queryable live cloud compliance benchmarks.
87. **Cartography** `[Credential-Gated: CARTOGRAPHY_NEO4J_URI]` (`DEEP`, `securescan-cloud:local`) — Cloud identity & Neo4j asset graph sync.
88. **Cinc Auditor (`InSpec` OSS)** `[Live]` (`DEEP`, `securescan-lang:local`) — Compliance-as-code profile verification (`controls/*.rb`).
89. **Microsoft Presidio** `[Live]` (`STANDARD`, `securescan-ai:local`) — NLP/NER PII & Indian-ID (Aadhaar, PAN, phone) detection across repo code & schemas for DPDP Act 2023.
90. **Playwright Headless DPDP Consent Auditor (`1.49.1`)** `[Live]` (`STANDARD`, `securescan-dast-browser:local`) — Real Chromium rendering checking pre-consent third-party trackers, cookies, and privacy notice visibility.
91. **OpenPII / Privacy-Aware Schema Classifier** `[Live]` (`QUICK`, builtin) — Column-level SQL/ORM schema PII classification mapped to DPDP Section 8(5) safeguards.
92. **PostgreSQL RLS & SSL Verifier (`pgAudit` / RLS static)** `[Live]` (`STANDARD`, builtin) — Verifies PostgreSQL Row-Level Security policies, SSL config, and least-privilege DB roles.
93. **MongoDB / Redis Hardening Auditor** `[Live]` (`STANDARD`, builtin) — Checks bind-address, TLS, `requirepass`, and dangerous command hardening in configs.
94. **OSQuery (`v5.24.1`)** `[Live]` (`DEEP`, `securescan-image:local`) — Container/OS configuration posture telemetry.
95. **Lynis** `[Live]` (`DEEP`, `securescan-image:local`) — Linux Dockerfile/host CIS hardening checks.

### 10. AI / LLM Security, Autonomous Remediation & Threat Intelligence (8 / 10 Live, 2 Credential-Gated)
96. **NVIDIA Garak** `[Credential-Gated: GARAK_TARGET_ENDPOINT]` (`DEEP`, `securescan-ai:local`) — LLM prompt-injection & jailbreak probe suite.
97. **Promptfoo Red-Team (`0.127.0`)** `[Live]` (`DEEP`, `securescan-ai:local`) — Evaluates `promptfooconfig*.yaml` and LLM config safety locally.
98. **Microsoft PyRIT** `[Credential-Gated: PYRIT_TARGET_ENDPOINT]` (`DEEP`, `securescan-ai:local`) — Multi-turn agentic attack orchestration against live AI endpoints.
99. **LLM Guard Static Prompt Audit** `[Live]` (`STANDARD`, builtin) — Detects unsanitized user-input concatenation into prompts, missing moderation/guardrails, and unsafe LLM tool bindings.
100. **ProtectAI ModelScan** `[Live]` (`STANDARD`, `securescan-ai:local`) — Scans ML model files (`.pkl`, `.pt`, `.h5`, `.safetensors`) for unsafe deserialization.
101. **Picklescan** `[Live]` (`QUICK`, core) — Fast unsafe-opcode scanner for Python ML checkpoints.
102. **AI-BOM / CycloneDX ML-BOM Generator** `[Live]` (`QUICK`, builtin) — Generates ML-BOM model/dataset/SDK inventory.
103. **Ruff Security Rules (`S` / `BLE` / `B`)** `[Live]` (`QUICK`, core) — Rust-backed Python static security lint.
104. **OpenVEX / DefectDojo Collector** `[Live]` (`STANDARD`, enrichment) — Generates canonical OpenVEX `v0.2.0` + CycloneDX VEX documents on `coverage_json`.
105. **EPSS + CISA KEV + MITRE ATT&CK Enricher** `[Live]` (`QUICK`, enrichment) — Annotates persisted findings with FIRST EPSS, CISA KEV flags, and MITRE ATT&CK / ATLAS tactics.

---

## Architecture Overview
- **Backend (`backend/app/`):** FastAPI, SQLAlchemy, Alembic, Pydantic v2. Specs: [`Architecture.md`](Architecture.md), [`EVIDENCE_SPECIFICATION.md`](EVIDENCE_SPECIFICATION.md), [`ATLAS_SPECIFICATION.md`](ATLAS_SPECIFICATION.md), [`AGENT_PERMISSION_MATRIX.md`](AGENT_PERMISSION_MATRIX.md), [`THREAT_MODEL.md`](THREAT_MODEL.md).
- **Frontend (`frontend/src/`):** React 18, TypeScript, Vite 6, TanStack Query, React Router 7.
- **CLI:** [`securescan.py`](securescan.py) / [`securescan.bat`](securescan.bat).

## Install and Run
```bash
git clone https://github.com/CyberFocus2410/SecureScan3.0.git
cd SecureScan3.0
python -m venv .venv
```
Install dependencies, build the core sandbox image (`securescan-012b-static:local`), and build the dedicated Wave 3/4 sidecar images:
```powershell
.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
cd frontend
npm ci
npm run build
cd ..
docker build -f infrastructure/docker/sandbox-tools.Dockerfile -t securescan-012b-static:local .
docker build -f infrastructure/docker/sandbox-wave1-2.Dockerfile -t securescan-012b-static:local .
.\scripts\build_sidecars.ps1
```
Run database migrations and start the API + UI:
```powershell
cd backend
..\.venv\Scripts\python.exe -m alembic upgrade head
cd ..
$env:EXECUTION_ENABLED = "true"
$env:DAST_ENABLED = "true"
$env:RUNTIME_DB_ENABLED = "true"
$env:SANDBOX_IMAGE = "securescan-012b-static:local"
.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8800
```
In a second terminal (`frontend/`):
```powershell
$env:VITE_API_PROXY_TARGET = "http://127.0.0.1:8800"
npm run dev -- --host 127.0.0.1 --port 3000
```

## Testing (Verified)
- **Full Backend Baseline (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `backend/tests/run_baseline_review.py tmp/baseline_review.json -q --tb=short -p no:cacheprovider -W default backend/tests`):** **`929 passed, 22 skipped` (controlled deferrals), `0 failed`, `0 warnings`**.
- **Wave 0–4 Live Docker & Parser Suites (`test_tool_framework.py`, `test_wave1_tools.py`, `test_wave2_tools.py`, `test_wave3_sidecars.py`, `test_wave4_integrations.py` with `EXECUTION_ENABLED=true DAST_ENABLED=true RUNTIME_DB_ENABLED=true`):** **`18 passed, 0 failed`** (`317.98s`).
- **Wave 5 `DEEP` End-to-End Combined Audit (`test_wave5_deep_e2e.py` against `fixtures/tool-matrix` + `https://securescan3.vercel.app`):** **`2 passed, 0 failed`** (`309.29s`), verifying `COMPLETED` / `PARTIAL` execution across core + sidecar static engines, built-in analyzers, Playwright DPDP, OpenVEX, EPSS/KEV/ATT&CK enrichers, 8-agent Swarm synthesis, and Release Gate generation.
- **Frontend (`frontend/`):** `npm test` (`PHASE026_FRONTEND_SECURITY_TESTS_PASSED`) + `npm run build` (`tsc && vite build`, `1669` modules transformed cleanly).
- **Tool Matrix Runtime Check (`catalog_status()` with Docker sandbox enabled):** `105` total (`95 LIVE`, `10 NOT_VERIFIED / CREDENTIALS_NOT_CONFIGURED`, `0 NOT_IMPLEMENTED`).

## Security & Compliance Disclaimer
Compliance outputs (`E22`, `E23`, [`policies/`](policies/)) provide **technical evidence mapping only** and are **not legal advice, audit attestation, or regulatory certification**. Statutory penalty maxima are never summed or presented as predicted fines. See [`SECURITY.md`](SECURITY.md) for vulnerability disclosure and [`docs/TOOL_LICENSES.md`](docs/TOOL_LICENSES.md) for third-party tool licenses.

## License
Apache License 2.0 — see [`LICENSE`](LICENSE).
