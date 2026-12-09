# SecureScan 3.0

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## What SecureScan 3.0 Is
SecureScan 3.0 is a multi-tenant software security, live-web assessment, architecture intelligence, India DPDP Act 2023 readiness, financial risk modeling, and release-gating platform. It combines a FastAPI/SQLAlchemy/Alembic backend (`backend/`), a React/Vite TypeScript frontend (`frontend/`), signed compliance policy packs (`policies/`), a Docker-sandboxed multi-tool runner (`infrastructure/docker/sandbox-tools.Dockerfile`), and a fail-closed evidence engine (`AGENTS.md`).

## Honest Status Summary (Verified Truth)
- **Pre-release (`3.0.0-rc1`):** SecureScan 3.0 has **not** been independently penetration-tested and is **not production-ready** for untrusted public multi-tenant hosting without external security sign-off.
- **Default Fail-Closed Policy:** In default config (`EXECUTION_ENABLED=False`, `DAST_ENABLED=False`), static and dynamic execution stays disabled until opted in with a verified sandbox (`securescan-012b-static:local`).
- **Live Sandbox Mode (`EXECUTION_ENABLED=true`, `DAST_ENABLED=true`, Docker `securescan-012b-static:local`):**
  - **22 real pinned CLI security binaries** are installed inside `securescan-012b-static:local` (**21 wired live** in `audit_worker.py` + `conftest` ready for policy packs), running concurrently via `ThreadPoolExecutor` with **zero synthetic fallbacks** when Docker sandbox is healthy.
  - **Code + Live Website Combined Audits (`BOTH`, `WEBSITE`, `REPO`)** execute static scanners on GitHub/ZIP/folder repos alongside passive DAST (`DastPipeline`, `httpx`, `nuclei`, `katana`, `testssl.sh`) on SSRF-safe public websites.
  - **Real-Time Repo + Live Website DPDP Act 2023 Readiness** (`DpdpReadinessEngine` + `LiveSiteDpdpAuditor`) evaluates all **18 DPDP controls** alongside **32 Security Controls**.
  - **8-Agent Swarm Synthesis** (`platform_synthesis.py`), **Fix Pack with real deterministic auto-patches (zero fake diffs)** (`fix_pack.py`), **Atlas graph**, **FAIR-bounded Risk Scenarios**, **SARIF 2.1.0**, **CycloneDX 1.6 / SPDX 2.3 SBOMs**, and **Markdown/PDF/JSON exports** all run against real per-scan evidence.

---

## 1. Tools Present & Running Properly

### A. Real Pinned CLI Binaries in `securescan-012b-static:local`
Built from [`infrastructure/docker/sandbox-tools.Dockerfile`](infrastructure/docker/sandbox-tools.Dockerfile). Static repo engines run strictly with `--network=none --read-only --user=1000:1000`; live-lookup/DAST tools run with explicit SSRF validation (`assert_safe_target_url`) and `allow_network=True`:

| # | Engine | Version | Domain | Adapter / Status |
|---|---|---|---|---|
| 1 | **Gitleaks** | `8.21.2` | Secrets & History | [`gitleaks.py`](backend/app/scanners/gitleaks.py) — **Running Live** (`--network=none`) |
| 2 | **TruffleHog** | `3.88.3` | Verified Credentials | [`trufflehog.py`](backend/app/scanners/trufflehog.py) — **Running Live** (`--network=none`) |
| 3 | **Semgrep** | `1.102.0` | Multi-Language SAST | [`semgrep.py`](backend/app/scanners/semgrep.py) — **Running Live** (`--network=none`) |
| 4 | **Bandit** | `1.8.0` | Python AST SAST | [`bandit.py`](backend/app/scanners/bandit.py) — **Running Live** (`--network=none`) |
| 5 | **OSV-Scanner** | `1.9.2` | Open-Source CVEs (OSV) | [`osv.py`](backend/app/scanners/osv.py) — **Running Live** (`allow_network=True`) |
| 6 | **Trivy** | `0.77.0` | Vuln + IaC Misconfig | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (`allow_network=True`) |
| 7 | **Syft** | `1.57.2` | CycloneDX SBOM Generation | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (`--network=none`) |
| 8 | **Grype** | `0.122.1` | Dependency Vulnerability Match | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (`allow_network=True`) |
| 9 | **Hadolint** | `2.16.1` | Dockerfile Security Linter | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (when Dockerfiles exist) |
| 10 | **Zizmor** | `1.33.1` | GitHub Actions Security | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (when `.github/workflows/` exists) |
| 11 | **Actionlint** | `1.7.12` | GitHub Workflows Syntax/Shell | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (when `.github/workflows/` exists) |
| 12 | **Checkov** | `3.2.355` | Terraform/K8s/IaC Policy | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (when IaC/K8s/Dockerfiles exist) |
| 13 | **Kubescape** | `4.0.21` | Kubernetes Posture & RBAC | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (when K8s manifests exist) |
| 14 | **KubeLinter** | `0.8.3` | Kubernetes Manifest Linter | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (when K8s manifests exist) |
| 15 | **Gosec** | `2.30.0` | Go AST Security Scanner | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (when `*.go` files exist) |
| 16 | **pip-audit** | `2.7.3` | Python `requirements*.txt` CVEs | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (`allow_network=True`, Python repos) |
| 17 | **SQLFluff** | `3.3.0` | SQL Lint & Query Safety | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (when `*.sql` files exist) |
| 18 | **ProjectDiscovery httpx** | `1.13.1` | Live HTTP/Header/Tech Probe | [`httpx_probe.py`](backend/app/scanners/httpx_probe.py) — **Running Live** (`allow_network=True`) |
| 19 | **ProjectDiscovery Nuclei** | `3.11.1` (`14,965` templates `v10.5.4`) | Live Web/TLS/Exposure Templates | [`nuclei.py`](backend/app/scanners/nuclei.py) — **Running Live** (`allow_network=True`) |
| 20 | **ProjectDiscovery Katana** | `1.9.0` | Live JS/SPA Endpoint Crawler | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (`allow_network=True`) |
| 21 | **testssl.sh** | `3.2` | Live TLS/Cipher/Cert Auditor | [`extended_tools.py`](backend/app/scanners/extended_tools.py) — **Running Live** (`allow_network=True`, HTTPS targets) |

### B. Platform Subsystems Running Live on Every Audit
- **Built-in Domain Analyzers:** `custom`, `builtin_iac_config` (IaC/YAML/cloud), `db_static` (ORM/SQL/RLS/N+1 checks), `api_security` (BOLA/IDOR, pagination limits, OpenAPI discovery), `ai_security` (OWASP LLM Top 10 static checks).
- **Live Website Passive DAST (`backend/app/dast/`):** Scoped crawler, TLS inspector, HTTP security headers/cookies/CORS analyzer, and frontend JS/SPA bundle analyzer (`DastPipeline`).
- **Security Controls (`32`) & India DPDP Act 2023 Readiness (`18`):** Evaluates repo PII patterns, third-party SDK processors, consent/retention code (`DpdpReadinessEngine`), **and live-website HTTP signals** (`LiveSiteDpdpAuditor`: HTTPS/HSTS, privacy notice content vs SPA fallback filtering, cookie consent & flags, third-party tracker domains, Grievance/DPO disclosures).
- **Multi-Agent Swarm Synthesis (`backend/app/workers/platform_synthesis.py`):** Executes 8 specialist task records (`A01-atlas`, `A05-evidence`, `A07-sast-triage`, `A09-dast-verifier`, `A13-dpdp-compliance`, `A15-risk`, `A17-resolve`, `A21-gateway`) grounded in `SecurityPlaybookRegistry` and delimited untrusted inputs.
- **Fix Pack & Multi-Format Exports (`backend/app/services/fix_pack.py`, `backend/app/reporting/`):** Priority-sorted (`P0` → `P3`) Remediation Fix Packs with real deterministic auto-patches (`hashlib.md5`/`sha1`, `yaml.load`, `pickle.loads`, `DEBUG=True`, `verify=False`, `0.0.0.0/0`) and honest manual guidance (no fabricated diffs), plus SARIF 2.1.0, CycloneDX 1.6, SPDX 2.3, Markdown, PDF, and JSON.
- **Multi-Provider Auth & Tenant RBAC:** Google, GitHub, Enterprise OIDC, Keycloak, HTTP-only cookie sessions with CSRF/Origin checks, 18 Alembic migrations verified on SQLite & PostgreSQL 16.

---

## 2. Tools Conditional, Partial, or Planned for Later

- **`Conftest` (`0.71.1`):** Binary is installed and verified inside `securescan-012b-static:local`, awaiting a custom OPA/Rego policy pack adapter (`policies/*.rego`) before emitting findings.
- **Active DAST Exploitation Probes (`BackendExposureTester`):** Only executes after **DNS TXT target ownership verification** passes (`targets.py`); unverified public targets run passive DAST (`DastPipeline`, `httpx`, `nuclei`, `katana`, `testssl.sh`) + live DPDP inspection without intrusive active probes.
- **External Swarm LLM Calls (`SWARM_LLM_PROVIDER`):** Defaults to `deterministic_playbook` mode unless an OpenAI-compatible or Ollama base URL and API key are configured in `.env`.
- **Runtime Database Assurance (`E16`, `database_runtime.py`):** Implemented and capability-gated behind `RUNTIME_DB_ENABLED=true`, requiring target database connection credentials at scan time.
- **Live GitHub PR Writes (`LIVE_GITHUB_WRITES_ENABLED`):** Disabled by default (`False`); remediation proposals are generated locally for human approval before any remote write.
- **Multi-GB / Separate-Container Engines (Planned Later):** Heavy language/runtime ecosystems (`CodeQL`, `SpotBugs/FindSecBugs`, `Brakeman`, `Psalm`, full `OWASP ZAP` daemon, `Prowler`, `Garak`, `Microsoft Presidio`, `Playwright` headless consent auditor) are planned as optional dedicated Docker Compose worker profiles to keep the core sandbox fast.
- **Unavailable Registry Placeholders (`engine-registry/registry.json`):** `E02`–`E05` (Code Quality, Build Intelligence, Runtime Intelligence, Functional Testing) and `E17`–`E21` (Load/Capacity, Frontend Perf, Accessibility, Resilience, External Services) have no live external runner yet.
- **Legal / Compliance Citations (`policies/manifest.json`):** Only DPDP Act 2023 commencement (`G.S.R. 843(E)` & `G.S.R. 846(E)`, notified 2025-11-13) and CERT-In Directions (`No. 20(3)/2022-CERT-In`) have verified statutory sources. Other frameworks (`OWASP-ASVS`, `GDPR`, `CCPA-CPRA`, `HIPAA`, `PCI-DSS`, `SOC2`, `ISO-27001`, `NIST-800-53`, `OWASP-LLM`, `MITRE-ATLAS`) remain marked `unverified - legal review required`.

---

## 3. Capability Table (`engine-registry/registry.json` vs Actual Runtime)
| Engine ID | Name | Registry State | Actual Local Runtime Status |
|---|---|---|---|
| `E01` | Repository Intelligence | `fixture_only` | **Running** via Atlas AST/graph indexer (`platform_synthesis.py`) |
| `E02`–`E05` | Code Quality, Build, Runtime, Functional | `unavailable` | **Planned / Not running** |
| `E06` | Static Security | `verified` | **Running Live** (`Semgrep 1.102.0`, `Bandit 1.8.0`, `Gosec 2.30.0`, `SQLFluff 3.3.0`, `custom`) |
| `E07` | Dynamic Security | `unavailable` | **Running Live (Passive)** (`DastPipeline`, `httpx 1.13.1`, `Nuclei 3.11.1`, `Katana 1.9.0`; active probes require DNS TXT verification) |
| `E08` | Auth & Authorization | `fixture_only` | **Running** (`api_security` + RBAC runtime guards) |
| `E09` | API Assurance | `unavailable` | **Running (Static + Live Crawl)** (`api_security`, `httpx`, `Katana`) |
| `E10` | Credentials | `verified` | **Running Live** (`Gitleaks 8.21.2`, `TruffleHog 3.88.3`) |
| `E11` | Supply Chain & SBOM | `verified` | **Running Live** (`OSV-Scanner 1.9.2`, `Trivy 0.77.0`, `Syft 1.57.2`, `Grype 0.122.1`, `pip-audit 2.7.3`) |
| `E12` | Container, CI/CD & IaC | `verified` | **Running Live** (`Hadolint 2.16.1`, `Checkov 3.2.355`, `Kubescape 4.0.21`, `KubeLinter 0.8.3`, `Zizmor 1.33.1`, `Actionlint 1.7.12`, `builtin_iac_config`) |
| `E13` | Cloud Security | `unavailable` | **Planned** (`Prowler` / cloud posture sidecar) |
| `E14` | Domain & Transport | `unavailable` | **Running Live** (`testssl.sh 3.2` + `TlsScanner` + `Nuclei SSL`) |
| `E15` | AI Security | `verified` | **Running** (`ai_security` + 8-agent `Swarm` playbook triage; optional live LLM via `SWARM_LLM_PROVIDER`) |
| `E16` | Database Assurance | `unavailable` | **Static live (`db_static` + `SQLFluff`)**; runtime DB gated on `RUNTIME_DB_ENABLED` + target creds |
| `E17`–`E21` | Performance, Accessibility, Resilience | `unavailable` | **Planned / Not running** |
| `E22` | DPDP & Privacy | `fixture_only` | **Running Live** (`DpdpReadinessEngine` repo scan + `LiveSiteDpdpAuditor` across 18 controls) |
| `E23` | Global Compliance | `fixture_only` | **Static policy mapping** (`unverified - legal review required`) |
| `E24` | Financial & Operational Risk | `unavailable` | **Synthesized** FAIR-inspired bounded estimate (`RiskScenarioModel`) |

---

## 4. Roadmap: Top 105 Defensive Cybersecurity Tools (Towards an Autonomous DevSecOps Competitor)

Status tags: **`[Live]`** = installed & wired in SecureScan 3.0 today · **`[Installed]`** = binary in sandbox container awaiting adapter · **`[Planned]`** = roadmap target for future phases.

### 1. SAST & Deep Dataflow / Taint Analysis (1–12)
1. **Semgrep CLI (`1.102.0`)** `[Live]` — Multi-language pattern & intra-file taint SAST.
2. **Bandit (`1.8.0`)** `[Live]` — Python AST security analyzer.
3. **Gosec (`2.30.0`)** `[Live]` — Go AST vulnerability scanner.
4. **CodeQL (GitHub CLI)** `[Planned]` — Whole-program inter-procedural taint tracking across Python, JS/TS, Go, Java, C#, C/C++.
5. **Bearer CLI** `[Planned]` — Privacy & DPDP-focused SAST mapping PII data flows from source to storage/egress sinks.
6. **ESLint Security (`eslint-plugin-security`, `no-unsanitized`)** `[Planned]` — DOM XSS, prototype pollution, and Node.js sink checks for React/TS.
7. **Brakeman** `[Planned]` — Ruby on Rails static security scanner.
8. **SpotBugs + FindSecBugs** `[Planned]` — Java / Kotlin / Scala JVM bytecode security scanner.
9. **Psalm Taint Analysis** `[Planned]` — Static type & taint verification for PHP applications.
10. **Flawfinder / Cppcheck** `[Planned]` — C/C++ memory safety & buffer-overflow SAST.
11. **MobSF (Static Engine)** `[Planned]` — Android APK/AAB and iOS IPA mobile security & manifest analyzer.
12. **Joern (Code Property Graph)** `[Planned]` — Graph-based CPG vulnerability discovery for autonomous AI agent queries.

### 2. Secret Scanning & Credential Hygiene (13–21)
13. **Gitleaks (`8.21.2`)** `[Live]` — High-speed regex & entropy secret scanner across code & commits.
14. **TruffleHog (`3.88.3`)** `[Live]` — Secret discovery across files & git commit history.
15. **Detect-Secrets (Yelp)** `[Planned]` — Baseline-aware secret prevention for CI gates.
16. **GitGuardian ggshield (OSS mode)** `[Planned]` — Policy-driven commit & IaC secret scanning.
17. **Whispers** `[Planned]` — Hardcoded credentials in structured configs (YAML, JSON, XML, `.npmrc`, `.pypirc`).
18. **Kingfisher** `[Planned]` — High-throughput secret validation & blast-radius classification.
19. **Talisman (ThoughtWorks)** `[Planned]` — Pre-push hook & suspicious file/key detection.
20. **SOPS / Sealed Secrets Validator** `[Planned]` — Verifies encrypted-at-rest secret files rather than plaintext `.env`.
21. **SSHAudit / Key-Entropy Checker** `[Planned]` — Detects weak SSH host/client keys and exposed PEM blocks.

### 3. SCA, SBOM, License & Supply Chain Integrity (22–34)
22. **OSV-Scanner (`1.9.2`)** `[Live]` — Google OSV vulnerability scanner across lockfiles.
23. **Trivy (`0.77.0`)** `[Live]` — Filesystem CVE, misconfiguration, and dependency scanner.
24. **Syft (`1.57.2`)** `[Live]` — CycloneDX & SPDX SBOM generator.
25. **Grype (`0.122.1`)** `[Live]` — High-speed CVE matching against SBOMs and repo trees.
26. **pip-audit (`2.7.3`)** `[Live]` — PyPA OSV vulnerability check for Python dependencies.
27. **npm audit / pnpm audit** `[Planned]` — Native JS/TS workspace advisory verification.
28. **Yarn Audit / Better-NPM-Audit** `[Planned]` — Workspace-aware JS dependency gating.
29. **Cargo-audit** `[Planned]` — RustSec advisory checks for `Cargo.lock`.
30. **Govulncheck** `[Planned]` — Call-graph reachability analysis for Go modules (filters unreachable CVEs).
31. **Bundler-audit** `[Planned]` — Ruby `Gemfile.lock` CVE verification.
32. **OWASP Dependency-Check** `[Planned]` — NVD CPE matching for Java/Maven/Gradle/.NET/C++.
33. **OpenSSF Scorecard** `[Planned]` — Checks branch protection, signed releases, pinned workflows, and maintainer posture.
34. **Sigstore Cosign + SLSA Verifier** `[Planned]` — Verifies OCI image signatures & SLSA build provenance attestations.

### 4. Malicious Package, License & Code Provenance (35–41)
35. **GuardDog (Datadog)** `[Planned]` — Detects malicious PyPI/npm packages, typosquatting, and `setup.py`/postinstall execution.
36. **Socket.dev CLI** `[Planned]` — Supply-chain behavior risk analysis (network/filesystem access in transitive deps).
37. **ScanCode Toolkit** `[Planned]` — Deep license & copyright compliance scanning.
38. **Licensee / FOSSA CLI** `[Planned]` — Copyleft vs permissive OSS license policy enforcement.
39. **Dependency-Track (OWASP)** `[Planned]` — Continuous VEX (Vulnerability Exploitability eXchange) & SBOM lifecycle tracking.
40. **BOMCTL / Protobom** `[Planned]` — Cross-format CycloneDX/SPDX SBOM diffing and merging.
41. **Git BOM / OmniBOR** `[Planned]` — Artifact dependency tree traceability for every compiled binary.

### 5. Containers, Kubernetes, IaC & GitOps (42–55)
42. **Hadolint (`2.16.1`)** `[Live]` — Dockerfile AST & shellcheck security linter.
43. **Checkov (`3.2.355`)** `[Live]` — Multi-cloud IaC policy scanner (Terraform, K8s, Helm, CloudFormation, Bicep).
44. **Kubescape (`4.0.21`)** `[Live]` — NSA/CISA/MITRE Kubernetes cluster & manifest posture auditing.
45. **KubeLinter (`0.8.3`)** `[Live]` — Production readiness, rootless, and capability drop checks for K8s YAML.
46. **OPA Conftest (`0.71.1`)** `[Installed]` — Rego policy-as-code validation across JSON/YAML/HCL.
47. **tfsec** `[Planned]` — Terraform HCL static security scanner with AWS/GCP/Azure graph checks.
48. **Terrascan (Tenable)** `[Planned]` — Rego-based compliance scanning across Terraform, K8s, and Docker.
49. **KICS (Checkmarx)** `[Planned]` — Query-driven IaC checks for Ansible, Serverless, Terraform, and OpenAPI.
50. **Dockle** `[Planned]` — CIS Docker Benchmark image linter.
51. **Dive** `[Planned]` — Container layer efficiency & accidental secret-layer inspection.
52. **Polaris (Fairwinds)** `[Planned]` — Kubernetes deployment security, network policy, and probe scoring.
53. **Pluto (Fairwinds)** `[Planned]` — Deprecated Kubernetes API version detector.
54. **Kyverno CLI** `[Planned]` — Dry-run Kubernetes admission policy testing in CI.
55. **Falco Rules Linter** `[Planned]` — Validates runtime eBPF anomaly detection rule syntax.

### 6. CI/CD Pipeline & Supply-Chain Hardening (56–62)
56. **Zizmor (`1.33.1`)** `[Live]` — GitHub Actions workflow injection, excessive token scope, and unpinned-action analyzer.
57. **Actionlint (`1.7.12`)** `[Live]` — GitHub Actions YAML & embedded shellcheck security validator.
58. **StepSecurity Harden-Runner Analyzer** `[Planned]` — Egress telemetry & least-privilege `permissions:` recommendation for workflows.
59. **Pinact** `[Planned]` — Automatically pins GitHub Actions `uses:` tags to immutable 40-char commit SHAs.
60. **Checkmake** `[Planned]` — Makefile security & shell injection hygiene checks.
61. **Pre-commit Security Framework** `[Planned]` — Automated local commit gate orchestration.
62. **Scorecard Action Gate** `[Planned]` — Continuous CI posture enforcement across PRs.

### 7. Live Web, API Discovery & Active/Passive DAST (63–75)
63. **ProjectDiscovery httpx (`1.13.1`)** `[Live]` — Live HTTP fingerprinting, technology detection, and header audit.
64. **ProjectDiscovery Nuclei (`3.11.1`)** `[Live]` — 14,965 defensive misconfiguration, exposure, and SSL templates.
65. **ProjectDiscovery Katana (`1.9.0`)** `[Live]` — Headless/JS-aware live endpoint & sensitive-route crawler.
66. **OWASP ZAP (Automation Framework Daemon)** `[Planned]` — Full headless AJAX spider & authenticated DAST session replay.
67. **Schemathesis** `[Planned]` — Property-based OpenAPI/Swagger & GraphQL fuzzing (500s, schema bypasses, BOLA probes).
68. **Restler (Microsoft)** `[Planned]` — Stateful REST API fuzzer driven by producer-consumer OpenAPI dependencies.
69. **GraphQL-Cop / InQL** `[Planned]` — Safe read-only GraphQL introspection, batching limit, and authz inspection.
70. **Feroxbuster (Defensive Safe Mode)** `[Planned]` — Verified-owner admin/backup path exposure check.
71. **Arjun (Safe Mode)** `[Planned]` — Hidden query/JSON parameter discovery on verified targets.
72. **CSP Evaluator (Google)** `[Planned]` — Deep Content-Security-Policy bypass & `unsafe-inline` grading.
73. **CORSy (Safe Origin Probe)** `[Planned]` — Pre-flight reflection, `null`-origin, and credentials misconfiguration check.
74. **Wappalyzer Engine** `[Planned]` — Client/server framework & outdated frontend library fingerprinting.
75. **Subjack / DNS Takeover Checker** `[Planned]` — Dangling CNAME / subdomain takeover verification on verified domains.

### 8. TLS, Cryptography, DNS & Network Posture (76–82)
76. **testssl.sh (`3.2`)** `[Live]` — TLS 1.0–1.3 protocol, weak cipher, certificate chain, and OCSP verification.
77. **SSLyze** `[Planned]` — Python fast TLS certificate, HSTS, and cipher-suite grading API.
78. **DNSRecon / CheckDMARC** `[Planned]` — SPF, DKIM, DMARC, DNSSEC, and CAA record verification for target domains.
79. **Cryptolyzer** `[Planned]` — Cryptographic handshake & key-exchange hardness audit.
80. **CBOMkit (IBM)** `[Planned]` — Cryptographic Bill of Materials & post-quantum (PQC) readiness discovery in source code.
81. **Quantum-Safe Scanner** `[Planned]` — Detects RSA-1024/SHA-1/RC4 primitives slated for deprecation.
82. **BGP / ASN & Certificate Transparency Watcher (crt.sh)** `[Planned]` — Alerts on unexpected certificates issued for verified org domains.

### 9. Cloud Posture (CSPM), Database Security & Privacy/DPDP (83–95)
83. **SQLFluff (`3.3.0`)** `[Live]` — SQL lint & dialect verification across migration/query files.
84. **Prowler** `[Planned]` — Deep AWS, GCP, Azure & M365 CIS/DPDP cloud posture auditing.
85. **ScoutSuite** `[Planned]` — Multi-cloud IAM, storage bucket, and VPC exposure visualization.
86. **Steampipe + Powerpipe** `[Planned]` — SQL-queryable live cloud & SaaS compliance benchmarks.
87. **CloudMapper / Cartography** `[Planned]` — Cloud identity & network blast-radius asset graph.
88. **InSpec (Chef)** `[Planned]` — OS/container/cloud compliance-as-code profile verification.
89. **Microsoft Presidio** `[Planned]` — Context-aware NLP/NER PII & Indian-ID (Aadhaar, PAN, phone) detection across logs, code, and payloads for DPDP Act 2023.
90. **Playwright Headless Consent & Cookie Auditor** `[Planned]` — Real Chromium rendering verifying zero non-essential trackers/cookies fire before consent and withdrawal parity.
91. **OpenPII / Privacy-Aware Data Classifier** `[Planned]` — Column-level database schema PII classification mapped to DPDP Section 8(5) safeguards.
92. **pgAudit / PostgreSQL RLS Verifier** `[Planned]` — Verifies Row-Level Security policies, SSL connections (`pg_stat_ssl`), and least-privilege DB roles.
93. **MongoDB / Redis Hardening Auditor** `[Planned]` — Checks auth, TLS, bind-address, and disabled dangerous commands.
94. **OSQuery** `[Planned]` — Cross-platform host & container process/socket posture telemetry.
95. **Lynis** `[Planned]` — Linux container/VM CIS hardening audit.

### 10. AI / LLM Security, Autonomous Remediation & Threat Intelligence (96–105)
96. **NVIDIA Garak** `[Planned]` — LLM vulnerability scanner testing prompt injection, jailbreaks, and sensitive-data leakage.
97. **Promptfoo Red-Team** `[Planned]` — Automated adversarial RAG, system-prompt extraction, and tool-abuse evaluation.
98. **PyRIT (Microsoft AI Red Team)** `[Planned]` — Multi-turn agentic attack orchestration against AI endpoints.
99. **LLM Guard / NeMo Guardrails** `[Planned]` — Runtime input/output PII redaction & prompt-injection firewalling.
100. **ModelScan (Protect AI)** `[Planned]` — Scans ML model files (`.pkl`, `.pt`, `.h5`, `.safetensors`) for arbitrary code execution / pickle deserialization exploits.
101. **Picklescan** `[Planned]` — Fast unsafe-opcode scanner for Python ML checkpoints.
102. **AI-BOM / CycloneDX ML-BOM Generator** `[Planned]` — Model weights, dataset lineage, and license transparency for AI governance.
103. **Ruff Security Rules (`S` / `BLE` / `B`)** `[Planned]` — Ultra-fast Rust-backed Python static security & code-quality enforcement.
104. **DefectDojo / OpenVEX Collector** `[Planned]` — Cross-scanner deduplication, SLA enforcement, and continuous false-positive suppression memory.
105. **MITRE ATT&CK / ATLAS + EPSS + CISA KEV Enricher** `[Planned]` — Real-time exploit prediction scoring (EPSS) and CISA Known Exploited Vulnerabilities prioritization on top of CVEs.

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
Install dependencies & build the Docker sandbox image (`securescan-012b-static:local`) with all 22 real tools:
```powershell
.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
cd frontend
npm ci
npm run build
cd ..
docker build -f infrastructure/docker/sandbox-tools.Dockerfile -t securescan-012b-static:local .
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
- **Extended Tools & Core Regression Suites (`backend/tests/run_baseline_review.py`):** `58 passed, 0 failed, 0 errors` covering `test_extended_tools.py`, `test_strix_adapters.py`, `test_baseline_integrity.py`, `test_live_dpdp_and_combined_audit.py`, `test_at08_scanner_crash.py`, `test_evidence_engine.py`, and `test_universal_evidence.py`.
- **Full Baseline Check (`python scripts/gate_check.py baseline`):** Previously verified at `898 passed`, `22 skipped` (controlled deferrals), `0 failed`, `0 warnings` prior to the latest sandbox tool additions.
- **Frontend (`frontend/`):** `npm run build` (`tsc && vite build` clean, `1669` modules transformed).
- **Live Sandbox Verification:** All 22 binaries verified present in `securescan-012b-static:local`, with live Docker runs verified `COMPLETED` for `Gitleaks`, `TruffleHog`, `Semgrep`, `Bandit`, `OSV-Scanner`, `Syft`, `Hadolint`, `Zizmor`, `Actionlint`, `pip-audit`, `httpx`, `Nuclei`, `Katana`, and `testssl.sh`.

## Security & Compliance Disclaimer
Compliance outputs (`E22`, `E23`, [`policies/`](policies/)) provide **technical evidence mapping only** and are **not legal advice, audit attestation, or regulatory certification**. Statutory penalty maxima are never summed or presented as predicted fines. See [`SECURITY.md`](SECURITY.md) for vulnerability disclosure and [`docs/TOOL_LICENSES.md`](docs/TOOL_LICENSES.md) for third-party tool licenses.

## License
Apache License 2.0 — see [`LICENSE`](LICENSE).
