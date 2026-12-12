# WP-02 Authoritative 105-Tool Capability Inventory

**Generated from:** `docs/WP02_TOOL_CAPABILITY_MATRIX.json` (live local Docker images + `EXECUTION_ENABLED=true` + `SCANNER_NETWORK_POLICY_MODE=deny`)  
**Branch:** `wo/wp02-capability-completeness`

## 1. Reconciled Counts (Replacing Prior Inflated 95-LIVE Claim)

| Capability State | Count | Explanation |
|---|---:|---|
| `VERIFIED` | 7 | Operational offline tools verified against WP-02 positive/negative benchmarks |
| `OPERATIONAL` | 59 | Operational offline/builtin/enrichment tools with verified binaries/parsers |
| `BLOCKED` | 13 | Network-dependent scanners denied under `SCANNER_NETWORK_POLICY_MODE=deny` (require verified internal egress proxy) |
| `CREDENTIALS_REQUIRED` | 10 | Credential-gated Cloud/GitHub/AI connectors failing closed without env credentials |
| `CONFIGURATION_REQUIRED` | 8 | `codeql` (missing `CODEQL_QUERY_PACK_PATH`) and `dependency-check` (missing offline `nvd_dc` snapshot) |
| `READINESS_ONLY` | 8 | `joern` (CPG generation only; query rules pending; refuses to emit findings) |
| `NOT_IMPLEMENTED` | 0 | All 105 roadmap entries have registered adapters |
| **Total** | **105** | Legacy honest `LIVE` = **66** (`VERIFIED + OPERATIONAL`), `NOT_VERIFIED` = **39** |

## 2. Complete 105-Tool Authoritative Matrix

| # | Tool ID | Display Name | Engine | Version | Mode | Backend | Network | Capability State | Verification | Reason |
|---:|---|---|---|---|---|---|---|---|---|---|
| 1 | `semgrep` | Semgrep CLI | `E06` | `core-managed` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `semgrep` in Docker sandbox. |
| 2 | `bandit` | Bandit | `E06` | `core-managed` | `static` | `docker_sandbox` | `none` | `VERIFIED` | `VERIFIED` | Operational binary `bandit` in Docker sandbox. |
| 3 | `gosec` | Gosec | `E06` | `2.30.0` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `gosec` in Docker sandbox. |
| 4 | `codeql` | CodeQL CLI | `E06` | `2.27.6` | `static` | `docker_sidecar` | `none` | `CONFIGURATION_REQUIRED` | `FIXTURE_VERIFIED` | MISSING_QUERY_PACK (set CODEQL_QUERY_PACK_PATH to a verified local query pack) |
| 5 | `bearer` | Bearer CLI | `E22` | `2.1.3` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `bearer` in Docker sandbox. |
| 6 | `eslint-security` | ESLint Security | `E06` | `8.57.1` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `eslint` in Docker sandbox. |
| 7 | `brakeman` | Brakeman | `E06` | `7.0.0` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `brakeman` in sidecar `securescan-lang:local`. |
| 8 | `spotbugs` | SpotBugs + FindSecBugs | `E06` | `4.10.5` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `spotbugs` in sidecar `securescan-sast-heavy:local`. |
| 9 | `psalm` | Psalm Taint Analysis | `E06` | `7.35.0` | `static` | `docker_sidecar` | `none` | `VERIFIED` | `VERIFIED` | Operational binary `psalm` in sidecar `securescan-lang:local`. |
| 10 | `cppcheck` | Cppcheck / Flawfinder | `E06` | `2.10` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `cppcheck` in Docker sandbox. |
| 11 | `mobsf` | MobSF Static Engine | `E06` | `0.4.4` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `mobsfscan` in sidecar `securescan-mobile:local`. |
| 12 | `joern` | Joern CPG | `E06` | `4.0.706` | `static` | `docker_sidecar` | `none` | `READINESS_ONLY` | `UNVERIFIED` | Adapter performs readiness/probe only without structured finding parser; cannot be classified OPERATIONAL (READINESS_ONLY). |
| 13 | `gitleaks` | Gitleaks | `E10` | `core-managed` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `gitleaks` in Docker sandbox. |
| 14 | `trufflehog` | TruffleHog | `E10` | `core-managed` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `trufflehog` in Docker sandbox. |
| 15 | `detect-secrets` | Detect-Secrets | `E10` | `1.5.0` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `detect-secrets` in Docker sandbox. |
| 16 | `ggshield` | GitGuardian ggshield | `E10` | `1.34.0` | `credentialed` | `docker_sandbox` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (GITGUARDIAN_API_KEY) |
| 17 | `whispers` | Whispers | `E10` | `2.2.0` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `whispers` in Docker sandbox. |
| 18 | `kingfisher` | Kingfisher | `E10` | `2.22.0` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `kingfisher` in Docker sandbox. |
| 19 | `talisman` | Talisman | `E10` | `1.37.0` | `static` | `docker_sandbox` | `none` | `VERIFIED` | `VERIFIED` | Operational binary `talisman` in Docker sandbox. |
| 20 | `sops-validator` | SOPS / Plaintext Secret Validator | `E10` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 21 | `key-entropy` | Key-Entropy / PEM Checker | `E14` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 22 | `osv-scanner` | OSV-Scanner | `E06` | `core-managed` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `FIXTURE_VERIFIED` | Operational binary `osv-scanner` in Docker sandbox. |
| 23 | `trivy` | Trivy | `E06` | `0.77.0` | `static` | `docker_sandbox` | `none` | `CONFIGURATION_REQUIRED` | `FIXTURE_VERIFIED` | MISSING_VULN_DB_SNAPSHOT (trivy_db: expected C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\data\offline-intel\trivy_db\manifest.json) |
| 24 | `syft` | Syft SBOM | `E06` | `1.57.2` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `syft` in Docker sandbox. |
| 25 | `grype` | Grype | `E06` | `0.122.1` | `static` | `docker_sandbox` | `none` | `CONFIGURATION_REQUIRED` | `FIXTURE_VERIFIED` | MISSING_VULN_DB_SNAPSHOT (grype_db: expected C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\data\offline-intel\grype_db\manifest.json) |
| 26 | `pip-audit` | pip-audit | `E06` | `2.7.3` | `static` | `docker_sandbox` | `none` | `CONFIGURATION_REQUIRED` | `UNVERIFIED` | MISSING_VULN_DB_SNAPSHOT (osv: expected C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\data\offline-intel\osv\manifest.json) |
| 27 | `npm-audit` | npm / pnpm audit | `E11` | `10.8.0` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `npm` in Docker sandbox. |
| 28 | `yarn-audit` | Yarn Audit | `E11` | `1.22.22` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `yarn` in Docker sandbox. |
| 29 | `cargo-audit` | Cargo-audit | `E11` | `0.23.0` | `static` | `docker_sandbox` | `none` | `CONFIGURATION_REQUIRED` | `UNVERIFIED` | MISSING_VULN_DB_SNAPSHOT (rustsec: expected C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\data\offline-intel\rustsec\manifest.json) |
| 30 | `govulncheck` | Govulncheck | `E11` | `1.1.4` | `static` | `docker_sandbox` | `none` | `CONFIGURATION_REQUIRED` | `UNVERIFIED` | MISSING_VULN_DB_SNAPSHOT (go_vulndb: expected C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\data\offline-intel\go_vulndb\manifest.json) |
| 31 | `bundler-audit` | Bundler-audit | `E11` | `0.9.2` | `static` | `docker_sidecar` | `none` | `CONFIGURATION_REQUIRED` | `UNVERIFIED` | MISSING_VULN_DB_SNAPSHOT (ruby_advisory_db: expected C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\data\offline-intel\ruby_advisory_db\manifest.json) |
| 32 | `dependency-check` | OWASP Dependency-Check | `E11` | `12.1.0` | `static` | `docker_sidecar` | `none` | `CONFIGURATION_REQUIRED` | `FIXTURE_VERIFIED` | MISSING_VULN_DB_SNAPSHOT (nvd_dc: expected C:\Users\Vivan\OneDrive\Documents\PROJECTS\SecureScan\data\offline-intel\nvd_dc\manifest.json) |
| 33 | `scorecard` | OpenSSF Scorecard | `E11` | `5.7.0` | `credentialed` | `docker_sandbox` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (GITHUB_AUTH_TOKEN) |
| 34 | `cosign-slsa` | Sigstore Cosign + SLSA Verifier | `E11` | `3.1.6` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `cosign` in Docker sandbox. |
| 35 | `guarddog` | GuardDog | `E11` | `2.2.0` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `guarddog` in Docker sandbox. |
| 36 | `socket-cli` | Socket.dev CLI | `E11` | `1.23.0` | `credentialed` | `docker_sandbox` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (SOCKET_CLI_API_TOKEN) |
| 37 | `scancode` | ScanCode Toolkit | `E11` | `32.3.0` | `static` | `docker_sidecar` | `none` | `VERIFIED` | `VERIFIED` | Operational binary `scancode` in sidecar `securescan-sast-heavy:local`. |
| 38 | `license-checker` | Licensee / License Policy Checker | `E11` | `5.0.0` | `builtin` | `builtin_python` | `none` | `VERIFIED` | `VERIFIED` | Built-in deterministic analyzer operational. |
| 39 | `dependency-track` | Dependency-Track / OpenVEX Collector | `E11` | `unknown` | `enrichment` | `enrichment_pipeline` | `none` | `OPERATIONAL` | `UNVERIFIED` | Post-scan enrichment pipeline operational. |
| 40 | `bomctl` | BOMCTL / Protobom | `E11` | `0.4.3` | `builtin` | `builtin_python` | `none` | `VERIFIED` | `VERIFIED` | Built-in deterministic analyzer operational. |
| 41 | `omnibor` | OmniBOR / Artifact Traceability | `E11` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 42 | `hadolint` | Hadolint | `E06` | `2.16.1` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `hadolint` in Docker sandbox. |
| 43 | `checkov` | Checkov | `E06` | `3.2.355` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `checkov` in Docker sandbox. |
| 44 | `kubescape` | Kubescape | `E06` | `4.0.21` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `kubescape` in Docker sandbox. |
| 45 | `kube-linter` | KubeLinter | `E06` | `0.8.3` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `kube-linter` in Docker sandbox. |
| 46 | `conftest` | OPA Conftest | `E12` | `0.71.1` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `conftest` in Docker sandbox. |
| 47 | `tfsec` | tfsec | `E12` | `1.28.14` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `tfsec` in Docker sandbox. |
| 48 | `terrascan` | Terrascan | `E12` | `1.19.9` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `terrascan` in Docker sandbox. |
| 49 | `kics` | Checkmarx KICS | `E12` | `2.1.3` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `kics` in sidecar `securescan-iac-heavy:local`. |
| 50 | `dockle` | Dockle | `E12` | `0.4.15` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `dockle` in sidecar `securescan-image:local`. |
| 51 | `dive` | Dive | `E12` | `0.13.1` | `static` | `docker_sidecar` | `none` | `READINESS_ONLY` | `UNVERIFIED` | Adapter performs readiness/probe only without structured finding parser; cannot be classified OPERATIONAL (READINESS_ONLY). |
| 52 | `polaris` | Fairwinds Polaris | `E12` | `10.2.8` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `polaris` in Docker sandbox. |
| 53 | `pluto` | Fairwinds Pluto | `E12` | `5.24.7` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `pluto` in Docker sandbox. |
| 54 | `kyverno` | Kyverno CLI | `E12` | `1.20.0` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `kyverno` in sidecar `securescan-iac-heavy:local`. |
| 55 | `falcoctl` | Falco Rules Linter | `E12` | `0.14.3` | `static` | `docker_sidecar` | `none` | `READINESS_ONLY` | `UNVERIFIED` | Adapter performs readiness/probe only without structured finding parser; cannot be classified OPERATIONAL (READINESS_ONLY). |
| 56 | `zizmor` | Zizmor | `E06` | `1.33.1` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `zizmor` in Docker sandbox. |
| 57 | `actionlint` | Actionlint | `E06` | `1.7.12` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `actionlint` in Docker sandbox. |
| 58 | `harden-runner` | Harden-Runner Workflow Permissions | `E12` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 59 | `pinact` | Pinact | `E12` | `5.0.2` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `pinact` in Docker sandbox. |
| 60 | `checkmake` | Checkmake | `E12` | `0.3.2` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `checkmake` in Docker sandbox. |
| 61 | `pre-commit-posture` | Pre-commit Security Posture | `E12` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 62 | `scorecard-gate` | Scorecard CI Gate Evaluator | `E12` | `5.7.0` | `credentialed` | `docker_sandbox` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (GITHUB_AUTH_TOKEN) |
| 63 | `httpx` | ProjectDiscovery httpx | `E06` | `core-managed` | `dast` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `httpx` in Docker sandbox. |
| 64 | `nuclei` | ProjectDiscovery Nuclei | `E06` | `core-managed` | `dast` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `nuclei` in Docker sandbox. |
| 65 | `katana` | ProjectDiscovery Katana | `E06` | `1.9.0` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 66 | `owasp-zap` | OWASP ZAP | `E07` | `2.15.0` | `dast` | `docker_sidecar` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 67 | `schemathesis` | Schemathesis | `E09` | `3.39.0` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 68 | `restler` | Microsoft RESTler | `E09` | `9.3.1` | `dast` | `docker_sidecar` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 69 | `graphql-cop` | GraphQL-Cop | `E09` | `1.14` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 70 | `feroxbuster` | Feroxbuster Safe Mode | `E07` | `2.14.0` | `dast` | `docker_sidecar` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 71 | `arjun` | Arjun Safe Mode | `E09` | `2.2.7` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 72 | `csp-evaluator` | Google CSP Evaluator | `E07` | `1.0.0` | `dast` | `builtin_python` | `none` | `READINESS_ONLY` | `UNVERIFIED` | Adapter performs readiness/probe only without structured finding parser; cannot be classified OPERATIONAL (READINESS_ONLY). |
| 73 | `corsy` | CORSy Safe Origin Probe | `E07` | `1.0.0` | `dast` | `builtin_python` | `none` | `READINESS_ONLY` | `UNVERIFIED` | Adapter performs readiness/probe only without structured finding parser; cannot be classified OPERATIONAL (READINESS_ONLY). |
| 74 | `webanalyze` | Webanalyze Technology Fingerprinter | `E07` | `0.4.6` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 75 | `subjack` | DNS / Subdomain Takeover Checker | `E07` | `1.0.0` | `dast` | `builtin_python` | `none` | `READINESS_ONLY` | `UNVERIFIED` | Adapter performs readiness/probe only without structured finding parser; cannot be classified OPERATIONAL (READINESS_ONLY). |
| 76 | `testssl` | testssl.sh | `E06` | `3.2` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 77 | `sslyze` | SSLyze | `E14` | `7.0.1` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 78 | `checkdmarc` | CheckDMARC / DNS Posture | `E14` | `5.8.0` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 79 | `cryptolyzer` | Cryptolyzer | `E14` | `1.0.0` | `dast` | `docker_sandbox` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 80 | `cbomkit` | CBOMkit / Crypto Asset Discovery | `E14` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 81 | `quantum-safe` | Quantum-Safe PQC Scanner | `E14` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 82 | `crtsh` | Certificate Transparency Watcher | `E14` | `1.0.0` | `dast` | `builtin_python` | `none` | `READINESS_ONLY` | `UNVERIFIED` | Adapter performs readiness/probe only without structured finding parser; cannot be classified OPERATIONAL (READINESS_ONLY). |
| 83 | `sqlfluff` | SQLFluff | `E16` | `3.3.0` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `sqlfluff` in Docker sandbox. |
| 84 | `prowler` | Prowler CSPM | `E13` | `4.5.0` | `credentialed` | `docker_sidecar` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY) |
| 85 | `scoutsuite` | ScoutSuite | `E13` | `5.14.0` | `credentialed` | `docker_sidecar` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY) |
| 86 | `steampipe` | Steampipe / Powerpipe | `E13` | `2.6.0` | `credentialed` | `docker_sidecar` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (STEAMPIPE_CLOUD_TOKEN) |
| 87 | `cartography` | Cartography Asset Graph | `E13` | `0.96.0` | `credentialed` | `docker_sidecar` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (CARTOGRAPHY_NEO4J_URI) |
| 88 | `cinc-auditor` | Cinc Auditor (InSpec OSS) | `E12` | `6.8.0` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `cinc-auditor` in sidecar `securescan-lang:local`. |
| 89 | `presidio` | Microsoft Presidio PII & DPDP | `E22` | `2.2.355` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `presidio-cli` in sidecar `securescan-ai:local`. |
| 90 | `playwright-dpdp` | Playwright Headless DPDP Consent Auditor | `E22` | `1.49.1` | `dast` | `docker_sidecar` | `verified_egress_proxy` | `BLOCKED` | `UNVERIFIED` | NETWORK_POLICY_BLOCKED (verified internal egress proxy required for network-dependent scanner) |
| 91 | `openpii-classifier` | Schema PII Data Classifier | `E22` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 92 | `pgaudit-rls` | PostgreSQL RLS & SSL Verifier | `E16` | `1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 93 | `nosql-hardening` | MongoDB / Redis Hardening Checker | `E16` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 94 | `osquery-posture` | Host/Container Baseline Posture | `E12` | `5.24.1` | `static` | `docker_sidecar` | `none` | `READINESS_ONLY` | `UNVERIFIED` | Adapter performs readiness/probe only without structured finding parser; cannot be classified OPERATIONAL (READINESS_ONLY). |
| 95 | `lynis` | Lynis CIS Baseline | `E12` | `3.0.9` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `lynis` in sidecar `securescan-image:local`. |
| 96 | `garak` | NVIDIA Garak | `E15` | `0.10.2` | `credentialed` | `docker_sidecar` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (GARAK_TARGET_ENDPOINT) |
| 97 | `promptfoo` | Promptfoo Red-Team | `E15` | `0.103.0` | `builtin` | `builtin_python` | `none` | `VERIFIED` | `VERIFIED` | Built-in deterministic analyzer operational. |
| 98 | `pyrit` | Microsoft PyRIT | `E15` | `0.9.0` | `credentialed` | `docker_sidecar` | `verified_egress_proxy` | `CREDENTIALS_REQUIRED` | `FIXTURE_VERIFIED` | CREDENTIALS_NOT_CONFIGURED (PYRIT_TARGET_ENDPOINT) |
| 99 | `llm-guard` | LLM Guard Static Prompt Audit | `E15` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 100 | `modelscan` | ProtectAI ModelScan | `E15` | `0.8.1` | `static` | `docker_sidecar` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `modelscan` in sidecar `securescan-ai:local`. |
| 101 | `picklescan` | Picklescan | `E15` | `0.0.21` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `picklescan` in Docker sandbox. |
| 102 | `ai-bom` | AI-BOM / CycloneDX ML-BOM Generator | `E15` | `built-in-1.0.0` | `builtin` | `builtin_python` | `none` | `OPERATIONAL` | `UNVERIFIED` | Built-in deterministic analyzer operational. |
| 103 | `ruff-security` | Ruff Security Rules (S/BLE/B) | `E06` | `0.8.0` | `static` | `docker_sandbox` | `none` | `OPERATIONAL` | `UNVERIFIED` | Operational binary `ruff` in Docker sandbox. |
| 104 | `openvex` | OpenVEX / DefectDojo Collector | `E06` | `unknown` | `enrichment` | `enrichment_pipeline` | `none` | `OPERATIONAL` | `UNVERIFIED` | Post-scan enrichment pipeline operational. |
| 105 | `epss-kev-attack` | EPSS + CISA KEV + MITRE ATT&CK Enricher | `E06` | `unknown` | `enrichment` | `enrichment_pipeline` | `none` | `OPERATIONAL` | `UNVERIFIED` | Post-scan enrichment pipeline operational. |
