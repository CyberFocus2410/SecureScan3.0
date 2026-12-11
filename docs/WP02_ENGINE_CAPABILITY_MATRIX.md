# WP-02 24-Engine Capability Matrix (`E01`–`E24`)

**Sources:** `engine-registry/registry.json`, `backend/app/execution/engine_registry.py`, `backend/app/api/v1/platform.py`, `docs/WP02_TOOL_CAPABILITY_MATRIX.json`  
**Phase 03 / H-013 Gate Preserved:** **0 engines** are set to `active` in `engine-registry/registry.json` by default (`test_zero_active_engines_all_entrypoints.py` preserved).

| Engine | Name | Category | Static Registry State | Runtime Tool Coverage (Local Docker + Deny Egress) | Explicit Limitations Preserved |
|---|---|---|---|---|---|
| **E01** | Repository Intelligence | `static` | `verified` | Atlas static AST/config indexer | Static AST/config indexing only; does not execute repository build scripts. |
| **E02** | Code Quality | `static` | `unavailable` | Not wired in audit pipeline | Library-level prototype only; not wired as a live audit pipeline stage. |
| **E03** | Build Intelligence | `static` | `unavailable` | Disabled | Intentionally disabled pending WP-04 isolated build microVM boundary. |
| **E04** | Runtime Intelligence | `runtime` | `unavailable` | Disabled | Target application startup/tracing runner not deployed. |
| **E05** | Functional Testing | `runtime` | `unavailable` | Disabled | Intentionally disabled to avoid executing untrusted repository test suites. |
| **E06** | Static Security | `static` | `verified` | Operational offline SAST adapters + `codeql` (`CONFIGURATION_REQUIRED`), `joern` (`READINESS_ONLY`) | CodeQL requires local `CODEQL_QUERY_PACK_PATH`; Joern is CPG-only (`READINESS_ONLY`); SpotBugs scans pre-built JVM artifacts only. |
| **E07** | Dynamic Security | `dynamic` | `unavailable` | Network-dependent DAST tools (`BLOCKED` under deny egress) | Network-dependent DAST scanners remain `BLOCKED` without a verified internal egress proxy; active probes require verified target ownership. |
| **E08** | Auth & Authorization | `dynamic` | `fixture_only` | Unit/fixture BOLA framework (`authz_bola`) | Multi-account live BOLA matrix probing requires two verified test accounts and target ownership verification. |
| **E09** | API Assurance | `dynamic` | `unavailable` | Static OpenAPI/BOLA operational; active fuzzers `BLOCKED` | Active API fuzzers require verified target ownership and verified egress proxy. |
| **E10** | Credentials | `static` | `verified` | 8 offline secret scanners operational (`talisman` upgraded); `ggshield` `CREDENTIALS_REQUIRED` | `ggshield` requires `GITGUARDIAN_API_KEY` and verified egress proxy. |
| **E11** | Supply Chain | `static` | `verified` | Offline SCA/SBOM/license operational (`license-checker`, `bomctl`, `scancode` upgraded); `dependency-check` `CONFIGURATION_REQUIRED`; `scorecard`/`socket-cli` `CREDENTIALS_REQUIRED` | OWASP Dependency-Check requires verified offline `nvd_dc` snapshot; Bomctl validates SBOM schema only (not CVEs). |
| **E12** | Container & IaC | `static` | `verified` | Offline IaC/Container/CI-CD scanners operational; `scorecard-gate` `CREDENTIALS_REQUIRED` | Terrascan remote HCL module lookup disabled under `--network=none`; `scorecard-gate` requires `GITHUB_AUTH_TOKEN`. |
| **E13** | Cloud Security | `cloud` | `unavailable` | Host CIS offline tools operational; 4 Cloud CSPM connectors `CREDENTIALS_REQUIRED` | Prowler, ScoutSuite, Steampipe, Cartography require cloud credentials and verified internal egress proxy. |
| **E14** | Domain & Transport | `dynamic` | `unavailable` | Network TLS/DNS tools `BLOCKED` under deny egress | Live TLS/DNS probes require a target domain and verified internal egress proxy. |
| **E15** | AI Security | `static` | `verified` | Offline AI/ML + `promptfoo` config auditor operational; `garak`/`pyrit` `CREDENTIALS_REQUIRED` | Garak and PyRIT require target endpoint credentials and verified egress proxy; Promptfoo runs offline config/fixture audit only. |
| **E16** | Database Assurance | `runtime_database` | `unavailable` | Static SQL/RLS/NoSQL analyzers operational | Live runtime DB probing requires `RUNTIME_DB_ENABLED=true` and verified target ownership. |
| **E17** | Load & Capacity | `performance` | `unavailable` | Not wired in audit pipeline | Unit-tested load guard only; not wired as a live audit pipeline stage. |
| **E18** | Frontend Performance | `performance` | `unavailable` | Not wired in audit pipeline | Headless Lighthouse runner is not wired into the audit pipeline. |
| **E19** | Accessibility & Compatibility | `performance` | `unavailable` | Not wired in audit pipeline | `axe-core` runs in internal frontend CI only, not against customer target URLs. |
| **E20** | Resilience & Recovery | `resilience` | `unavailable` | Internal guards only | Internal platform resilience guards only; not an external target resilience scanner. |
| **E21** | External Services | `external` | `unavailable` | Not wired in audit pipeline | Third-party SLA/webhook monitor is unit-level only; not exposed as a live audit stage. |
| **E22** | DPDP & Privacy | `compliance` | `fixture_only` | Repo DPDP/PII analyzers operational; `playwright-dpdp` `BLOCKED` under deny egress | Legal applicability (`§3`/`§10`/`§17`), Eighth Schedule translations, and Consent Manager registration require legal counsel review (`H-002`..`H-005`). |
| **E23** | Global Compliance | `compliance` | `fixture_only` | Signed static policy pack mapping | Non-DPDP/CERT-In global frameworks remain marked unverified pending legal review (`H-006`). |
| **E24** | Financial & Operational Risk | `risk` | `unavailable` | Tenant-scoped FAIR synthesis | FAIR expected-loss synthesis runs only for tenant-scoped audits; statutory maxima are never summed or presented as predicted fines. |
