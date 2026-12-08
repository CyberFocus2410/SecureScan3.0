# Integrated Tool & Dependency License Review (WO-17)

| Tool / Engine | Subsystem | License | Commercial/Self-Hosted Reuse Status | Notes |
|---|---|---|---|---|
| Ruff (`E01`) | Code Intelligence | MIT | Permissive | Pinned in `tools.lock` |
| mypy (`E01`) | Code Intelligence | MIT | Permissive | Pinned in `tools.lock` |
| ESLint (`E01`) | Code Intelligence | MIT | Permissive | Pinned in `tools.lock` |
| TypeScript (`E01`) | Code Intelligence | Apache-2.0 | Permissive | Pinned in `tools.lock` |
| Radon (`E02`) | Complexity | MIT | Permissive | Pinned in `tools.lock` |
| pytest (`E05`) | Functional | MIT | Permissive | Pinned in `tools.lock` |
| Vitest (`E05`) | Functional | MIT | Permissive | Pinned in `tools.lock` |
| Playwright (`E05`/`E19`) | Functional / A11y | Apache-2.0 | Permissive | Pinned in `tools.lock` |
| Bandit (`E06`) | SAST | Apache-2.0 | Permissive | Verified locally (`1.8.0`) |
| Semgrep OSS (`E06`) | SAST | LGPL-2.1 | Dynamic CLI invocation only | External binary |
| OWASP ZAP (`E07`) | DAST | Apache-2.0 | Permissive | Ownership+consent gated |
| Gitleaks (`E10`) | Secrets | MIT | Permissive | External CLI binary |
| TruffleHog (`E10`) | Secrets | AGPL-3.0 | External CLI invocation | Review AGPL network-SaaS terms before hosted distribution |
| OSV-Scanner / Syft / Grype / Trivy (`E11`) | SCA/SBOM | Apache-2.0 | Permissive | External CLI binaries |
| Checkov / Hadolint (`E12`) | IaC / Container | Apache-2.0 / GPL-3.0 | External CLI invocation | Checkov `3.4.14` verified locally; Hadolint is GPL-3.0 external CLI only |
| Promptfoo (`E15`) | AI Security | MIT | Permissive | External CLI binary |
| Schemathesis / Newman (`E09`) | API Testing | MIT / Apache-2.0 | Permissive | Ownership+consent gated |
| k6 / Locust (`E17`) | Load Testing | AGPL-3.0 / MIT | Bounded local/isolated | Review k6 AGPL terms before SaaS redistribution |
| Lighthouse / axe-core (`E18`/`E19`) | Perf / A11y | Apache-2.0 / MPL-2.0 | Permissive | Pinned `@axe-core/playwright` |
| FastAPI / Starlette / Pydantic / SQLAlchemy / Alembic / React | Core Control Plane & UI | MIT / BSD-3-Clause | Permissive | Direct app dependencies |
| WeasyPrint (`E24`/Exports) | PDF Export | BSD-3-Clause | Permissive | Upgraded to `70.0` (0 CVEs) |

*Note: External CyberRiskIQ models remain excluded pending IP/license clearance (`H-007`).*
