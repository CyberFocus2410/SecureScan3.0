# Phase 01.2 completion report

**Phase 01.2 implementation** PARTIAL. **Overall Phase 01 acceptance** BLOCKED. **Phase 02** NOT_STARTED.

Baseline a5b56e632c76540a379eca288a2211658e7553f3. Proposed code and tests are in the isolated local worktree `tmp/phase01-blocker-fixes` on `codex/phase01-blocker-fixes`. The branch has uncommitted changes. The main application checkout was not edited. No PR was sent, deployment made or paid resources provisioned.

## Scope and outcomes

| Brief | Outcome and affected code |
|---|---|
| 01 ownership | Server-side DNS TXT verification in targets service, API, schema and Home UI. Requires target-scoped challenge ID, exact record value, current expiry and one-time state update. Client proof never validates ownership. Real resolver behavior and future project/organization scope remain unverified. |
| 02 PR receipts | Removed synthetic success in GitHub service. Finding endpoint reports unavailability after ownership check. A real provider requires an authorized connector and a validated patch, which the old advisory generator does not provide. Real integration remains blocked. |
| 03 evidence | Security control evaluation emits unknown without positive evidence and error for mapped failed/timed-out scans. Selected DPDP false passes removed. Commencement calculations preserved. Existing report artifacts retain their original state and must be interpreted as historical. |
| 04 provenance | Built-in scanner results retain actual source labels, normalized findings no longer infer external tools from rule prefixes, and tool diagnostics exclude CLI-only tools as primary execution adapters. |
| 05/07 binary install | Replaced malformed downloader, verifies pinned artifact SHA-256 before publishing, records executable digest, and checks managed install receipts at lookup. Startup downloads removed. Static worker uses verified installer. No upstream binary executed. Runtime receipt directory and its lock must be trusted deployment inputs. |
| 06/08 dynamic worker | Removed host Docker socket and default dynamic worker service. Existing dynamic runtime paths reject active work even when the feature flag is set. Image entry point reports unavailable. Real worker startup, containment, lifecycle, cancellation and health are blocked. |
| 09 authorization | Added operator bearer gate and corresponding UI, repository session grants with Alembic revision 005, checks on repository metadata and audit submission, and target ownership checks. Full project roles, org identity and tenant policy remain open. |
| 10 outbound policy | Ownership uses a fixed DNS resolver, webhook delivery requires HTTPS plus configured allowed hosts, helper bounds response and refuses redirects and environment proxies. Connection-time DNS pinning and remaining outbound callers need review. Active DB probing remains disabled. |
| 11 configuration | Documented default-off DAST, diagnostics bearer and webhook host allowlist in the environment sample. Narrowed default CORS and removed application-level trust of forwarded headers. Production fallback now returns unavailable if required queue dispatch fails. |
| 12 dependencies | Shared host still has a google-genai/Pydantic conflict and lacks RQ and WeasyPrint. Both service libraries are already pinned by the project. No arbitrary package upgrades or global environment modifications. A clean supported environment is still required. |
| 13 readiness | Added liveness, sanitized DB failure and failure status, and production readiness checks for Redis and a worker listening on the configured queue. Real Redis/RQ tests unavailable. |
| 14 frontend | Type-check and runner-loader build passed. Plain loader access error under restricted Windows reproduced. |
| G24 test quality | Actual Alembic upgrade, 26-model table and column parity, grant preservation, downgrade and re-upgrade. Added negative-path tests for ownership, API permissions, PR status, health, and tool integrity. |

See the [traceability register](../audit/REMEDIATION_TRACEABILITY.md) for all G01?G24 and IR-01?IR-20 findings. Concrete source changes are visible with the worktree inventory command below.

## Exact local verification

Run from the remediation worktree. The reviewed Phase 01 harness uses a disposable SQLite file, restricts DNS and outbound sockets, and permits Windows' internal socket-pair creation. The following command reuses it for the Phase 01.2 fixture selection.

```powershell
$originalReport = Get-Content -Raw -Encoding utf8 '../../SecureScan_3_Antigravity_Development_Kit/docs/phase-reports/PHASE_01.md'
$harness = [regex]::Match($originalReport, "(?ms)^@'\r?\n(.*?)\r?\n'@ \| python -").Groups[1].Value
if (-not $harness) { throw 'Test harness not found.' }
$harness = $harness.Replace('raise OSError("Phase 01 offline test")','raise socket.gaierror("Phase 01.2 offline test")')
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; $env:PYTHONDONTWRITEBYTECODE='1'; $env:AI_EXPLAIN_ENABLED='false'; $env:ENVIRONMENT='test'
$harness | python - -q --tb=short -p no:cacheprovider backend/tests/unit/test_baseline_integrity.py backend/tests/unit/test_tool_doctor.py::test_admin_tools_api_endpoint backend/tests/unit/test_health.py backend/tests/unit/test_migrations.py backend/tests/unit/test_security_controls_mapping.py backend/tests/unit/test_step12_risk_intel_fix_pack.py backend/tests/integration/test_targets_api.py backend/tests/integration/test_audits_api.py backend/tests/unit/test_step10_dpdp_engine.py backend/tests/unit/test_policy_loader.py backend/tests/security/test_report_redaction.py backend/tests/unit/test_step13_reports_multiformat.py backend/tests/unit/test_url_parser.py backend/tests/unit/test_targets_and_unified_findings.py::test_gate_a_blocks_active_scans_and_rejects_expired_or_mismatched_challenges backend/tests/unit/test_step4_sast_secrets_sbom.py::test_custom_sast_expanded_detectors backend/tests/unit/test_step4_sast_secrets_sbom.py::test_sbom_cyclonedx_and_spdx_generation backend/tests/unit/test_step4_sast_secrets_sbom.py::test_missing_lockfile_yields_not_verified backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_dockerfile_and_compose_detectors backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_terraform_and_kubernetes_detectors backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_github_actions_ci_detectors backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_cloud_paas_and_env_leak_detectors backend/tests/unit/test_step5_iac_cloud_config.py::test_step5_clean_fixtures_produce_pass_evidenced backend/tests/unit/test_step6_database_security.py::test_step6_static_scanner_insecure_models backend/tests/unit/test_step6_database_security.py::test_step6_static_scanner_clean_models_produce_pass_evidenced backend/tests/unit/test_step11_ai_security.py
exit $LASTEXITCODE
```

**Exit 0. 61 passed, 9 warnings, 0 failed, 0 skipped in the selection.** The selection covers request and binary integrity, owned and denied repository/target API paths, operator auth, schema/migrations, policy, DPDP, reporting, passive scanner fixtures and PR result handling. Warnings were existing Pydantic class configuration and Alembic configuration deprecations. A prior expanded run had 59 passes and one failure from an ignored .env fixture absent in a fresh worktree. The test now creates synthetic fixture data in a temporary directory. Earlier preliminary runs exposed a stale rule reference and an unused frontend import. Both were corrected.

The full suite was not run. It includes active probe, external command, worker and live integration paths outside this safe fixture selection. Older tests expecting active work to succeed need review against the intentional disabled baseline. The 61-pass result makes no claim about those tests.

```powershell
@'
import ast, subprocess
from pathlib import Path
files = set(subprocess.check_output(["git", "ls-files", "*.py"], text=True).splitlines())
files.update(subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "*.py"], text=True).splitlines())
for name in sorted(files):
    ast.parse(Path(name).read_text(encoding="utf-8-sig"), filename=name)
print(f"{len(files)} Python sources parsed")
'@ | python -
git diff --check
git status --short
```

**Exit 0 per command.** 193 Python sources parsed. The pytest application and migration tests exercised imports through normal entry points. All application changes are local to this worktree.

```powershell
npm.cmd --prefix frontend --ignore-scripts run type-check
$phaseOutput = Join-Path ([System.IO.Path]::GetTempPath()) ('securescan-phase012-' + [guid]::NewGuid().ToString('N'))
npm.cmd --prefix frontend --ignore-scripts run build -- --outDir $phaseOutput
npm.cmd --prefix frontend --ignore-scripts run build -- --configLoader runner --outDir "$phaseOutput-runner"
```

Type-check exit 0. Default loader exit 1 due to esbuild parent directory access denial. Runner loader exit 0, 1,639 modules transformed. After final UI changes, type-check and runner build both returned exit 0 again. Build output is temporary. The worktree reused the checkout's already installed frontend dependencies through a local directory junction.

```powershell
docker compose config --quiet
docker compose -f infrastructure/compose.yaml config --quiet
docker version --format '{{.Client.Version}}|{{.Server.Version}}'
python -m pip check
python -m pip show rq weasyprint
python -m pip cache list --format=abspath
```

Both Compose validations exited 0. Docker version exited 1, client 29.6.1 and daemon pipe unavailable. No images were built or run. Pip check exited 1 because installed google-genai 2.9.0 requires Pydantic 2.12.5 or newer and the host has 2.7.4. `pip show` warned that RQ and WeasyPrint were absent. Cache listing exited 0 and did not show a usable set of project wheels.

## Compatibility and review

- Apply Alembic migrations to existing databases before testing audit or repository routes. Revision 005 backfills repository grants from historical audits. Legacy uploads with no audit lack ownership evidence and remain inaccessible through the new repository grant check.
- Public website assessment and provider-backed PR creation report unavailability. DNS ownership verification and operator diagnostics remain separate workflows.
- Operations must supply a clean pinned Python environment, reviewed PostgreSQL and Redis/RQ test instances, an isolated container runner, independently verified tool lock metadata and redistribution rights, and scoped GitHub provider access with validated patch and approval contracts. Existing historical reports and findings need a separate disposition.
- Independent review must assess active worker isolation, trusted proxy and egress configuration, tenant/project identity and grant semantics before any readiness decision.

Phase 01.2 is incomplete. The Phase 01 gate stays **BLOCKED**. No subsequent phase was started.
