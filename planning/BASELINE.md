# BASELINE.md — Ground Truth (WO-00)

## 1. Repository & Branch Ground Truth
- **Active Branch:** `feature/phase02-platform-foundation`
- **Phase 02.5 Checkpoint SHA:** `8413241f3a7e0f589b2a04fa1589a6ccceff4831`
- **Branch Tip at Start:** `3ef346b` (`Implement SecureScan 3.0 secure API and frontend integration (Phase 02.6)`)
- **Run Kit Commit:** `fbf00d2` (`chore: add autonomous run kit`)
- **Note on `main`:** `main` is at `110cc53` (`Add SecureScan 3.0 development kit, architecture specs, and Phase 01-02.6 audit artifacts`), which shares `3ef346b` as its parent and holds `SecureScan_3_Antigravity_Development_Kit/` and `Upgrade/SecureScan_3_Master_Blueprint.md`.
- **Alembic Head:** `014_resource_tenant_isolation (head)` (verified via `alembic heads` and full `001` → `014` upgrade on disposable SQLite).

## 2. Verified Test Baseline
Command: `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv\Scripts\python.exe backend/tests/run_baseline_review.py tmp/baseline_review.json -q --tb=short -p no:cacheprovider -W default backend/tests`
- **Collected:** 398
- **Passed:** 376 (2 higher than reported 02.5 baseline of 374 because commit `3ef346b` added `backend/tests/integration/test_phase026_frontend_api_integration.py` containing 2 tests: `test_phase026_sessions_and_tenant_endpoints_fail_closed` and `test_phase026_health_capabilities_remain_unavailable`)
- **Controlled Deferrals:** 22 (15 Class B isolation-dependent + 7 Class C future runtime/API)
- **Unexpected Failures:** 0
- **Unsuppressed Warnings:** 30 under default pytest filter (1 `anyio.abc.BlockingPortal`, 4 Pydantic v2 `config` deprecation, 25 Starlette `TestClient` per-request `cookies=`); 12 under `-W default` (`pytest-asyncio` loop-scope + `ResourceWarning`s in `test_repo_upload.py` and `test_adapter_contracts.py`, all tracked in `planning/DEBT.md` for WO-02.8).

## 3. Clean-Checkout & Build Verification
- **Backend `.venv`:** Python 3.11.9, `pip install -r backend/requirements.txt` succeeded (note: `semgrep==1.102.0` skipped on Windows due to `platform_system != "Windows"` marker).
- **Frontend:** `npx tsc --noEmit` (0 errors) and `npm run build` (`vite build` succeeded, `dist/` built). Note: `npm test` and Playwright are not yet configured in `frontend/package.json` (scheduled for WO-02.6).
- **Docker Compose:** `docker compose config -q` exited 0.

## 4. Claims Audit (README.md, DEPLOYMENT.md, SUMMARY.md, SECURESCAN_COMPLETE_GUIDE.md, SECURITY_REPORT.md)
| Claim | Source | Classification | Action Taken |
|---|---|---|---|
| Test badge & text: `164 Passed` | `README.md:11,282` | Outdated (2.0 count) | Updated to `376 Passing Tests, 22 Controlled Deferrals` |
| `with 100% test coverage` | `README.md:71` | Unproven / Contradicts reality | Removed unproven claim; documented Phase 02.6 gated execution state |
| `Native Fallback Chain (100% Up)` | `README.md:132` | Contradicts honesty rules (`Unknown != Pass`, `Error` on failure) | Updated header to `Fallback / Status (Gated until Ph 03)` |
| Operational static/DAST/BOLA/DB/LLM execution | `README.md:25,71,87-103` | Contradicts `execution_capabilities()` (`UNAVAILABLE`) | Clarified execution is disabled pending Phase 03 isolation |
| Benchmark timings (8.4s, 14.2s, <2ms, 1.8s) | `README.md:296-301` | Unverified under Phase 02.6 | Relabeled as historical 2.0 unverified targets |
| Clone URL `CyberFocus2410/SecureScan.git` | `README.md:316`, `DEPLOYMENT.md:55` | Wrong repo name (`origin` is `SecureScan3.0.git`) | Updated to `SecureScan3.0.git` |
| Static-only & dishonesty-prevention claims | `SECURESCAN_COMPLETE_GUIDE.md` | Matches Phase 01-02 boundaries | Preserved |
| Security fixes #1-#11 | `SECURITY_REPORT.md` | Proven by `test_security_audit_playbook.py` | Preserved |

## 5. Self-Scan Sweep Findings (logged in `planning/ISSUES.md`)
- **gitleaks (git history):** 4 findings across 41 commits: 3 synthetic test fixtures (`test_step7_dast_engine.py`, `test_report_redaction.py`) and 1 historical `.env.render` (`WEBHOOK_SECRET` in commit `5966152`, later removed in `675d19d`). Working tree (`gitleaks detect --no-git --no-banner --redact`, with `.gitleaks.toml` excluding `.venv/`, `node_modules/`, `__pycache__/`, `tmp/`, and the 2 synthetic redaction test fixtures) is clean (0 leaks). Logged `ISS-001` (High, H1 in `HANDOFF.md`).
- **pip-audit:** 19 known CVEs in 5 packages (`jinja2==3.1.5`, `weasyprint==63.1`, `python-multipart==0.0.20`, `pytest==8.3.4`, `starlette==0.41.3`). Logged `ISS-002` (High, scheduled WO-02.8 / WO-17).
- **npm audit:** Vulnerabilities reported including `react-router` (moderate/high). Logged `ISS-003` (Medium, scheduled WO-02.6).
- **bandit (`-r backend/app -ll`):** 5 Medium `B108` (`hardcoded_tmp_directory`) on `/tmp` container mount flags in `bubblewrap.py`, `docker.py`, `runner.py`, and string literal check in `bandit.py`. Logged `ISS-004` (Low, false-positive/container-path review in WO-03).
- **Local `securescan_dev.db`:** Untracked stale SQLite DB at `003_add_unified_findings_and_targets` with pre-existing `status_reason` column. Tests use ephemeral DBs via `run_baseline_review.py` or `DATABASE_URL`.
