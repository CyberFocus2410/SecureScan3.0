# AUDIT 1 — Persistence Reality Check (`planning/AUDIT_PERSISTENCE.md`)

**Audit Date:** 2026-12-08  
**Alembic Head After Remediation:** `017_audit1_persistence_tables` (upgraded from `016_repo_intelligence_atlas`)

## Summary of Findings & Fixes
Before this audit, `WO-06`, `WO-12`, `WO-13`, `WO-14`, `WO-15`, and `WO-16` relied on in-memory Python structures or hardcoded empty API responses (`items=[]`, `enrolled_targets=[]`, `findings=[]`) for restart-critical, tenant-scoped state. Those work orders were reopened in `autonomy/PROGRESS.md`, fixed with SQLAlchemy models (`backend/app/models/persistence.py`), Alembic migration `017_audit1_persistence_tables.py`, wired into `backend/app/api/v1/platform.py`, and covered by cross-tenant isolation tests (`backend/tests/integration/test_audit1_persistence.py`).

## Subsystem-by-Subsystem Persistence Matrix

| WO | Subsystem | DB Stored (Model + Table + Migration) | In-Memory / Local File Only | Production Acceptability & Remediation |
|---|---|---|---|---|
| **WO-06** | AI Swarm (`backend/app/swarm/`) | `SwarmTaskModel` (`swarm_tasks`, `017`), `SwarmApprovalModel` (`swarm_approvals`, `017`, anti-self-approval DB check) | Static agent catalog (`agent-registry/agents.json`), ephemeral prompt buffers | **Fixed:** Agent tasks and human approval decisions now persist in DB with `(organization_id, project_id)` composite FK. Static catalog files remain read-only config (acceptable). |
| **WO-09** | API & DB Assurance (`backend/app/scanners/api_db/`) | `FindingModel` (`findings`, `003`), `CanonicalFindingModel` (`canonical_findings`, `015`), `ToolRunModel` (`tool_runs`, `002`), `TargetModel` (`targets`, `003`), tenant-scoped (`014`) | Ephemeral HTTP response buffers | **Acceptable:** All findings, tool runs, and targets are DB-persisted and tenant-scoped. |
| **WO-10** | Perf & Resilience (`backend/app/scanners/perf_resilience/`) | `CanonicalFindingModel` / `ToolRunModel` (`002`/`015`) | Ephemeral load-test runner metrics & circuit-breaker counters | **Acceptable:** Per-process circuit-breaker state is transient by design; assessment results persist in findings/tool runs. |
| **WO-12** | Financial Risk (`backend/app/risk/`) | `RiskScenarioModel` (`risk_scenarios`, `017`), `ReportArtifactModel` (`report_artifacts`, `001`) | Per-run Monte Carlo sample arrays | **Fixed:** Risk scenarios, assumptions, EAL, and P95 outputs persist in `risk_scenarios` with `(organization_id, project_id)` FK; raw 10k simulation draws remain ephemeral (acceptable). |
| **WO-13** | Verified Remediation (`backend/app/remediation/`) | `RemediationProposalModel` (`remediation_proposals`, `017`, anti-self-approval DB check), `RemediationActionModel` (`remediation_actions`, `001`) | Isolated temporary git worktree checkout directories during patch validation | **Fixed:** Proposals, patch diffs, retest flags, and approval state persist in `remediation_proposals` and are queried by `GET /api/v1/platform/remediation/approvals`. |
| **WO-14** | Continuous Monitoring (`backend/app/monitoring/`) | `MonitoringEnrollmentModel` (`monitoring_enrollments`, `017`), `MonitoringAlertModel` (`monitoring_alerts`, `017`) | In-process scheduler loop handles | **Fixed:** Target enrollments and Sentinel alerts persist in DB with `(organization_id, project_id)` FK and are queried by `GET /api/v1/platform/monitoring`. |
| **WO-15** | Release Gates (`backend/app/gateway/`) | `ReleaseGateDecisionModel` (`release_gate_decisions`, `017`), `ReportArtifactModel` (`001`) | Policy-as-code YAML/JSON rule files | **Fixed:** Release-gate decisions, missing engines, and coverage limitations persist in `release_gate_decisions` on export/evaluation and are queried by `GET /api/v1/platform/release-gates`. |
| **WO-16** | Platform API & Settings (`backend/app/api/v1/platform.py`) | `PlatformSettingModel` (`platform_settings`, `017`) + all tenant tables above | None for tenant state | **Fixed:** Hardcoded empty stubs replaced with DB queries; `GET/PUT /api/v1/platform/settings` persists tenant/project settings. |

## Migration Verification
- **SQLite (`empty -> head -> base -> head`):** **PASS** (`001_initial_tables` -> `017_audit1_persistence_tables` -> `base` -> `017_audit1_persistence_tables`, exit code `0`).
- **PostgreSQL 16 (`docker run postgres:16`):** **NOT RUN — Docker Desktop daemon unavailable** (`failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`). Recorded explicitly in `HANDOFF.md` (`H-010`); PostgreSQL 16 migration parity and backup/restore drill are **not** claimed as passed.
