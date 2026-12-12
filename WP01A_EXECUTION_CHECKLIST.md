# WP-01A Consolidated Execution Infrastructure Security Remediation Checklist

**Branch:** `wo/wp01-execution-infra`
**Preserved Checkpoints:**
- Reviewed Implementation Commit: `3f4f50ad24b43e89d9f4c70a1177bcfb173edbff` (`3f4f50a`)
- Independent Review Record Commit: `5e9f1d8593f4fca42bcd7030af75721e536375ea` (`5e9f1d8`)
**Updated Baseline:** `986` collected (`964 passed, 22 controlled deferrals, 0 failed, 0 warnings`)

| Task | Remediation Area | Status | Deliverable / Verification Target |
|---|---|---|---|
| **Task 00** | Verify branch/SHAs & baseline docs | COMPLETE | Verified `5e9f1d8...` (review) and `3f4f50a...` (impl) untouched |
| **Task 01** | Correct false sandbox readiness (Bubblewrap functional test + Compose worker) | COMPLETE | `bubblewrap.py`, `compose.yaml`, `infrastructure/compose.yaml`, `worker.Dockerfile`, `static-worker.Dockerfile`, `supervisor.py`, `worker_beacon.py` |
| **Task 02** | Correct outbound HTTP security (`follow_redirects=False`, pinned hops, `trust_env=False`, size/budget limits) | COMPLETE | `safe_fetch.py`, `dast/crawler.py`, `dast/pipeline.py`, `dast/backend_tester.py`, `dpdp/live_site_audit.py`, `database_runtime.py`, `httpx_probe.py`, `wave2_tools.py`, `wave4_integrations.py` |
| **Task 03** | Enforce scanner network isolation (static `--network=none` default + explicit egress policy gate) | COMPLETE | `config.py`, `sandbox/base.py`, `scanners/runner.py`, `osv.py`, `extended_tools.py`, `wave1_tools.py`, `wave3_sidecars.py`, `nuclei.py` |
| **Task 04** | Correct authoritative job & container ownership (`ExecutionContext` + `securescan.job_id`/`worker_id`/`attempt`/`lease_id`) | COMPLETE | `execution/context.py`, `audit_worker.py`, `runner.py`, `docker.py` |
| **Task 05** | Correct cancellation & peer-safe orphan cleanup (`worker_id` / dead-lease scoped reaping) | COMPLETE | `audit_worker.py`, `supervisor.py`, `docker.py`, `execution/leases.py` |
| **Task 06** | Correct crashed `IMPORTING`/`SCANNING` assessment recovery + bounded retries + fencing | COMPLETE | `audit_worker.py` (`recover_abandoned_assessments`, `_StaleLeaseFencedError`), `execution/leases.py`, `supervisor.py` |
| **Task 07** | Address WP-01R security & maintenance debt (API readiness, Redis auth, host fallbacks, PG backup tooling, manifest) | COMPLETE | `assessment_execution.py`, `config.py`, `compose.yaml`, `trufflehog.py`, `e18_lighthouse.py`, `e19_axe_core.py`, `scripts/backup_restore.py` |
| **Task 08** | Add tracked regression tests covering all WP-01A requirements | COMPLETE | `backend/tests/unit/test_wp01a_security_remediations.py`, `backend/tests/integration/test_wp01a_lifecycle_and_recovery.py` |
| **Task 09** | Execute consolidated verification suite (Docker, Bubblewrap, Redis, PG16, 986-test baseline, `-W error`, FE, Compose) | COMPLETE | `scripts/wp01a_live_verification.py`, `docs/WP01A_REGRESSION_RESULTS.md`, `docs/WP01A_OPERATIONAL_VERIFICATION.md` |
| **Task 10** | Update WP-01A docs, architecture specs, `HANDOFF.md`, `PROGRESS.md` & candidate manifest | COMPLETE | `docs/WP01A_*.md`, updated `docs/*`, `HANDOFF.md` (`H-013` preserved), `docs/WP01A_CANDIDATE_MANIFEST.md` |
