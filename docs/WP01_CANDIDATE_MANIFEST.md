# SecureScan 3.0 — WP-01 Candidate Manifest

**Branch:** `wo/wp01-execution-infra`  
**Base Commit:** `d2b4391`  
**Generated:** 2026-12-11

## Changed & Created File Digests (SHA-256)

| SHA-256 | Path | Role |
|---|---|---|
| `2da8f10ba6803c17c01649bfe5cfbd6664d9efe8e39d65c34dd065b3bd53dad8` | `.env.example` | Fail-closed sandbox & role template variables |
| `84de84e2a4885abf8ba7186aa700f8c2bdb75fa413fc8a3906ce3d844309c682` | `backend/app/api/v1/admin.py` | Operator-authenticated `/api/v1/admin/operations` telemetry |
| `f5380e6b9693e62880667680fe17971877d3b1b8cf3db20e088c83c88aac42fe` | `backend/app/api/v1/audits.py` | Cooperative cancel (`?cooperative=true`) & scheduler enqueue |
| `e128301cba15402ac994679190c73b2d652e21d3b54ce112cd7b46b5f124d7e7` | `backend/app/api/v1/health.py` | Control-plane vs assessment readiness & safe queue/beacon telemetry |
| `1e5f01b3ff672a1611b8c4faa9bfa0cf5a292cfcf82d5c736f6b0406b7b17d4e` | `backend/app/api/v1/repositories.py` | Tenant-scoped upload staging directory resolution |
| `c018e834314b68e6b06fcdde55805fe908afa252f50ae02fdb8099bfeb5a9810` | `backend/app/core/assessment_execution.py` | Production fail-closed gates & API vs worker beacon check |
| `251b6929c81af5f2ae9ece63c5a530e386e9027a56afc14efeef177c26573812` | `backend/app/core/config.py` | `SECURESCAN_PROCESS_ROLE`, `WORKER_HEARTBEAT_TTL_SECONDS`, `validate_production_settings()` |
| `6c8617e078c874ad078ff7a8aca361965a304051a94e5963dbdcf19cb61c5fb3` | `backend/app/core/storage_paths.py` | Canonical tenant-scoped upload, worktree, evidence, and report paths |
| `817e0529f32a48678f3438669e128a912057668067bc15e285454902f3824f3b` | `backend/app/main.py` | Startup production configuration violation logging |
| `f40c1bb8ac9f183cc1f9f97c3584f5ffd3f34ff57b9b3923cf3b08b39ec1a745` | `backend/app/sandbox/__init__.py` | Production fail-closed check in `get_sandbox_engine()` |
| `87088fbf766b6027f1dcaf0785ad4ebb46ba800322af8eb3102d6e25fabaeb0f` | `backend/app/sandbox/bubblewrap.py` | Added `--die-with-parent`, `--new-session`, `HOME=/tmp` hardening |
| `e1aba4b0eaa4adc96a38132129b2afbe7e478e10818e50166588099c86ff5604` | `backend/app/sandbox/docker.py` | Managed labels, ulimit, strict network mode check, orphan container reaper |
| `862f9db6903ce456c48aeb74e16960e5100bb43e614be4bf9a42404bf1746a2c` | `backend/app/services/github_import.py` | Added `-c core.symlinks=false` to clone/ls-remote commands |
| `665c84ad2151deea223fc7bc6852deb81a071eb840bfd775e8aef9be1e57df06` | `backend/app/services/reports.py` | Tenant-scoped report directory generation preserving path containment |
| `465ff1df7c84b43e932a5771c7ec5144b23775eb725b9d0dad1aa0dadc3a2117` | `backend/app/workers/audit_worker.py` | Leases, cancellation checks, container cleanup, `ExecutionReceipt` + `TeardownLedger` |
| `cb49fcacc8e00f934028be6cb44100c78319539ec98d2ebf0585166215abecf3` | `backend/app/workers/supervisor.py` | Isolated RQ worker supervisor with startup recovery & heartbeats |
| `b49ee3c850cff61bd7e6eddada1cc8c0014a9855323685000742ffdce55be035` | `backend/app/workers/worker_beacon.py` | Redis heartbeat publish/list + RQ backlog depth helpers |
| `785b7b07e472076ebeb77b7ca1120350b909aad6e7ffa1a2dcbf751144ee68a1` | `backend/tests/integration/test_wp01_production_execution.py` | WP-01 API/worker/tenant/persistence/Docker integration tests |
| `a1a8b781a4237c37ac4dbe71fabe4635849d21b5435baf8908ed271aa11ca6e5` | `backend/tests/unit/test_wp01_lifecycle_and_hardening.py` | WP-01 sandbox/lease/quota/ingestion/redaction/backup unit tests |
| `0fa782e6662aa5f50e0ab993d529b6a244e5590557162e4c3300648e449e3c45` | `compose.yaml` | Separated API & worker topology, AOF Redis, shared persistent volumes |
| `b903ded2cd74c732fad4c334561f1f2d23012c469448e559a01fac83bd7fe7e9` | `DEPLOYMENT.md` | Updated deployment guidance to require fail-closed isolation |
| `8ce53b6385a273046e88d2c30d52e0b4e380b3ac81cf7de78aeb766b615db8d1` | `docs/BACKUP_AND_RECOVERY_GUIDE.md` | WP-01 backup and restore guide |
| `8bd2b0f226d53f81d68639840d55f12ad67d52d1b66bec04ea60b0c63a4faa2d` | `docs/OPERATIONAL_RUNBOOK.md` | WP-01 monitoring, triage, and operational runbook |
| `0ef891031b0199329ee858f894bdfa2b99cc7c0e52c1a50f4eb85ca5047c7ef3` | `docs/PRODUCTION_DEPLOYMENT_GUIDE.md` | WP-01 deterministic deployment, TLS, sizing, and rollback guide |
| `1f4218986f32b4b2d4f10dfde4db57bb32bad2e3857fb8982a40fbc46912cb21` | `docs/PRODUCTION_EXECUTION_ARCHITECTURE.md` | WP-01 control-plane vs execution-plane architecture specification |
| `d45875290706d6cf97ba88cc913ea8a2d0bc6ee19c671c7da3914097b1e3ca6a` | `docs/WORKER_ISOLATION_CONTRACT.md` | WP-01 enforced & infrastructure isolation contract |
| `277af7fb4371eb3003fdc47160b987895e83f0017fe0ec7a6ba49327f00d9823` | `frontend/src/types/openapi.generated.ts` | Regenerated TypeScript OpenAPI paths including `/api/v1/admin/operations` |
| `acb9da5eba7ee6dc899d49bed97b0140faa5f1d5b2bcf0b7a4b9d02208561431` | `infrastructure/compose.yaml` | Separated API & worker topology with Keycloak `--profile auth` preserved |
| `b3552be277245b5b0067267037b7f8d17e4e24c978f120bb4b78a764c112062e` | `infrastructure/docker/backend.Dockerfile` | Non-root UID 1000 matching shared persistent volume directories |
| `5c75c86b1be5d121172112774a093a00ce03ad172dfca0cbaf6e42028e61b1d3` | `infrastructure/docker/static-worker.Dockerfile` | Worker role defaults & `app.workers.supervisor` entrypoint |
| `5fd7dd13f2535993c1f4ca13647812f7467fb9311d43d7f9189448df9c625939` | `infrastructure/docker/worker.Dockerfile` | Worker role defaults & `app.workers.supervisor` entrypoint |
| `2f66da5b04b0e956c7e4dc3dbd7d20710cd80095ccab13c3f9985f9569e91ea0` | `render.env.example` | Fail-closed PaaS control-plane API configuration (`SANDBOX_ALLOW_HOSTED_SUBPROCESS=false`) |
| `98d3ad76727c1b47225300f93af928419d9f98a5c947627b0f2a8786992b9bc7` | `scripts/backup_restore.py` | Verified DB/evidence/reports backup & restore CLI |
| `f7d188eaa4f31c7690efdba4dcfaf3aba7e1f7de820512e00e22958dc66397fb` | `scripts/build_sidecars.sh` | Deterministic Linux sidecar & sandbox image build script |
| `4fb08fdd042b00e3b4f3a0b33dfe82eaeef374dff1eb91a0934badd9dfebff14` | `HANDOFF.md` | Added H-013 external production VM provisioning gate (`CONFIGURATION_REQUIRED`) |
| `ba349c326b3b1cd9bd73bb98111eb9e6f8b27be3d99983371a8234f6c7ab0a0c` | `autonomy/PROGRESS.md` | Updated WP-01 ledger & test high-water marks |
| `ac6b77ee8801b8a965573f846c1e2df11fcd57db9e50cc4f0e7405b138ac9192` | `docs/WP01_REGRESSION_RESULTS.md` | WP-01 verification run outputs and summary |
| `1a88e243ec3b99570da672ac9c34113810a4d32f9e6eb94d09f0a9eb6de1b9aa` | `docs/WP01_SECURITY_VERIFICATION.md` | All 18 Task 11 security & reliability tests matrix |
| `bdb423ea209cc64fbd3278fe95fc5abac4231c90eabd7f6a4386db8498a0d321` | `WP01_EXECUTION_CHECKLIST.md` | WP-01 implementation checklist & verified inventory |
