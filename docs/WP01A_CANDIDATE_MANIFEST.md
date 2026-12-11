# SecureScan 3.0 — WP-01A Candidate Manifest

- **Branch:** `wo/wp01-execution-infra`
- **Parent Review Commit:** `5e9f1d8593f4fca42bcd7030af75721e536375ea` (`5e9f1d8`)
- **Preserved WP-01 Commit:** `3f4f50ad24b43e89d9f4c70a1177bcfb173edbff` (`3f4f50a`)
- **Changed / Added Files:** 51

| File Path | SHA-256 Digest | Bytes |
|---|---|---|
| `.env.example` | `1a3757c6c685d344ba336e1f7b5ee8720076bc35a761f0cd2a4a75e1563556da` | 3313 |
| `HANDOFF.md` | `4885e1dfe54e8854f9079be37624b467320f67faaf69c20b0599a014498f7356` | 9225 |
| `WP01A_EXECUTION_CHECKLIST.md` | `83488957e9553a471581634e762fb322dd6037b9b06cec0e48e9d76bb6204342` | 3169 |
| `autonomy/PROGRESS.md` | `3954887691cb81b4ce27051fa7440d4f4ea7cdd215403ade13a21452cf3d10e9` | 13581 |
| `backend/app/core/assessment_execution.py` | `b8ecdb5a735b5c80db3ce75f0de6dabf44e0290f8c410d9dfa97a1ea74786c6f` | 4383 |
| `backend/app/core/config.py` | `ac2bfcc05b0923c2bb4c42e0b88c30f52a6c9a3e7b58f89243dd0727d7f6b4b3` | 8887 |
| `backend/app/core/safe_fetch.py` | `e11ba956ef7374914d391e4dc5e22c0fda11a6e28920f062a8bbedec93b161e0` | 16310 |
| `backend/app/dast/backend_tester.py` | `48d781cd6f1f179d010c102e5f9ae25b588ec40aae48e0ea58e5e2a6d1da2c63` | 18958 |
| `backend/app/dast/crawler.py` | `91dd78b6e62a4f90c09d8612e6df9fb06fc1f08edda998872e869066455f7a53` | 7642 |
| `backend/app/dast/pipeline.py` | `b1d6158eea3f37c19153e6d7143ee4212de925f71e3c9d70a4fff1d3b95dd060` | 10872 |
| `backend/app/dpdp/live_site_audit.py` | `8f53789c80e33dfa422ba7b87ba3601da91c0d3bba99a0eae63e450ca64c1d90` | 9713 |
| `backend/app/execution/context.py` | `28395f358c9cfae4eb633998cb3084a141a0002da6836ddab245c572aacfbc23` | 3661 |
| `backend/app/execution/leases.py` | `70d1b309d0a9c97e1e537b5a97f8011377688977953044b35a6e528686c87416` | 7427 |
| `backend/app/sandbox/base.py` | `e933b807a55ea062f6acbf6ab379bec626fcbccb80b0d560e7ef271ac4e3911d` | 2169 |
| `backend/app/sandbox/bubblewrap.py` | `fa148afbe949037c08a151b70265327df54c817787a3abfe6e688298072d0a2d` | 4653 |
| `backend/app/sandbox/docker.py` | `506933f7985aedfd816e01dd0216f8e2f83bf10aaaa9d7b95d8f6cc2ce9df0bf` | 15374 |
| `backend/app/scanners/database_runtime.py` | `75efe7e377541aa918cd9a1f3779329e847587c812ec4c7b9c6c87966a3fcb5e` | 11619 |
| `backend/app/scanners/extended_tools.py` | `813bad4f616fd69fca6a20f40cd13cb044025da8d153e51bc28cbec51ce33947` | 57465 |
| `backend/app/scanners/httpx_probe.py` | `9fbb3231cb4ef6097f86b05f1cbaa856ba06cb78feb7c371b610b4df38710d63` | 10029 |
| `backend/app/scanners/nuclei.py` | `43c2a3f57def58fb3334b5e22e09a7c724c985245d32cd7670603d36d56a2525` | 9756 |
| `backend/app/scanners/osv.py` | `bd1b4e5e121464661133f6a3dbc59a4075a0b62ccc0911738288f7508ad6a0aa` | 22862 |
| `backend/app/scanners/perf_resilience/e18_lighthouse.py` | `241236104f3e0ba6684897330875f52849ab17892ef93ec300c306487d2c6ef1` | 21710 |
| `backend/app/scanners/perf_resilience/e19_axe_core.py` | `487ee6adba7b3268193ea1f3c29ba81d105efe019e90b6722a9f0e433e69f47f` | 18488 |
| `backend/app/scanners/runner.py` | `874f0263b5c2cab5427c489927fc80bcfe6eb9167ffc1aaef9784891eb41501f` | 10316 |
| `backend/app/scanners/trufflehog.py` | `8efe4994ee2814fafc678f10bdef8cc79e214fb9b4a1467c902aef602a12dac1` | 24192 |
| `backend/app/scanners/wave1_tools.py` | `263d9ed60b210d0bc8dd3575b3bd6f80cab0590052853d6f8472ec8c50362b44` | 106648 |
| `backend/app/scanners/wave2_tools.py` | `291d47a137091fc48675f391d55d9cca8805e0277b787d4d19d9385fcd35675c` | 42970 |
| `backend/app/scanners/wave3_sidecars.py` | `a30c5750a19455c519eac054610ff7a0d8469b85917db26c7bff3565d3feba28` | 56935 |
| `backend/app/scanners/wave4_integrations.py` | `12f7cdada5e7e26cb1dd77d93edbd211479ab547774db72c80b5e797c27a2b41` | 34645 |
| `backend/app/workers/audit_worker.py` | `bce9e523db30cdab0f97b581ba5c743599755baf239ea72a15f25bae80d30689` | 60485 |
| `backend/app/workers/supervisor.py` | `a6e1400e3131b294e7895019984abef08babacac8a7eb306bb4e058c958f9d02` | 9204 |
| `backend/app/workers/worker_beacon.py` | `db59ed3d42a19019b9afa35f17e5dc4f6f65ea2405ca1ed71cf98fc37627b475` | 3248 |
| `backend/tests/integration/test_phase015_blockers.py` | `f8554268755226f273cdd283ead5cdb52cc98c136075d0ad19c9a1af46fc5a24` | 14313 |
| `backend/tests/integration/test_wp01a_lifecycle_and_recovery.py` | `4b3a2a441b0cd2340c61567233ff76fe30d3e090b4db7f19c2c99eed54abfd28` | 13348 |
| `backend/tests/unit/test_live_dpdp_and_combined_audit.py` | `cd52f69cbcc6fb11f1625e3fda0e8aa037aead0e0dfc9ca84f111935d021cbbf` | 7990 |
| `backend/tests/unit/test_wp01a_security_remediations.py` | `c6dedd09028cf027bc4a6c06dbe3dc3c1f476161733178d98efe4df8d2d15b8e` | 17666 |
| `compose.yaml` | `7528f3e64549a3871b41c21fa2a69f4e3d2766db0360cb3f69b4f6ce8e4215f4` | 5427 |
| `docs/BACKUP_AND_RECOVERY_GUIDE.md` | `19bc75dd9dc1101c26bdf32a83563c95c11118437d199ef262adf21c2ed85a46` | 3491 |
| `docs/OPERATIONAL_RUNBOOK.md` | `b652b07204246e2ce30f36cc445fbdb01b9eeeefac95058fe12070e6a3c2c20a` | 3222 |
| `docs/PRODUCTION_DEPLOYMENT_GUIDE.md` | `0c1db55ab4567c7fae7822f5e7c4b303aa8f8b63de075f8eac5445edacfdcff4` | 4637 |
| `docs/PRODUCTION_EXECUTION_ARCHITECTURE.md` | `d61c2015c6620042082b3a3f52141ffcd32aef91456db115dd783d43ebeb1ff5` | 4872 |
| `docs/WORKER_ISOLATION_CONTRACT.md` | `5e8a183b63a953a5b2ae289ca1f539c526a45672e0af393fab13cf48ee2b9d51` | 5419 |
| `docs/WP01A_OPERATIONAL_VERIFICATION.md` | `62ad297411b553f6578154f65c2b5b9f000d40b0be2df0012c9e221662d484b3` | 3243 |
| `docs/WP01A_REGRESSION_RESULTS.md` | `28144675e5b0018e4f254e91d2992b7d85f5763633f0b13165876e9119d382d2` | 2671 |
| `docs/WP01A_SECURITY_REMEDIATION.md` | `1f9ad37cb53453c272cd1c99c487e55a077544c0d83da366f219ef285c395fdc` | 6973 |
| `infrastructure/compose.yaml` | `2f261648b00d87f3dde0c49e40393734e54a8e94769c157b3e281f7157e28ae5` | 5796 |
| `infrastructure/docker/static-worker.Dockerfile` | `00c08b2db7c1f61b2112437a200a290225c3468d369f5f662a6fb5bc2b28c390` | 1804 |
| `infrastructure/docker/worker.Dockerfile` | `7a8fa01e508603eade0e51996f22b9ecf7080a3dd40f245361fabb9324340d77` | 1294 |
| `render.env.example` | `33c19afefe9b9669912d01cb718b5bd0d86eb4cccedb555edd8993f61cf0ac32` | 2722 |
| `scripts/backup_restore.py` | `29a2133d6259a0d6c6ccdb52cd142dfb3a7a43063e111c597e022d76111fdfd2` | 10189 |
| `scripts/wp01a_live_verification.py` | `fa2ba42f8ef4ce64fbb1e2063a1c802abeb49f2a31c03f22077f4d8b6ab24250` | 14875 |
