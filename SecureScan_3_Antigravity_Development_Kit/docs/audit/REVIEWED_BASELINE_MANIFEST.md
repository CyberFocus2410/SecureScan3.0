# Reviewed baseline manifest

- Worktree `tmp/phase01-blocker-fixes`
- Branch `codex/phase01-blocker-fixes`
- Original baseline and current HEAD `a5b56e632c76540a379eca288a2211658e7553f3`
- Verified migration head `008_evidence_indexes`
- 102 tracked modifications and 20 relevant untracked files
- Aggregate content digest (SHA-256) `f336164545eddf8da11fbb8327be99eae6809303887e692ff723b2ac49b5b292`
- Prior Phase 01.8 reviewed input digest `8fcab513afc88d7fcfb66b7499d8d32bc2b7505c03eb0f6125e20d4a96cb8f8a` across 119 paths
- Implementation disposition **READY_FOR_FINAL_CLOSURE_REVIEW**. The overall baseline remains blocked pending independent signoff and explicit human approval.

SHA-256 file values cover exact working-tree bytes. The aggregate hashes UTF-8 rows sorted lexically by repository-relative path. Each row contains path, status and file hash separated by single tabs and ended with LF. Obtain the tracked paths with `git diff --name-status --no-renames -z HEAD` and untracked paths with `git ls-files --others --exclude-standard -z`, and restrict them to the application, configuration, migration and test paths listed below. Use the literal status `A (untracked)` for a new file. Local credentials, virtual environments, scratch schemas, isolated test data and unrelated files are excluded.

[Current results](PHASE_01_9_REGRESSION_RESULTS.md) | [Implementation traceability](PHASE_01_9_FIX_TRACEABILITY.md) | [Phase 02 handoff draft](../PHASE_02_HANDOFF.md)

| Repository-relative path | Status | SHA-256 |
|---|---|---|
| `.env.example` | M | `c0d6d9bc47ddb2a74b51d508d42faf4d4052949b25bc0c1367fecca1edd29a45` |
| `backend/app/api/v1/admin.py` | M | `835d406ef1859c692545a5598580784196d0adc27cc5d033b659f065c2105588` |
| `backend/app/api/v1/audits.py` | M | `caf675ef7e00bd306787868ceddabe517da234a448ed7a3390f27fc4f76af4dd` |
| `backend/app/api/v1/dpdp.py` | M | `b2851b044c63fcddaa5af30b3010d39ebac225d62290bebc6379a9c2d5aa1ae2` |
| `backend/app/api/v1/findings.py` | M | `f9789919bd04ca37c7637a0d0671d4126ea45bbc2b1ba44cdeb078b0e44178ac` |
| `backend/app/api/v1/health.py` | M | `cf08a4c4c07bcccc6d10dc8d5ce3931fc8d9b6607f1d3bdc39540b0281a1d09e` |
| `backend/app/api/v1/reports.py` | M | `b65c8a3d900ea4a122f6312785897772b7b3976ddc3dea4fc4afe4f64ec61d73` |
| `backend/app/api/v1/repositories.py` | M | `037b96753817459aae996d286fa8df09ecc89e259c7aea3aa340596b10df8580` |
| `backend/app/api/v1/security.py` | M | `2abd7655c49d81c1b293e0efdfd8d5c0df9c7672942a68af8f003b77511c33f2` |
| `backend/app/api/v1/targets.py` | M | `de755736fd873361dad868f89498ca3c5f927f8ff16f150d99c50d39b2c92147` |
| `backend/app/cli/ci_gate.py` | M | `8e70215720f940ec58608a5c5c8a07d1cefd380d30708b64cbe02e0e83207a8e` |
| `backend/app/core/assessment_execution.py` | A (untracked) | `dea675140d9a1becb336e35abe3e3aea70eb7c77f5e7d6c23777359bcd240337` |
| `backend/app/core/config.py` | M | `bfb39128e32ea7c92ea107a031a9c48cc8630896cfea1e6382e70ca02258e342` |
| `backend/app/core/domain_enums.py` | A (untracked) | `b96ce5c8e872e41d6f857441159a36dc718567433424d1f8789e8655780b8c9a` |
| `backend/app/core/evidence.py` | A (untracked) | `7ce78139c027c4d4aaf8b2079cfb2e4c2a156b7a34ec646a2af697344ed6f736` |
| `backend/app/core/rate_limit.py` | M | `3d534eda9108d97cddcd800b1753404ba886795e762305d1f409040e19185d87` |
| `backend/app/core/safe_fetch.py` | M | `7db726ad8afa93e7464bca768a80cfa1c0d9a930227bbefb3d59c2687688263b` |
| `backend/app/core/tools.py` | M | `094e00021750410451a279c01eff068383548d7b5162c16425917b1792eaee24` |
| `backend/app/dast/pipeline.py` | M | `62099d640e54158b65631aae260efa17ceb19008291d11af61c7d6ec40dfa086` |
| `backend/app/dpdp/consent_policy_audit.py` | M | `c99c36a9a4094ae907feaba381f4c816be7e0a58fbe8c334dd4450c87d988633` |
| `backend/app/dpdp/evidence.py` | M | `6069140ca5fca716039ff4bd736ccb413029a21906630db1e1f60d8b237044b5` |
| `backend/app/dpdp/processor_inventory.py` | M | `42a0a60e9078850083338b8d79348c77e513b0dba15c0257a83a63c2e2c935b7` |
| `backend/app/dpdp/readiness.py` | M | `0af7ff4c60c7776dfc61c3b18544a65d39a2f3172f0bd6a76dc3ad93c546ba5c` |
| `backend/app/dpdp/retention_erasure.py` | M | `ab0273e4869853c7019102a232c18dbd0d82b7c06b29080040fb31f58f3b2da0` |
| `backend/app/main.py` | M | `f157d8dc036eb754ddb4a5bcf4c6255ad7d0e072063af0ca2bc7762e98408da6` |
| `backend/app/models/models.py` | M | `8d118168b5ee553e1983776b2d40b1071d1943f6cc3d3570372c8422d26878ef` |
| `backend/app/reporting/collector.py` | M | `4aa2716aab28ca930d1d48031d877984578a58849246c416093db52aa4909d80` |
| `backend/app/reporting/markdown_export.py` | M | `89da99dd9353e3a788cc2f9245ba82fe6762d110bdf62a771c02d50f16e678f0` |
| `backend/app/reporting/pdf_export.py` | M | `eddda3f53348d757084dea78e179cf5e8d8bc652c9e6f202ebba1afa1544e845` |
| `backend/app/reporting/sarif_export.py` | M | `e0e343b70aad7a6688369653661ff813aea9572c2349293e123380c252e7ed18` |
| `backend/app/reporting/templates/report.html` | M | `c97117e85d0ab6edfdcd3e503ea7780fae3a1584a72e385eea16268b0e0e8937` |
| `backend/app/sandbox/__init__.py` | M | `2e9359e08d5300442127a5114ac09af26d890df5c096b440fd8ef4cacf2b9f1a` |
| `backend/app/sandbox/hosted_container.py` | M | `21cc0d95c8691f615cd7377d419c1e6839200379f252c985b6e520526ad0d172` |
| `backend/app/scanners/bandit.py` | M | `b1d479ca7ef34b639327cd2de4a69542602ea3a2cf1a0e8ed5e819d9a17f5651` |
| `backend/app/scanners/base.py` | M | `58abb98a8cbd4705d313a2c15a1035b2ebf521f0d84f814009aa287ce4025025` |
| `backend/app/scanners/gitleaks.py` | M | `1bf049699abab39b92861486bc30626543b5795d737c5e620199fb272698ca1c` |
| `backend/app/scanners/iac_config.py` | M | `ebf1dfb79be3ed6598a08a67439e22896bc773679839abff036158e3d0e83e5e` |
| `backend/app/scanners/osv.py` | M | `15bac8f2a235e1a4d966f165a2451c8051a0e6cddfe18ddeb1a71e057e0d2c5a` |
| `backend/app/scanners/runner.py` | M | `09a0250c9064f2c42e78ba05041555e650c0dc6beff5b0b26953b67101a789f3` |
| `backend/app/scanners/semgrep.py` | M | `cdd09be3a33475bf95c96cd481eff385dc1a228bbccf81662b1369201f2f4948` |
| `backend/app/scanners/trufflehog.py` | M | `4fa85154c2602afaa41c9c02c07988761cfd9d0c4a4d724c92da8565d28fb715` |
| `backend/app/schemas/audit.py` | M | `503032b72fae9111594bb7048ad910035eafb5c78ec2f1f17c9aef489d6eb1c7` |
| `backend/app/schemas/control.py` | M | `02e6c47e5b848a8257e3e6372fe46b4d1dfdcb636c929d1515b9f0b823b4293c` |
| `backend/app/schemas/enums.py` | M | `8d8e173477ae80773a304e7d7eea512cfd482c592812ee829ff6de0dc76c8f45` |
| `backend/app/schemas/finding.py` | M | `6118d98ac50bebcb1bca257e5163875a57538c92977935230bd1ce38c511a12a` |
| `backend/app/schemas/report.py` | M | `35f600f0dc468ada64ad39fbd1ef69bdd364274b8b973d37289022f414f49d59` |
| `backend/app/schemas/scanner_run.py` | M | `3d805846295cb849be4f2f0403df3b08cb126c781b6f4a839b3220812792a643` |
| `backend/app/schemas/target.py` | M | `52a34f98c1efb8009cdd114ace47e9e4b372514acd7a462d1a170748d0d6b152` |
| `backend/app/services/assessment_outcome.py` | A (untracked) | `8add18b96ddcdc44795d9b63e3c3d1d712105f17a08d5ec91c555bf332a4c5c6` |
| `backend/app/services/dpdp_controls.py` | M | `6b95a983bd6cae1fac85a21722f70ef7b1d40e674211281b52dc6e90b9fa3bc2` |
| `backend/app/services/evidence_provenance.py` | A (untracked) | `8faba0daedb921c6076d67bf4c5dc007fcca3fa81e48b73a1cc891f2cc7906f8` |
| `backend/app/services/github_import.py` | M | `d902b7e32b5830eed9bfa5f894f33552da6335173c113717181f267b48ea0ae3` |
| `backend/app/services/github_pr.py` | M | `6b23c1130bcdcac2e63b927d44c6f90dddc2e1fc16100e8f0781db113e451f20` |
| `backend/app/services/github_pr_comment.py` | M | `f435c20797dab7a7b5df60cc422b08eae636d631358ac259e2755908a99aee75` |
| `backend/app/services/normalization.py` | M | `be798b38e41ec53014e74f98f71d19ceb6fb560efe2c2ecdc74a2fe2d763e5d9` |
| `backend/app/services/repo_upload.py` | M | `d3d4f85bc6931989110240d1e6826a8d4fd62001fff69801079e40defe469143` |
| `backend/app/services/reports.py` | M | `e4fc38a8f016591422ad216d5621840722327d7f7dd622f3f019535219d667eb` |
| `backend/app/services/sbom.py` | M | `246f122a4b6e108c9d5dba0b0567a6ad13007173a0fea9da9490f99744973efe` |
| `backend/app/services/security_controls.py` | M | `4556e2f7156acd094f3a66085091f99ecca1f128c1fe045d687a9cdec1698a23` |
| `backend/app/services/targets.py` | M | `ff37da0b460733bdee90726f187a037528f5d5c9306082a499b88c6a7678e443` |
| `backend/app/services/tool_doctor.py` | M | `6d28efc7115f8d41463cca5e6ccc49b5fbe559626b9c090e633dc0faea90c43c` |
| `backend/app/services/webhooks.py` | M | `a7b555b9c67bf9a76fae19fc563bb4ac52047bec8722952efc511aab5347b2ac` |
| `backend/app/workers/audit_worker.py` | M | `c2c52448c21ede9067587d9934d85b219f8779011d84116e6edb3590a803cf51` |
| `backend/build.sh` | M | `4015d33d98df25619f8d8e4fdabf88d85422eb7c60f0baf78f32d010e9f2c760` |
| `backend/migrations/env.py` | M | `d3aa8346468f0c7fd8a7d01159d9f3b3c18ddc2719af01297aa393198c3652ce` |
| `backend/migrations/versions/003_add_unified_findings_and_targets.py` | M | `31dd5daf96808f9ae36ab718131206c19be7d5ba42af0a20e569f15fdfdbd532` |
| `backend/migrations/versions/005_repository_access.py` | A (untracked) | `8a0a6973b30be1bf746a262642fa6459492f636163d60563e4a6efbcf45e7681` |
| `backend/migrations/versions/006_evidence_scope.py` | A (untracked) | `5eba57835287f171ebf2d8fd3f60933ae31dbd8eeea8ae71a836aba524056072` |
| `backend/migrations/versions/007_audit_target_fk.py` | A (untracked) | `a83762a73301b03be31c9b87c88c558c405025367ebb2149dc66c13699424878` |
| `backend/migrations/versions/008_evidence_indexes.py` | A (untracked) | `3103739051b13fb6b77486d0f32d0a6f3c3057019ba98891e5bfe8238b1945f8` |
| `backend/requirements.txt` | M | `e127673ca319fd8b97acdb2a241e73b91ff4b7abed3267989014b719695ad6f2` |
| `backend/requirements.windows.lock` | A (untracked) | `d7f0bc4f6d825fa9f3e13c9e0d8631827cf09f2f76ea5cce6389904830af2b11` |
| `backend/scripts/install_tools.py` | M | `ff3f7b8518eee8fb60c0937184bafb03c756c5b72c888fdf65a7d68372241993` |
| `backend/tests/conftest.py` | M | `ebd5d4acc4688df1c49a715456d3731523ab2dfb9e5f2b37089c7affa418e7eb` |
| `backend/tests/integration/test_at09_at14_dpdp.py` | M | `a246bf744e69db46abbe03c5addebf62e973ac0f8659ffcc4c295a57383f6be7` |
| `backend/tests/integration/test_audits_api.py` | M | `863492ce2bac2f4053e2eda44c322da91301a09cc7522f15518a14dac1b1f7df` |
| `backend/tests/integration/test_dast_pipeline.py` | M | `bef04c9fdaf2a28f5a6254e681c5512d9c1226489cde1273f54605c25169a6dc` |
| `backend/tests/integration/test_import_at01.py` | M | `28c8bdb404b20a9d4f5a43b724366b77caea9c64644ddb2b608abe872fb6ec8b` |
| `backend/tests/integration/test_phase015_blockers.py` | A (untracked) | `e846cf2d8ac75727fd307642466d0320f9ea1ac9c6ee7efcf77ceb60ef7d2728` |
| `backend/tests/integration/test_phase017_invariants.py` | A (untracked) | `c045f27aac63de1ceece51a733397c2c4de7eddd9628dbcf3b289b9351203d8f` |
| `backend/tests/integration/test_phase018_evidence_references.py` | A (untracked) | `d5f382a656e8f0025db877a6912552a6272e654e7d8abe8e11b62c0cd3e0d725` |
| `backend/tests/integration/test_phase019_closure.py` | A (untracked) | `4e5a7cdadc992cb80e1733a7122be824efe1baee82883d38c45e779302ca4c0c` |
| `backend/tests/integration/test_repo_upload.py` | M | `22f985fb54e8faa451c25443e0d7a8d138afeea003668327fa937b9f3f1bb30c` |
| `backend/tests/integration/test_targets_api.py` | M | `c54cfc57269b41e8b7ca342e302df1e5d4242a96fec9599097dffc8024573326` |
| `backend/tests/phase015_rq_smoke.py` | A (untracked) | `22e895b40f9ceb7c03bbb7e5256043166e009c4e3217780ff5286712038051c9` |
| `backend/tests/run_baseline_review.py` | A (untracked) | `6a6e3c060e5fefe2928278afd46401e2c189eb2c84ef7ad67e9406afedb4680b` |
| `backend/tests/unit/test_adapter_contracts.py` | M | `66fef625a5412d098d6c40595f1963ccd938551b5dcd69165e1897a797f99687` |
| `backend/tests/unit/test_baseline_integrity.py` | A (untracked) | `0905ecd7288845ebf4912bc6b43ca909bca6518d8ae856c67e4c88e1c6ac0ef6` |
| `backend/tests/unit/test_enums.py` | M | `e11b1149530ee459f0ef64d5b86d7f709407b2e48152e0004f467a6ae2b8b34c` |
| `backend/tests/unit/test_health.py` | M | `34b8791971b9e3d82ef9f7d99ef65e039c902fd59f8ddf603a5348b8ffa135db` |
| `backend/tests/unit/test_migrations.py` | M | `fd3149ce8474f2b02dc2b94235527e372a4eb415d4e7acc8feef6bd27321a8d2` |
| `backend/tests/unit/test_sandbox_backends.py` | M | `c0ce336247f9f9e401a44a060a74a2cd48ce043a3e7888088b93874761051179` |
| `backend/tests/unit/test_security_controls_mapping.py` | M | `4be2415f9c1603877d26b40c65cfd6489b88e0c0a0735e229d7d1519dcbc7514` |
| `backend/tests/unit/test_step10_dpdp_engine.py` | M | `46bded84ceabfd9d1a13af1b3183d4c00498c0f35af1683fef30c9a7e03358c4` |
| `backend/tests/unit/test_step12_risk_intel_fix_pack.py` | M | `fefb4247a10a25e015fc60417f501d2bc00cbec5f4b668f91acebcf0626f5c07` |
| `backend/tests/unit/test_step14_frontend_api.py` | M | `e2b2f944560ed15e5bea91e4edf685c4b859e64e0d234b453ef0dc18e5aa364a` |
| `backend/tests/unit/test_step15_continuous_security_ci.py` | M | `ae9f31623ac906ae155f3f0d8e9503c0d896b226ff1ae14163eeac6e385d250e` |
| `backend/tests/unit/test_step4_sast_secrets_sbom.py` | M | `00f51ecddb011db0ed52f0ad737840a4d64e57c6ed2713f6156de99d0be777c2` |
| `backend/tests/unit/test_step5_iac_cloud_config.py` | M | `23190d0c97c8b6c4132a6b45da4389ae6632c0be2ac00301c5d659c5b61bbac3` |
| `backend/tests/unit/test_step6_database_security.py` | M | `aaf3125df65212446b1da1d67f87758b89d65aae4ab9c2e22dc20a8563c9cbb2` |
| `backend/tests/unit/test_step7_dast_engine.py` | M | `9c756a300da9fdb145493f49cae5e70fcaa62dc3c2bc523ae1871622c9cfb497` |
| `backend/tests/unit/test_targets_and_unified_findings.py` | M | `1ecbc43044fa2c59c5804fbc61b2211df10fdd77e9aad3bf3f737934049d8c53` |
| `backend/tests/unit/test_tool_doctor.py` | M | `939f2122d9e0641c44bd637749ea2dc68fafb8b13b13a2fce266689be5649a2a` |
| `compose.yaml` | M | `cccdbc63096ef0c1eaf2417a1e5cd3d63c302c74a2a96b943747c5a57597eecb` |
| `frontend/src/components/HistoricalEvidenceNotice.tsx` | A (untracked) | `00aff2ba478e99d081ef3ca2107b9951eef92795d0decd61d9af8bc4fe51f6c7` |
| `frontend/src/components/ScannerRunStatus.tsx` | A (untracked) | `1e1a2e1309fdedf30a22199ed8223be068c26a52045c98085fa802d14bffc5b8` |
| `frontend/src/pages/Admin/ToolHealthPage.tsx` | M | `086ec7d9b20558c1e89add863e873c8055acb89ca4a2f89efabef055b47a1b23` |
| `frontend/src/pages/AuditProgress/AuditProgressPage.tsx` | M | `250f34930a822bc27b64149ef07f8739aa89a4b2717140c9a1432de2d7423424` |
| `frontend/src/pages/DPDP/DPDPPage.tsx` | M | `dfb08ac421049856e1034504f2b2dcc990d153f5ce0bfbbed7e410979b4e0897` |
| `frontend/src/pages/Finding/FindingDetailPage.tsx` | M | `abd698319f3d57acef4296713da69fd3239bb58ca3d6b15e4b3432e113af4cd5` |
| `frontend/src/pages/Home/HomePage.tsx` | M | `7fbbed60a6be8ddaec94c794860333d2fc06f0b920be6e2bc8d42fc1efeb02c0` |
| `frontend/src/pages/Report/ReportPage.tsx` | M | `cc488c73a42c19bf4b9b637d4347fe1f4ec9edd488f99476d57fd5e046d8691f` |
| `frontend/src/pages/Security/SecurityPage.tsx` | M | `da5e55a35afc1d877b24048f28cbdcbfa4df7f0bc526411f94978b955ac0e585` |
| `frontend/src/services/api.ts` | M | `071e65fa330921b719cc72dad32ec1b609df4af5b99f32b44f67da55cd1f2a12` |
| `frontend/src/types/contracts.ts` | M | `02423888b428b6b0b82634dedea919d9e4c00e4bde5fa20804fed82ebcf519b8` |
| `frontend/tests/phase015-render.tsx` | A (untracked) | `76f94b525bc06a8ca99bce8f5fedec86d593d3088aa5dc4d4fd5c9150df76f8d` |
| `infrastructure/compose.yaml` | M | `b329c8bd1ce4210268dae3aab79b92a1f6fb4cf4786c105240e462132a7fd0e0` |
| `infrastructure/docker/backend.Dockerfile` | M | `3bcd99d0bf6fea8b27cccded4699b5509078b816ef2a2d77cecab2bf677cf501` |
| `infrastructure/docker/dast-worker.Dockerfile` | M | `7cb18cbfeede73388a0a2bccde30e078f10a4600457ecea48dd9d0ba358fcb3b` |
| `infrastructure/docker/static-worker.Dockerfile` | M | `9e96affa24000f8f6ea4b62de822f23dd32f3a78bc40aef51ba4e4ed73ac0ccb` |
| `render.yaml` | M | `4cac998f56159a0d39ab54384bb7d4ec983acf4f700b9b7ad4fc49117ac4c8d1` |
| `tools.lock` | M | `5e508c98964bf1b53b349d45da0c4d9f0e4497c7b4d3cc91626f0ef6e5674ee6` |
