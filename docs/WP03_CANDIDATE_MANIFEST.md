# WP-03 Candidate Manifest

- **Branch:** wo/wp03-functional-frontend
- **Accepted WP-02 Base:** 2b19e84db379a57639490bb7ea3f158834a3d30 (code c11a20e758d7d812108dbf30a535a6f45e36a26d)
- **Disposition:** WP03_IMPLEMENTED_READY_FOR_REVIEW
- **Total Tracked Candidate Files:** 52

| File | SHA-256 | Bytes |
|---|---|---:|
| HANDOFF.md | 20a94c936a735519bbfb6d4971b4c868b0d80fb80367be237cdcdceda7ec2b39 | 11429 |
| WP03_EXECUTION_CHECKLIST.md | da1ad50c4d8353cfbd1a575f634fea96ef910dcb7dfd71a21206b03f6be4f67a | 2896 |
| autonomy/PROGRESS.md | 93a9cc2d5b4c9ef482215b0efb7f0b68130cbb76db8e6079bc9de148e7167840 | 20021 |
| backend/app/api/v1/platform.py | 19bb1440c196ba79c6f43c8ca32040aa5fd2083ac4e8e08b2c0892c258e43cb2 | 34073 |
| backend/app/api/v1/workspace_views.py | fb6dce43a599b96bbbd660259527f4e76540a3ffa7f508d56e770e4a7ec21096 | 29026 |
| backend/app/services/normalization.py | 9c7d59c6818811ff868a6ddc7d5a86a2ad6f418a13c19b9a023819cf91d41ee4 | 14947 |
| backend/tests/unit/test_wp03_workspace_and_evidence.py | 252600c06807b30c7ff4edaf724a7bac8c5bf027f700384624373f52cb8c5c7a | 16476 |
| docs/WP03_API_INTEGRATION_MATRIX.md | cbe5e8f7dfc00e3fda3c0f1d53f4d4d7ef7c160427645044728fdf51276c6b15 | 3719 |
| docs/WP03_AUTHORIZATION_VERIFICATION.md | d2ef5c48dae456e86a0e703fe0174aac8768bab15f56b64d9d1322c0247b46c4 | 3679 |
| docs/WP03_BROWSER_E2E_RESULTS.md | 1c94ddb57abc7cd3efdf380004528cbb4d92c683a69d028af28631a80ac6286b | 4148 |
| docs/WP03_DESIGN_SYSTEM.md | 5bd34dea43323e514e523ee3558a2542215b9ce2a75eb3becd3fbcaae49a597e | 2305 |
| docs/WP03_FRONTEND_ARCHITECTURE.md | 80e3317c3e111452d888d7fbce9b14a44de16ab25304c61ef66b2eeec3ddda17 | 3275 |
| docs/WP03_IMPLEMENTATION_REPORT.md | 7030b9e779a934fd86ea72584190b7a8f2c7b3632de0ca1fca69909871b69dfe | 3286 |
| docs/WP03_REGRESSION_RESULTS.md | 4a8f635a971ea870f148c7a3dc24b7c3bbd526282b9c85d663e8c6dd7cce986d | 2331 |
| docs/WP03_ROUTE_CAPABILITY_MATRIX.md | 66fe75b14ace0b0a0faecbc949af32c1d5b393254028e7b69646f421b1618b1e | 5919 |
| docs/wp03_screenshots/01_login.png | dda14f4455eae701de18a812ba4ae6202fdbbe986a1f56b4b37d9f4a3ae8dddb | 55607 |
| docs/wp03_screenshots/02_home_bootstrapped.png | f9bb69875250da8182182507a9beefcebb3fc9bd47be0fdc20732d2f384cbed1 | 101295 |
| docs/wp03_screenshots/03_applications.png | d20c3e61589aca45cbda9905cc9dfef80ef5d7606d3593ffa8a1bc4867ee2756 | 95850 |
| docs/wp03_screenshots/04_assessments.png | f6089e9e62e06123824794b912ca108bd63e1c3337d223b93db8d9625159f9f0 | 84308 |
| docs/wp03_screenshots/05_security_hub.png | 86b83e66b205414bfb921aa02ef88496192e1e174fdb53884287d290d77af753 | 88194 |
| docs/wp03_screenshots/05b_finding_detail_provenance.png | 4904363b7216245c9d06a048161ca4f5285ceef1430c771cf152262eb19691d7 | 79321 |
| docs/wp03_screenshots/06_dependencies.png | 58f1a297a9bef1f3d545e9ae29cd02c2f953979d7207b3e96c0cdb8dea49c3b3 | 119744 |
| docs/wp03_screenshots/07_credentials.png | 9698d70869306ac49de7afe4d1bbe2e56b347bfa6b70114b50189038ee65c604 | 90141 |
| docs/wp03_screenshots/08_performance.png | c1802525cf7087972c6db073c67ea96649b103e785b497731626a9a3be18a287 | 100330 |
| docs/wp03_screenshots/09_integrations.png | 72dd208ca51c5b5cd16dd3ad5a37bcf982309c369874eb88d733e1035982f68a | 63773 |
| docs/wp03_screenshots/10_swarm.png | 0bc642d73c65bf144d42184f634ff1ea67e422744f783c0c642c06fab76934a6 | 100758 |
| docs/wp03_screenshots/11_tool_health.png | 2c34f5c1783828267fe845fe6aa63d378a7b2e97d0c4054cd19d6885e6af9e34 | 66282 |
| docs/wp03_screenshots/12_after_logout.png | 4afad239aebe945ecd48ef1fbd39d235347649287965ac752426c543d6adbe2d | 55215 |
| frontend/package.json | fe3188dcfffdd61a47987fa2d05b4309d8e6b37a115e16c0b97e399279b58979 | 1061 |
| frontend/src/App.tsx | bb07b87c3ce449d7304c6c57e74c08733a955abd10d3c8b2481203c5b282e0bc | 12929 |
| frontend/src/auth/WorkspaceContext.tsx | 83d401d4fb01b35e5d88acc495906fb2c8701870e85dfe1dba3e5d319b893e64 | 6641 |
| frontend/src/components/WorkspaceBar.tsx | 8230683f11a443872946f67b64b29f44b593e92bce6227e5fb0cde5fb27c1ab2 | 5144 |
| frontend/src/components/ui/Primitives.tsx | 1470d29b647876e328ae76846811dd8b8b523edb0b2556afa31463e2e97b38bd | 8307 |
| frontend/src/pages/Finding/FindingDetailPage.tsx | ccd0655c3f3aa51119ec8b493bb58936cc56904a404f9d7b8e39f74f4ea5238a | 17923 |
| frontend/src/pages/Platform/SwarmPage.tsx | 3a74b1ebbb16cfb559b1a272ac525532c39203761a5e947faee89c46c712a224 | 5995 |
| frontend/src/pages/Subsystems/AiSecurityPage.tsx | c3272063e62c3b3e804010e705e1c857a15f2f201551fd28382cdb4539999fb5 | 5115 |
| frontend/src/pages/Subsystems/ApiIntelligencePage.tsx | 388e243f38e0516c350cb7b2dd17ad999b0720b6d2849ffd67bdb768499ef770 | 5048 |
| frontend/src/pages/Subsystems/ApplicationsPage.tsx | eb199c11aa60d64cdaa32337ffc469b502d87f935797a0c2958eb1a155c6e70c | 10356 |
| frontend/src/pages/Subsystems/AssessmentsPage.tsx | 2bac4cc01682600539b91ad0d2506f0052bf14ce56acf8395d5c0c8d71da67fa | 10811 |
| frontend/src/pages/Subsystems/CodeIntelligencePage.tsx | 0dd5eb8e2ecdb9244269ca8720e0f1e0a47f806a0f7afaa15f572696a9cbcdb5 | 5256 |
| frontend/src/pages/Subsystems/CredentialsPage.tsx | f11e2ebf27e2e3451f78c29f31330f9a683a089cd5e4ae651d8f18dd5960161d | 4709 |
| frontend/src/pages/Subsystems/DatabasePage.tsx | d2aed14509950a0eda6da6fcb33e521bbda7c247221e0ea9318cfd9c09f4a66a | 4886 |
| frontend/src/pages/Subsystems/DependenciesPage.tsx | b8b24058b8d3a2ff533de698d7facc1b06525dbe901dcbc04f1d983a7bf90958 | 7388 |
| frontend/src/pages/Subsystems/FunctionalTestingPage.tsx | 5027203d01a99f0abe5af4c401cf10482fbb8176153e6fd3cd4a01e3e25cad3c | 4751 |
| frontend/src/pages/Subsystems/InfrastructurePage.tsx | 0d229369bf9555c8a99f8d9246fdbe7b8843011aded78d2372e11a11a2543fc2 | 4287 |
| frontend/src/pages/Subsystems/IntegrationsPage.tsx | 434f53d6dad940a76920167de306108139a63796a9482160c661c615cbcb893e | 4078 |
| frontend/src/pages/Subsystems/PerformancePage.tsx | 22c8b6b838a804aca95f713a5679fbf1fd908e2aa687d99d3ac74a5d409f3333 | 5176 |
| frontend/src/pages/Subsystems/SecurityHubPage.tsx | bf5b50026cd49b4b6e0639d24b353eb88b28e4460f3ff3a4a025386f1ec69dfb | 8307 |
| frontend/src/services/platformApi.ts | c4cc42b8cb460be61c5fe7c22b709ed8ad6300d4cfff6c54b89928ff6f3c7133 | 4060 |
| frontend/src/services/workspaceApi.ts | 13ecb2b99babc369d04230dd31e37c6c88ff9c297c52c3cc0b00087febfa53bd | 4007 |
| frontend/src/types/openapi.generated.ts | 5701047298134dffe90678bc6efb11deef54ae0b5c337bfa14d7b9a449086f32 | 26556 |
| frontend/tests/wp03-subsystems.test.tsx | 5f2686e0e4b2c177362eff96966bbfbac3c4e0ee89372664e0c72edee2a4be8c | 5197 |
