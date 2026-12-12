# WP-05B Candidate Manifest

- **Branch:** `wo/wp05-autonomous-ai-swarm`
- **Disposition:** `WP05B_READY_FOR_TARGETED_CLOSURE`
- **Reviewed WP-05AR Closure Checkpoint:** `089453672093f7d6bd69f11cb626a79393dae010`
- **Previous WP-05A Candidate:** `c52f24aafc4f7c1d7ea54754d6131868ad5a5fad`
- **Preserved WP-05R Review Checkpoint:** `a72a3f961b6a5f01b510e070bb384c101c3e6c36`
- **Accepted WP-04 Checkpoint:** `ef7adbef08527c5597e348949b4f215a302ed513`
- **Backend Baseline:** `1062 collected, 1040 passed, 22 controlled deferrals, 0 failed, 0 warnings`
- **Tracked Files:** `22`

| Path | SHA-256 |
|---|---|
| `HANDOFF.md` | `9cbf3bd16908e2ddd9809c646f788b515c30228c9c687eac943d9c2a30423e5c` |
| `WP05B_EXECUTION_CHECKLIST.md` | `c422fd9da7cce2ab3e6653afce5419fdbd60626d68e25c7d10be186ecc13d267` |
| `autonomy/PROGRESS.md` | `eb0af947260f212f64a42f2bdac7746c38ed2bbc6fa52ca51c317cfea26d56a4` |
| `backend/app/api/v1/platform.py` | `c01e1503397fc4392693e8ab9783121b51eb675afd987397f97f4b55daec6c1c` |
| `backend/app/models/persistence.py` | `1b06b6a31d484b77eafcec17c7ec72f3fdbaf85f4ae26bea78b597fc155717ee` |
| `backend/app/swarm/fencing.py` | `4877d4c797dea35757404e86358d93017076da4e365108302b7e27f30d583a62` |
| `backend/app/swarm/intelligence.py` | `ae2f78b6a7971741f1b50e8b6316201d8edacfffb36a963c7c4fa4065ef29b9c` |
| `backend/migrations/versions/019_swarm_execution_leases.py` | `933f23d28f5ea691f15b37f285d8ec6c58f62918b77757014c36f56ac64b6934` |
| `backend/tests/integration/test_rbac_authorization.py` | `9dd1fb66283770297682a4c66ad458664b05e360a10a74bbc8c48952ca55c279` |
| `backend/tests/integration/test_session_lifecycle.py` | `d1f0318fd0f707ad3952ebda6f9291534c8b1e6322cae613b4c348c99df14525` |
| `backend/tests/integration/test_tenant_isolation.py` | `5263d7ddc81bc3dd7ee4e21b0aee572afc9c8976704ab8040cc020bd7723af11` |
| `backend/tests/security/test_adversarial_foundation.py` | `21b5ea99985a4114e847d89230e2bc254ada6f296b0ffbd377230fb30e74b01c` |
| `backend/tests/unit/test_migrations.py` | `f203fb5584df44efb073bb570a3480aa1d8351c0b69e0aa4ae4ea1311e7c46b4` |
| `backend/tests/unit/test_wp05_autonomous_swarm.py` | `da83a42beb554d5db53c06703a20b8fa48bf99269b93ee98756b0b7ea7463698` |
| `backend/tests/unit/test_wp05a_swarm_remediation.py` | `fb27d74be21733aee19a7cbf212c84c4f6cf3ec9f5f76bc2d755930bd2e922b2` |
| `backend/tests/unit/test_wp05b_fencing_and_factual_verification.py` | `dfa00fa8854b3bfb05c97aeddb1b48411817eb0ac6dfce6b7ff6effb7d078bf3` |
| `docs/WP05B_A23_A24_VERIFICATION.md` | `7553e9601ff66071af507a1ac648c771cff70cfc15298f774486323785e8cf15` |
| `docs/WP05B_CANCELLATION_RACE_VERIFICATION.md` | `bdf851f7fcf849520baacf1cc2d171ebb20898d7c8d8994a2e6571061cec6fb8` |
| `docs/WP05B_FACTUAL_VERIFICATION_SPEC.md` | `2a0596beeb234fcea81684d1de7e66238dcb418b0ce06cb64f28b734a9d8758d` |
| `docs/WP05B_PRODUCTION_LEASE_VERIFICATION.md` | `1373ed8d8053c70c9300468b15e2f6ded0d169e8a02a2b3162edfd9bb14c0d27` |
| `docs/WP05B_REGRESSION_RESULTS.md` | `ae858a6e2843ee46b81c366b7d97dac71f1f2671df8fe429367781ed6c57403a` |
| `docs/WP05B_REMEDIATION_REPORT.md` | `8e4c8d084c6e0aea4a9e8109e1b2fb4388800aa1643a7505c39debe0aac9afcc` |
