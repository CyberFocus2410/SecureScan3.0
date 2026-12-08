# Phase 02.5A Candidate Manifest

**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `eea6636d4e704ebf54b27667c81bf0748215d08d`  
**Migration Head:** `014_resource_tenant_isolation`  
**Inventory Count:** `17` paths (`14` modified, `3` untracked)  
**Aggregate Candidate SHA-256:** `d7721aa40c71bc28af242414b88a57b6bf30ec6613096b518b99730e0dc960a4`  
**Previous Blocked Candidate SHA-256 (Preserved):** `c82727e450e8239b6ab4285552c326d0897ccd715949bcb47bad0851ba6a5a73`

---

## Corrected Candidate File Inventory

| Status | Path | SHA-256 |
|---|---|---|
| ` M` | `backend/app/api/v1/audits.py` | `e07935588ebb7825c16d0c909d9fdc626c1789e61788b3332eaa1db869a4e85e` |
| ` M` | `backend/app/api/v1/authz.py` | `39509053ee050ec7a82c598d42a9b753db94a6937ae3958332de5a5b5f01fc56` |
| ` M` | `backend/app/api/v1/dpdp.py` | `49d1f5f7d614d02f0500397e38345cab4dd86f97b94e20318007e72755c6225e` |
| ` M` | `backend/app/api/v1/findings.py` | `5b1b9d876cd58bdefb3b8f600c5c958772c6aaaa294ac4e25b0330e557c078fa` |
| ` M` | `backend/app/api/v1/reports.py` | `9d9382661ec6de47ba4416e00baa3ebe4faa4a7bc1a77237d6a35d091087c8a6` |
| ` M` | `backend/app/api/v1/repositories.py` | `a5b62daa28bf3a6f6cfecc2606d5418c1b8dac1a418e4f63dea115bdc1aeae5e` |
| ` M` | `backend/app/api/v1/security.py` | `717e87d7dd421cc2aa537daa11026b930d92bc60290e5ad996808b6bcefe796d` |
| ` M` | `backend/app/api/v1/targets.py` | `9dca092c197950012866289190135cc54c30412c0c834ac351787c2dcdb64a26` |
| ` M` | `backend/app/auth/session_deps.py` | `af2583565d21d9b2661069b7ea0d0d47cf8b2d360e593d646d6e2007e2e8fd27` |
| `??` | `backend/app/authorization/resource_isolation.py` | `fb50f61faaf232432c041dffd8d8301cbd7a8b66fde91f161835082518a59377` |
| ` M` | `backend/app/models/models.py` | `d2ab264a2c8c895db89e6872dfdac70293a15477924502f5478d9a2b557c4380` |
| ` M` | `backend/app/schemas/audit.py` | `a9af71264c4b613ab9d078b89a429b19c28b3f2e1e0c6fbc1de5c49db66a3bd7` |
| ` M` | `backend/app/schemas/target.py` | `d5e6e0e548541faf71f4f72280e0b0064e315dfb8fc2306c79bf477b7ba15795` |
| ` M` | `backend/app/workers/audit_worker.py` | `dcdd4a42aee9f5239403b6f8105e3ca5877bf7640c13c1618515450d64152097` |
| `??` | `backend/migrations/versions/014_resource_tenant_isolation.py` | `7785ab142a969a4321d5fb1469abf5b2cbe762ea44cf9585e431a8bf40624a37` |
| `??` | `backend/tests/integration/test_tenant_isolation.py` | `65a76f0ddb05eb82a735b7a640494d95e52035773da25ba62e3317932b5a1ec2` |
| ` M` | `backend/tests/unit/test_migrations.py` | `25de636930a2e6e12825baaeffbdc43d8a8c2fb87629f9a61371cff8334f95a` |
