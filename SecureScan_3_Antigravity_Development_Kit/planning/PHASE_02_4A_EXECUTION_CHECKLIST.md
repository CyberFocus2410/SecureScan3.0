# Phase 02.4A Execution Checklist

**Milestone:** `02.4A — RBAC Security Remediation and Privilege Boundary Correction`  
**Status:** `READY_FOR_INDEPENDENT_CLOSURE`  
**Branch:** `feature/phase02-platform-foundation`  
**Parent Commit:** `2cd9b6340fd6a276857c80531f137049e11b2148`  
**Baseline Candidate SHA-256:** `fcefc53ed81c3967fd6b53edcaa991a9659f1f33ba761f8d6746b87b149d1bba`  
**Last Updated:** `2026-12-06`

---

- [x] **TASK 00:** Verify candidate (`14` paths, `013_authorization_foundation`) and create `PHASE_02_4A_EXECUTION_CHECKLIST.md`
- [x] **TASK 01:** Preserve `phase02_4r_probes.py` and reproduce all three original blockers (SQLite + PG16)
- [x] **TASK 02:** Correct cross-tenant session revocation (`membership_service.py`, `authz.py`, `SESSION_REVOCATION_CONTRACT.md`)
- [x] **TASK 03:** Correct agent delegation authorization (`engine.py`)
- [x] **TASK 04:** Correct final usable owner protection (`membership_service.py` — join `UserModel.status == "ACTIVE"`)
- [x] **TASK 05:** Add tracked regression tests (`test_rbac_authorization.py`)
- [x] **TASK 06:** Preserve security invariants (`INV-01..03`, `FR-04..05`, 22 controlled deferrals)
- [x] **TASK 07:** Execute full verification (probes, regressions, SQLite + PG16 concurrency, safe suite, hygiene)
- [x] **TASK 08:** Prepare corrected candidate manifest, reports, and update `PROGRESS.md`
