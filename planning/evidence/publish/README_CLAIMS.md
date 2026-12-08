# README_CLAIMS.md — Claims Audit Table for `README.md`

Every factual claim in `README.md` is mapped below to its verified command, test, or file in this repository.

| README Claim | Verification Source (Command / Test / File) |
|---|---|
| `3.0.0-rc1`, not independently security-assessed, not production-ready | `pyproject.toml`, `SECURITY.md`, `HANDOFF.md` (`H-010`) |
| `0 / 24` engines `active`, `static`/`dynamic`/`runtime_database` = `UNAVAILABLE` | `engine-registry/registry.json`, `backend/tests/security/test_zero_active_engines_all_entrypoints.py` |
| OIDC `alg=none`/HS256 rejection, SSRF checks, cookie+CSRF, RBAC across `84` API routes | `backend/tests/security/test_audit4_reattack.py`, `backend/tests/security/test_route_inventory_default_deny.py` |
| 7-state evidence model, encrypted hash-chained store, Atlas `observed`/`inferred` graph | `backend/app/evidence/`, `backend/app/atlas/`, `EVIDENCE_SPECIFICATION.md`, `ATLAS_SPECIFICATION.md` |
| `17` reversible Alembic migrations (`017_audit1_persistence_tables`) verified on SQLite | `backend/migrations/versions/017_audit1_persistence_tables.py`, `planning/AUDIT_PERSISTENCE.md` |
| `25` Master Plan §25 pages wired to `/api/v1/*`, `28` Playwright + axe tests | `frontend/src/App.tsx`, `frontend/e2e/zz-audit-frontend-25pages.spec.ts`, `planning/AUDIT_FRONTEND.md` |
| `MockModelBackend` in Swarm; `live_github_writes=False` in Resolve | `backend/app/swarm/llm.py`, `backend/app/remediation/github_pr.py`, `HANDOFF.md` (`H-008`, `H-009`) |
| Capability table (`24` engines `E01`–`E24` and exact states) | `engine-registry/registry.json` inspected via `EngineRegistry().list_all()` |
| DPDP `G.S.R. 843(E)`/`846(E)` & CERT-In `No. 20(3)/2022-CERT-In` verified; others marked `unverified - legal review required` | `policies/manifest.json`, `policies/dpdp_india_v1.json`, `policies/global_frameworks_v1.json` |
| Install & run commands | Clean-room reproduction (`planning/evidence/AUDIT6_CLEANROOM.md` + Task 4 clean-room check) |
| `871 passed`, `24 skipped`, `0 failed`, `0 errors`, `0 warnings` (`895` collected) | `.venv\Scripts\python.exe scripts/gate_check.py baseline` |
| Fixture-measured metrics caveat | `backend/tests/integration/test_security_engine_benchmarks.py`, `scripts/benchmark_evidence.py`, `RELEASE_CANDIDATE.md` |
| Apache License 2.0 | `LICENSE`, `pyproject.toml`, `frontend/package.json` |
