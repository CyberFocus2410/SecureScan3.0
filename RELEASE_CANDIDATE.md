# RELEASE_CANDIDATE.md — SecureScan 3.0 Community Self-Hosted RC1

## Release Scope & Edition
- **Edition:** SecureScan 3.0 Community (Self-Hosted)
- **Branch / Base:** `feature/phase02-platform-foundation`
- **Database Schema:** Alembic single head `017_audit1_persistence_tables` (SQLite verified locally `empty -> head -> base -> head`; PostgreSQL 16 verification tracked in `H-010` — Docker daemon unavailable locally)
- **UI:** 25 Master Plan §25 pages wired to tenant-isolated, RBAC/CSRF-protected `/api/v1/platform/*` and `/api/v1/*` endpoints.

## Execution & Release Safety Defaults
- **Execution Capabilities:** `static=UNAVAILABLE`, `dynamic=UNAVAILABLE`, `runtime_database=UNAVAILABLE` until human production isolation verification (`H-010`).
- **Engine Registry (`engine-registry/registry.json`):** `0/24` engines `active` by default.
- **Live GitHub PR Writes:** Disabled by default (`live_github_writes=False`, `H-008`, `H-009`).
- **Legal & Compliance:** Signed DPDP & global policy packs; no summed or predicted penalties; `H-002..H-007` legal review items logged in `HANDOFF.md`.
- **Fixture-Measured Metrics Caveat:** All internal verification metrics (cybersecurity adapter precision=1.0000 / recall=0.9630 across 16 synthetic cases, duplicate reduction 83.33% on `scripts/benchmark_evidence.py` fixture, engineering classification 40/40 on `backend/tests/unit/test_engineering_engines.py` fixture, remediation retest classifier 32/32 on `backend/tests/unit/test_remediation.py` fixture) are **fixture-measured, not independently benchmarked** on external production corpora.

## Formal Release Approval (Human Gate H2/H5)
- All technical artifacts, CLI parity (`securescan.py` / `securescan.bat`), Docker Compose configuration, and documentation are prepared.
- Production deployment, public container/package publishing, and live operational flag activation remain gated behind human sign-off (`HANDOFF.md`).
