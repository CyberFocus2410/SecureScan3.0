# RELEASE_CANDIDATE.md — SecureScan 3.0 Community Self-Hosted RC1

## Release Scope & Edition
- **Edition:** SecureScan 3.0 Community (Self-Hosted)
- **Branch / Base:** `feature/phase02-platform-foundation`
- **Database Schema:** Alembic single head `016_repo_intelligence_atlas` (SQLite verified locally; PostgreSQL 16 verification tracked in `H-010`)
- **UI:** 25 Master Plan §25 pages wired to tenant-isolated, RBAC/CSRF-protected `/api/v1/platform/*` and `/api/v1/*` endpoints.

## Execution & Release Safety Defaults
- **Execution Capabilities:** `static=UNAVAILABLE`, `dynamic=UNAVAILABLE`, `runtime_database=UNAVAILABLE` until human production isolation verification (`H-010`).
- **Engine Registry (`engine-registry/registry.json`):** `0/24` engines `active` by default.
- **Live GitHub PR Writes:** Disabled by default (`live_github_writes=False`, `H-008`, `H-009`).
- **Legal & Compliance:** Signed DPDP & global policy packs; no summed or predicted penalties; `H-002..H-007` legal review items logged in `HANDOFF.md`.

## Formal Release Approval (Human Gate H2/H5)
- All technical artifacts, CLI parity (`securescan.py` / `securescan.bat`), Docker Compose configuration, and documentation are prepared.
- Production deployment, public container/package publishing, and live operational flag activation remain gated behind human sign-off (`HANDOFF.md`).
