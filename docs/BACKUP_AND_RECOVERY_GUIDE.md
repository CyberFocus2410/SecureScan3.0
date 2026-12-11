# SecureScan 3.0 — Backup and Recovery Guide (WP-01)

## 1. Persistent Data Scope

Four durable stores maintain platform state and tamper-evident assessment history:
1. **PostgreSQL 16 (`postgres_data`)**: Organizations, projects, RBAC memberships, users/identities, repositories, audits, findings, SBOM, controls, DPDP/risk records, report artifact metadata, and Alembic version history (`001`–`018`).
2. **Redis AOF (`redis_data`)**: Queue state (`--appendonly yes --appendfsync everysec`). Transient runtime beacons recover automatically on worker reconnect.
3. **Evidence & Ledger Storage (`evidence_data` / `EVIDENCE_STORAGE_DIR`)**: Tenant-partitioned `execution_receipt.json`, append-only hash-chained `teardown_ledger.jsonl`, and `execution_scheduler.db`.
4. **Report Artifact Storage (`reports_data` / `REPORTS_STORAGE_DIR`)**: Tenant-partitioned immutable JSON and PDF audit reports referenced by `ReportArtifactModel.safe_storage_key`.

Ephemeral active worktrees (`WORKTREE_STORAGE_DIR/audits/...`) are purged automatically at job completion and do not require backup.

## 2. Backup Procedure (`scripts/backup_restore.py`)

Run consistent snapshot backups covering DB + evidence + reports with SHA-256 verification:

```bash
# SQLite development/local backup:
python scripts/backup_restore.py backup \
  --dir ./backups/$(date +%Y%m%d-%H%M%S) \
  --database-url sqlite:///./securescan_dev.db \
  --evidence-dir ./tmp/evidence \
  --reports-dir ./tmp/reports

# PostgreSQL production backup (requires pg_dump on PATH):
python scripts/backup_restore.py backup \
  --dir /var/backups/securescan/$(date +%Y%m%d-%H%M%S) \
  --database-url "$DATABASE_URL" \
  --evidence-dir /var/securescan/evidence \
  --reports-dir /var/securescan/reports
```

The tool writes:
- `database.sqlite3` or `database.pgdump` (`pg_dump --format=custom`)
- `evidence.tar.gz` (symlinks excluded)
- `reports.tar.gz` (symlinks excluded)
- `backup_manifest.json` (`schema_version: "wp01-backup-v1"`, per-artifact SHA-256 digests)

## 3. Restore & Verification Procedure

Stop workers cleanly before restoring so no active job writes stale state during recovery:

```bash
python scripts/backup_restore.py restore \
  --dir /var/backups/securescan/<snapshot> \
  --database-url "$DATABASE_URL" \
  --evidence-dir /var/securescan/evidence \
  --reports-dir /var/securescan/reports
```

`restore` verifies every SHA-256 checksum in `backup_manifest.json`, rejects symlinks/path traversal inside tar archives, restores PostgreSQL (`pg_restore --clean --if-exists`) or SQLite (`sqlite3.backup`), and extracts evidence + reports into their exact tenant-scoped directories. After restore, run `alembic -c alembic.ini current` and verify `GET /api/v1/health`.
