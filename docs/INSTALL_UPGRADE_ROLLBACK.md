# SecureScan 3.0 — Install, Upgrade, Rollback & Support Guide

## 1. Self-Hosted Installation (Community Edition)
### Docker Compose
1. Copy `.env.example` to `.env` and configure secrets via your secret manager (never commit `.env`).
2. Validate configuration: `docker compose config -q`
3. Start services: `docker compose up -d --build`

### Local Development / CLI Parity
- **Linux / macOS:** `python securescan.py --help` (`doctor`, `ci`)
- **Windows:** `securescan.bat --help` (automatically uses `.venv\Scripts\python.exe` if present, else `python`).
- **Gateway CI Gate:** `python -m app.gateway.cli ci --help` or `securescan.bat ci ...`

## 2. Database Upgrade & Rollback (Alembic)
- **Upgrade to head:** `cd backend && alembic upgrade head` (`016_repo_intelligence_atlas`)
- **Check current head:** `cd backend && alembic heads`
- **Rollback one revision:** `cd backend && alembic downgrade -1` (additive, non-empty tenant-data downgrade guards fail safely to prevent data loss).

## 3. Backup, Restore & Support Runbook
- Back up PostgreSQL / SQLite database and encrypted evidence store root (`blobs/`, `metadata/`, `chain.jsonl`, and `.store.key` / KMS master key).
- On restore, always verify hash-chain integrity (`LocalEncryptedFsEvidenceStore.verify_chain().valid == True`) before resuming traffic (tested in `backend/tests/security/test_hardening_backup_restore.py`).
- See `SECURITY.md` for incident response steps and `THREAT_MODEL.md` for trust-boundary controls.
