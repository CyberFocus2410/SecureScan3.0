"""WP-01 backup and restore utility for PostgreSQL/SQLite, evidence receipts, and reports."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tarfile


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _tar_directory(src_dir: Path, archive_path: Path) -> dict[str, object]:
    src_resolved = src_dir.resolve()
    file_count = 0
    with tarfile.open(archive_path, "w:gz") as tar:
        if src_resolved.exists():
            for item in sorted(src_resolved.rglob("*")):
                if item.is_symlink():
                    continue
                if item.is_file():
                    tar.add(item, arcname=item.relative_to(src_resolved).as_posix())
                    file_count += 1
    return {
        "archive": archive_path.name,
        "files_archived": file_count,
        "sha256": _sha256_file(archive_path),
    }


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> int:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    restored = 0
    with tarfile.open(archive_path, "r:gz") as tar:
        for member in tar.getmembers():
            if member.issym() or member.islnk():
                raise ValueError(f"Symlink/hardlink rejected in backup archive: {member.name}")
            target = (dest_resolved / member.name).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"Path traversal rejected in backup archive: {member.name}")
        tar.extractall(dest_resolved, filter="data")
        restored = sum(1 for m in tar.getmembers() if m.isfile())
    return restored


def backup(
    *,
    output_dir: Path,
    database_url: str,
    evidence_dir: Path,
    reports_dir: Path,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    artifacts: dict[str, object] = {}

    if database_url.startswith("sqlite:///"):
        db_file = Path(database_url.removeprefix("sqlite:///")).resolve()
        if not db_file.exists():
            raise FileNotFoundError(f"SQLite database not found: {db_file}")
        dump_path = output_dir / "database.sqlite3"
        src = sqlite3.connect(str(db_file))
        dst = sqlite3.connect(str(dump_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        artifacts["database"] = {
            "kind": "sqlite",
            "file": dump_path.name,
            "sha256": _sha256_file(dump_path),
        }
    elif database_url.startswith("postgresql://") or database_url.startswith("postgres://"):
        pg_dump = shutil.which("pg_dump")
        if not pg_dump:
            raise RuntimeError("pg_dump CLI is required to back up PostgreSQL databases.")
        dump_path = output_dir / "database.pgdump"
        subprocess.run([pg_dump, "--format=custom", "--file", str(dump_path), database_url], check=True)
        artifacts["database"] = {
            "kind": "postgresql",
            "file": dump_path.name,
            "sha256": _sha256_file(dump_path),
        }
    else:
        raise ValueError("Unsupported DATABASE_URL scheme for backup.")

    artifacts["evidence"] = _tar_directory(evidence_dir, output_dir / "evidence.tar.gz")
    artifacts["reports"] = _tar_directory(reports_dir, output_dir / "reports.tar.gz")

    manifest = {
        "schema_version": "wp01-backup-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "artifacts": artifacts,
    }
    manifest_path = output_dir / "backup_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return manifest_path


def restore(
    *,
    backup_dir: Path,
    database_url: str,
    evidence_dir: Path,
    reports_dir: Path,
) -> dict[str, object]:
    manifest_path = backup_dir / "backup_manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing backup manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    artifacts = manifest["artifacts"]

    db_meta = artifacts["database"]
    db_file = backup_dir / db_meta["file"]
    if _sha256_file(db_file) != db_meta["sha256"]:
        raise ValueError("Database backup checksum verification failed.")

    if db_meta["kind"] == "sqlite":
        target = Path(database_url.removeprefix("sqlite:///")).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        src = sqlite3.connect(str(db_file))
        dst = sqlite3.connect(str(target))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
    elif db_meta["kind"] == "postgresql":
        pg_restore = shutil.which("pg_restore")
        if not pg_restore:
            raise RuntimeError("pg_restore CLI is required to restore PostgreSQL backups.")
        subprocess.run([pg_restore, "--clean", "--if-exists", "--dbname", database_url, str(db_file)], check=True)
    else:
        raise ValueError(f"Unsupported backup database kind: {db_meta['kind']}")

    ev_meta = artifacts["evidence"]
    ev_archive = backup_dir / ev_meta["archive"]
    if _sha256_file(ev_archive) != ev_meta["sha256"]:
        raise ValueError("Evidence archive checksum verification failed.")
    ev_files = _safe_extract_tar(ev_archive, evidence_dir)

    rp_meta = artifacts["reports"]
    rp_archive = backup_dir / rp_meta["archive"]
    if _sha256_file(rp_archive) != rp_meta["sha256"]:
        raise ValueError("Reports archive checksum verification failed.")
    rp_files = _safe_extract_tar(rp_archive, reports_dir)

    return {"database_restored": True, "evidence_files_restored": ev_files, "report_files_restored": rp_files}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecureScan WP-01 backup & restore CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("backup", "restore"):
        p = sub.add_parser(name)
        p.add_argument("--dir", required=True, type=Path, help="Backup directory")
        p.add_argument("--database-url", default=os.environ.get("DATABASE_URL", "sqlite:///./securescan_dev.db"))
        p.add_argument("--evidence-dir", type=Path, default=Path(os.environ.get("EVIDENCE_STORAGE_DIR", "./tmp/evidence")))
        p.add_argument("--reports-dir", type=Path, default=Path(os.environ.get("REPORTS_STORAGE_DIR", "./tmp/reports")))

    args = parser.parse_args(argv)
    if args.cmd == "backup":
        manifest = backup(
            output_dir=args.dir,
            database_url=args.database_url,
            evidence_dir=args.evidence_dir,
            reports_dir=args.reports_dir,
        )
        print(json.dumps({"status": "OK", "manifest": str(manifest)}))
    else:
        res = restore(
            backup_dir=args.dir,
            database_url=args.database_url,
            evidence_dir=args.evidence_dir,
            reports_dir=args.reports_dir,
        )
        print(json.dumps({"status": "OK", **res}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
