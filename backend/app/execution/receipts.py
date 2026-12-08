"""Execution receipts and tamper-evident hash-chained teardown records (WO-03)."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import json
from pathlib import Path
from typing import Optional


def sha256_tree_digest(root: Path) -> str:
    """Compute deterministic SHA-256 over relative paths and contents of a directory."""
    h = hashlib.sha256()
    if not root.exists():
        return h.hexdigest()
    files = sorted((p for p in root.rglob("*") if p.is_file() and not p.is_symlink()), key=lambda p: p.relative_to(root).as_posix())
    for fp in files:
        h.update(fp.relative_to(root).as_posix().encode("utf-8"))
        h.update(fp.read_bytes())
    return h.hexdigest()


@dataclass(frozen=True)
class ExecutionReceipt:
    job_id: str
    tenant_id: str
    engine_id: str
    tool_version: str
    inputs_digest: str
    outputs_digest: str
    exit_code: int
    duration_ms: int
    sandbox_backend: str
    created_at: str


@dataclass(frozen=True)
class TeardownRecord:
    job_id: str
    tenant_id: str
    staging_dir: str
    container_name: str
    cleanup_verified: bool
    prev_sha256: str
    record_sha256: str
    recorded_at: str


class TeardownLedger:
    """Append-only hash-chained teardown ledger."""

    def __init__(self, ledger_path: Path) -> None:
        self.ledger_path = ledger_path
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.ledger_path.exists():
            return "0" * 64
        lines = [ln for ln in self.ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return "0" * 64
        return json.loads(lines[-1])["record_sha256"]

    def append(
        self,
        *,
        job_id: str,
        tenant_id: str,
        staging_dir: Path,
        container_name: str,
        cleanup_verified: bool,
    ) -> TeardownRecord:
        prev = self._last_hash()
        recorded_at = datetime.utcnow().isoformat() + "Z"
        body = {
            "job_id": job_id,
            "tenant_id": tenant_id,
            "staging_dir": str(staging_dir),
            "container_name": container_name,
            "cleanup_verified": cleanup_verified,
            "prev_sha256": prev,
            "recorded_at": recorded_at,
        }
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()
        rec = TeardownRecord(**body, record_sha256=digest)
        with self.ledger_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(rec), sort_keys=True) + "\n")
        return rec

    def verify_chain(self) -> bool:
        if not self.ledger_path.exists():
            return True
        prev = "0" * 64
        for ln in self.ledger_path.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            item = json.loads(ln)
            if item.get("prev_sha256") != prev:
                return False
            expected_body = {
                "job_id": item["job_id"],
                "tenant_id": item["tenant_id"],
                "staging_dir": item["staging_dir"],
                "container_name": item["container_name"],
                "cleanup_verified": item["cleanup_verified"],
                "prev_sha256": item["prev_sha256"],
                "recorded_at": item["recorded_at"],
            }
            expected_digest = hashlib.sha256(json.dumps(expected_body, sort_keys=True).encode("utf-8")).hexdigest()
            if item.get("record_sha256") != expected_digest:
                return False
            prev = expected_digest
        return True
