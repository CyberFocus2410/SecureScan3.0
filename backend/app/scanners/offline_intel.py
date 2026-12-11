"""Versioned offline dependency and vulnerability intelligence manager (WP-02 Task 06).

Manages locally mirrored, read-only vulnerability and advisory database snapshots
outside customer repository execution so static SCA scanners can run under
``--network=none`` with verifiable dataset provenance, SHA-256 integrity, and
freshness/staleness reporting.

When a required snapshot is absent or fails integrity verification, scanners
must fail closed with ``NOT_VERIFIED`` (``MISSING_VULN_DB_SNAPSHOT`` or
``INVALID_VULN_DB_SNAPSHOT``) rather than claiming zero vulnerabilities.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_MAX_AGE_HOURS = 168  # 7 days default freshness threshold

APPROVED_OFFLINE_SOURCES: dict[str, dict[str, Any]] = {
    "osv": {
        "name": "OSV.dev Open Source Vulnerabilities",
        "approved_url": "https://osv-vulnerabilities.storage.googleapis.com/",
        "license": "CC-BY-4.0",
        "consumers": ["osv-scanner", "pip-audit"],
        "container_mount": "/intel/osv",
    },
    "trivy_db": {
        "name": "Aqua Trivy Vulnerability DB (OCI mirror)",
        "approved_url": "ghcr.io/aquasecurity/trivy-db:2",
        "license": "Apache-2.0",
        "consumers": ["trivy"],
        "container_mount": "/intel/trivy_db",
    },
    "grype_db": {
        "name": "Anchore Grype Vulnerability DB",
        "approved_url": "https://toolbox-data.anchore.io/grype/databases/listing.json",
        "license": "Apache-2.0",
        "consumers": ["grype"],
        "container_mount": "/intel/grype_db",
    },
    "nvd_dc": {
        "name": "OWASP Dependency-Check NVD H2 Snapshot",
        "approved_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "license": "Public Domain / NIST",
        "consumers": ["dependency-check"],
        "container_mount": "/intel/nvd_dc",
    },
    "rustsec": {
        "name": "RustSec Advisory Database",
        "approved_url": "https://github.com/rustsec/advisory-db",
        "license": "CC0-1.0",
        "consumers": ["cargo-audit"],
        "container_mount": "/intel/rustsec",
    },
    "ruby_advisory_db": {
        "name": "Ruby Advisory Database",
        "approved_url": "https://github.com/rubysec/ruby-advisory-db",
        "license": "Public Domain",
        "consumers": ["bundler-audit"],
        "container_mount": "/intel/ruby_advisory_db",
    },
    "go_vulndb": {
        "name": "Go Vulnerability Database",
        "approved_url": "https://vuln.go.dev",
        "license": "BSD-3-Clause",
        "consumers": ["govulncheck"],
        "container_mount": "/intel/go_vulndb",
    },
}


@dataclass(frozen=True)
class OfflineIntelSnapshot:
    """Verified metadata for a local offline vulnerability intelligence snapshot."""

    dataset_id: str
    status: str  # AVAILABLE | STALE | MISSING | CORRUPT
    version: str | None = None
    source: str | None = None
    built_at: str | None = None
    age_hours: float | None = None
    max_age_hours: int = DEFAULT_MAX_AGE_HOURS
    sha256: str | None = None
    host_path: str | None = None
    container_mount: str | None = None
    record_count: int | None = None
    reason: str | None = None
    publisher_authenticated: bool = False
    integrity_scope: str = "sha256_file_integrity_only_not_publisher_identity"

    @property
    def usable(self) -> bool:
        return self.status in ("AVAILABLE", "STALE")

    def to_evidence_metadata(self) -> dict[str, Any]:
        return asdict(self)


def get_offline_intel_root() -> Path:
    """Return configured offline intelligence root directory."""
    raw = str(os.environ.get("SECURESCAN_OFFLINE_INTEL_DIR") or "").strip()
    if raw:
        return Path(raw).resolve()
    return Path(__file__).resolve().parents[3] / "data" / "offline-intel"


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_snapshot_manifest(
    dataset_dir: Path,
    *,
    dataset_id: str,
    version: str,
    payload_file: str,
    record_count: int = 0,
    built_at: str | None = None,
) -> Path:
    """Create a signed-digest ``manifest.json`` for a trusted offline snapshot directory."""
    if dataset_id not in APPROVED_OFFLINE_SOURCES:
        raise ValueError(f"Unapproved offline intelligence dataset: {dataset_id}")
    payload_path = dataset_dir / payload_file
    if not payload_path.is_file():
        raise FileNotFoundError(f"Snapshot payload file not found: {payload_path}")

    digest = compute_file_sha256(payload_path)
    meta = {
        "schema_version": "1.0.0",
        "dataset_id": dataset_id,
        "version": version,
        "source": APPROVED_OFFLINE_SOURCES[dataset_id]["approved_url"],
        "payload_file": payload_file,
        "sha256": digest,
        "record_count": int(record_count),
        "built_at": built_at or datetime.now(timezone.utc).isoformat(),
        "publisher_authenticated": False,
        "integrity_scope": "sha256_file_integrity_only_not_publisher_identity",
    }
    manifest_path = dataset_dir / "manifest.json"
    manifest_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return manifest_path


def inspect_snapshot(
    dataset_id: str,
    *,
    intel_root: Path | None = None,
    max_age_hours: int | None = None,
    now: datetime | None = None,
) -> OfflineIntelSnapshot:
    """Verify existence, SHA-256 integrity, and freshness of an offline intelligence dataset."""
    source_meta = APPROVED_OFFLINE_SOURCES.get(dataset_id)
    if source_meta is None:
        return OfflineIntelSnapshot(
            dataset_id=dataset_id,
            status="MISSING",
            reason=f"UNAPPROVED_DATASET ({dataset_id})",
        )

    root = intel_root or get_offline_intel_root()
    dataset_dir = root / dataset_id
    manifest_path = dataset_dir / "manifest.json"
    threshold = max_age_hours if max_age_hours is not None else int(
        os.environ.get("SECURESCAN_OFFLINE_INTEL_MAX_AGE_HOURS", str(DEFAULT_MAX_AGE_HOURS))
    )

    if not manifest_path.is_file():
        return OfflineIntelSnapshot(
            dataset_id=dataset_id,
            status="MISSING",
            source=source_meta["approved_url"],
            max_age_hours=threshold,
            container_mount=source_meta["container_mount"],
            reason=f"MISSING_VULN_DB_SNAPSHOT ({dataset_id}: expected {manifest_path})",
        )

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return OfflineIntelSnapshot(
            dataset_id=dataset_id,
            status="CORRUPT",
            source=source_meta["approved_url"],
            max_age_hours=threshold,
            host_path=str(dataset_dir),
            container_mount=source_meta["container_mount"],
            reason=f"INVALID_VULN_DB_SNAPSHOT (malformed manifest: {exc})",
        )

    payload_file = str(manifest.get("payload_file") or "").strip()
    expected_sha = str(manifest.get("sha256") or "").strip().lower()
    if not payload_file or not expected_sha:
        return OfflineIntelSnapshot(
            dataset_id=dataset_id,
            status="CORRUPT",
            source=source_meta["approved_url"],
            max_age_hours=threshold,
            host_path=str(dataset_dir),
            container_mount=source_meta["container_mount"],
            reason="INVALID_VULN_DB_SNAPSHOT (missing payload_file or sha256)",
        )

    payload_path = (dataset_dir / payload_file).resolve()
    try:
        payload_path.relative_to(dataset_dir.resolve())
    except ValueError:
        return OfflineIntelSnapshot(
            dataset_id=dataset_id,
            status="CORRUPT",
            source=source_meta["approved_url"],
            max_age_hours=threshold,
            host_path=str(dataset_dir),
            container_mount=source_meta["container_mount"],
            reason="INVALID_VULN_DB_SNAPSHOT (payload_file escapes snapshot directory)",
        )

    if not payload_path.is_file():
        return OfflineIntelSnapshot(
            dataset_id=dataset_id,
            status="CORRUPT",
            source=source_meta["approved_url"],
            max_age_hours=threshold,
            host_path=str(dataset_dir),
            container_mount=source_meta["container_mount"],
            reason=f"INVALID_VULN_DB_SNAPSHOT (payload file missing: {payload_file})",
        )

    actual_sha = compute_file_sha256(payload_path)
    if actual_sha != expected_sha:
        return OfflineIntelSnapshot(
            dataset_id=dataset_id,
            status="CORRUPT",
            version=str(manifest.get("version") or ""),
            source=source_meta["approved_url"],
            sha256=actual_sha,
            max_age_hours=threshold,
            host_path=str(dataset_dir),
            container_mount=source_meta["container_mount"],
            reason="INVALID_VULN_DB_SNAPSHOT (SHA-256 integrity mismatch)",
        )

    built_at_str = str(manifest.get("built_at") or "").strip()
    age_hours: float | None = None
    status = "AVAILABLE"
    reason = "Verified offline intelligence snapshot ready (read-only)."
    if built_at_str:
        try:
            built_dt = datetime.fromisoformat(built_at_str.replace("Z", "+00:00"))
            if built_dt.tzinfo is None:
                built_dt = built_dt.replace(tzinfo=timezone.utc)
            ref_now = now or datetime.now(timezone.utc)
            age_hours = round(max(0.0, (ref_now - built_dt).total_seconds() / 3600.0), 2)
            if age_hours > threshold:
                status = "STALE"
                reason = (
                    f"STALE_VULN_DB_SNAPSHOT ({dataset_id} age {age_hours:.1f}h exceeds "
                    f"{threshold}h freshness policy; refresh out-of-band)."
                )
        except ValueError:
            status = "CORRUPT"
            reason = "INVALID_VULN_DB_SNAPSHOT (invalid built_at ISO-8601 timestamp)"

    return OfflineIntelSnapshot(
        dataset_id=dataset_id,
        status=status,
        version=str(manifest.get("version") or "unknown"),
        source=str(manifest.get("source") or source_meta["approved_url"]),
        built_at=built_at_str or None,
        age_hours=age_hours,
        max_age_hours=threshold,
        sha256=actual_sha,
        host_path=str(dataset_dir),
        container_mount=source_meta["container_mount"],
        record_count=int(manifest.get("record_count") or 0),
        reason=reason,
    )


def build_readonly_mount_spec(snapshot: OfflineIntelSnapshot) -> str | None:
    """Return a Docker read-only volume mount spec ``<host_path>:<container_mount>:ro``."""
    if not snapshot.usable or not snapshot.host_path or not snapshot.container_mount:
        return None
    return f"{snapshot.host_path}:{snapshot.container_mount}:ro"


def list_offline_intel_status(intel_root: Path | None = None) -> dict[str, dict[str, Any]]:
    """Return verification status for all approved offline intelligence datasets."""
    return {
        ds_id: inspect_snapshot(ds_id, intel_root=intel_root).to_evidence_metadata()
        for ds_id in sorted(APPROVED_OFFLINE_SOURCES)
    }
