"""Canonical tenant-scoped filesystem storage paths with traversal containment (WP-01)."""
from __future__ import annotations

import re
from pathlib import Path

from app.core.config import settings

_SAFE_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def _validate_id(value: str, label: str) -> str:
    cleaned = str(value or "").strip()
    if not _SAFE_SEGMENT_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid {label} identifier for storage path.")
    return cleaned


def tenant_key(
    *,
    organization_id: str | None = None,
    project_id: str | None = None,
) -> str | None:
    """Return canonical tenant directory segment when org+project ownership exists, else None."""
    if organization_id and project_id:
        org = _validate_id(organization_id, "organization_id")
        proj = _validate_id(project_id, "project_id")
        return f"org_{org}__proj_{proj}"
    return None


def _ensure_contained(base: Path, target: Path) -> Path:
    base_resolved = base.resolve()
    target_resolved = target.resolve()
    if not target_resolved.is_relative_to(base_resolved):
        raise ValueError("Resolved storage path escapes base storage directory.")
    return target_resolved


def upload_staging_dir(
    repo_id: str,
    *,
    organization_id: str | None = None,
    project_id: str | None = None,
    base_dir: Path | None = None,
) -> Path:
    """Return tenant-isolated staging directory for uploaded archives/folders."""
    rid = _validate_id(repo_id, "repo_id")
    root = (base_dir or settings.WORKTREE_STORAGE_DIR).resolve()
    tkey = tenant_key(organization_id=organization_id, project_id=project_id)
    candidate = (root / "uploads" / tkey / rid) if tkey else (root / "uploads" / rid)
    return _ensure_contained(root, candidate)


def resolve_existing_upload_dir(
    repo_id: str,
    *,
    organization_id: str | None = None,
    project_id: str | None = None,
    base_dir: Path | None = None,
) -> Path | None:
    """Locate existing upload staging directory preferring strict tenant path."""
    preferred = upload_staging_dir(
        repo_id,
        organization_id=organization_id,
        project_id=project_id,
        base_dir=base_dir,
    )
    if preferred.exists():
        return preferred
    # Fallback only when legacy un-scoped directory was staged without tenant coordinates
    if organization_id is None and project_id is None:
        return None
    root = (base_dir or settings.WORKTREE_STORAGE_DIR).resolve()
    rid = _validate_id(repo_id, "repo_id")
    legacy = _ensure_contained(root, root / "uploads" / rid)
    return legacy if legacy.exists() else None


def audit_worktree_dir(
    audit_id: str,
    *,
    organization_id: str | None = None,
    project_id: str | None = None,
    base_dir: Path | None = None,
) -> Path:
    """Return tenant-isolated ephemeral worktree directory for an assessment."""
    aid = _validate_id(audit_id, "audit_id")
    root = (base_dir or settings.WORKTREE_STORAGE_DIR).resolve()
    tkey = tenant_key(organization_id=organization_id, project_id=project_id)
    candidate = (root / "audits" / tkey / aid) if tkey else (root / aid)
    return _ensure_contained(root, candidate)


def evidence_audit_dir(
    audit_id: str,
    *,
    organization_id: str | None = None,
    project_id: str | None = None,
    base_dir: Path | None = None,
) -> Path:
    """Return tenant-isolated persistent directory for execution receipts & audit evidence."""
    aid = _validate_id(audit_id, "audit_id")
    root = (base_dir or settings.EVIDENCE_STORAGE_DIR).resolve()
    tkey = tenant_key(organization_id=organization_id, project_id=project_id)
    candidate = (root / tkey / aid) if tkey else (root / "session" / aid)
    return _ensure_contained(root, candidate)


def report_audit_dir(
    audit_id: str,
    *,
    organization_id: str | None = None,
    project_id: str | None = None,
    base_dir: Path | None = None,
) -> Path:
    """Return tenant-isolated persistent directory for generated report artifacts."""
    aid = _validate_id(audit_id, "audit_id")
    root = (base_dir or settings.REPORTS_STORAGE_DIR).resolve()
    tkey = tenant_key(organization_id=organization_id, project_id=project_id)
    candidate = (root / tkey / aid) if tkey else (root / aid)
    return _ensure_contained(root, candidate)
