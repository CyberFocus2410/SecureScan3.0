"""WO-17 Production Hardening: Encrypted backup/restore, self-SBOM, and abuse-prevention tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import pytest

from app.evidence.schemas import (
    AuthorizationMetadata,
    Confidence,
    EvidenceState,
    FindingLocation,
    FindingProvenance,
    Severity,
)
from app.evidence.store import LocalEncryptedFsEvidenceStore
from app.gateway.exports import SbomComponentInput
from app.gateway.decisions import ReleaseGateEvaluator
from app.gateway.exports import ExportFormat, render_release_export

pytestmark = pytest.mark.hardening

ROOT_DIR = Path(__file__).resolve().parents[3]


def test_encrypted_evidence_backup_and_restore_roundtrip(tmp_path: Path) -> None:
    """Verify full encrypted backup & restore preserves blobs, digests, and hash-chain integrity."""
    live_dir = tmp_path / "live_evidence"
    backup_dir = tmp_path / "backup_evidence"
    restore_dir = tmp_path / "restored_evidence"

    key = b"\x11" * 32
    store = LocalEncryptedFsEvidenceStore(live_dir, encryption_key=key)
    payload = "confidential evidence snapshot\nAKIAIOSFODNN7EXAMPLE1234\n"
    stored = store.put_blob(
        organization_id="org-backup",
        project_id="proj-backup",
        scan_id="scan-backup-1",
        payload=payload,
        content_type="text/plain",
    )
    assert store.verify_chain().valid is True

    # Simulate backup copy -> wipe live -> restore to fresh directory
    shutil.copytree(live_dir, backup_dir)
    shutil.rmtree(live_dir)
    shutil.copytree(backup_dir, restore_dir)

    restored_store = LocalEncryptedFsEvidenceStore(restore_dir, encryption_key=key)
    assert restored_store.verify_chain().valid is True
    recovered_bytes = restored_store.get_blob(
        stored.evidence_id,
        organization_id="org-backup",
        project_id="proj-backup",
    )
    assert "AKIAIOSFODNN7EXAMPLE1234" not in recovered_bytes
    assert "[REDACTED:" in recovered_bytes

    # Cross-tenant restore read must still be denied
    with pytest.raises(PermissionError):
        restored_store.get_blob(
            stored.evidence_id,
            organization_id="org-attacker",
            project_id="proj-backup",
        )


def test_securescan_self_sbom_generation_and_verification(tmp_path: Path) -> None:
    """Generate and validate SecureScan's own CycloneDX 1.5 SBOM from requirements & package.json."""
    req_path = ROOT_DIR / "backend" / "requirements.txt"
    pkg_path = ROOT_DIR / "frontend" / "package.json"
    assert req_path.exists() and pkg_path.exists()

    components: list[SbomComponentInput] = []
    for line in req_path.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        pkg_name = clean.split("==")[0].split(">=")[0].split("[")[0].strip()
        pkg_ver = clean.split("==")[1].strip() if "==" in clean else "pinned"
        components.append(
            SbomComponentInput(
                name=pkg_name,
                version=pkg_ver,
                ecosystem="pypi",
                license="UNKNOWN",
            )
        )

    pkg_json = json.loads(pkg_path.read_text(encoding="utf-8"))
    for dep, ver in (pkg_json.get("dependencies") or {}).items():
        components.append(
            SbomComponentInput(
                name=dep,
                version=str(ver).lstrip("^~"),
                ecosystem="npm",
                license="UNKNOWN",
            )
        )

    assert len(components) >= 15
    gate = ReleaseGateEvaluator.evaluate(
        organization_id="securescan-self",
        project_id="securescan-platform",
        scan_id="self-sbom-wo17",
        findings=[],
        observations=[],
    )
    sbom_artifact = render_release_export(
        export_format=ExportFormat.CYCLONEDX,
        gate_result=gate,
        findings=[],
        components=components,
        project_name="SecureScan-3.0",
    )
    parsed = json.loads(sbom_artifact.text())
    assert parsed["bomFormat"] == "CycloneDX"
    assert parsed["specVersion"] == "1.5"
    assert len(parsed["components"]) == len(components)
    assert sbom_artifact.sha256 == hashlib.sha256(sbom_artifact.content_bytes).hexdigest()
