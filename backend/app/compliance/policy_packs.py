"""Signed, versioned policy pack loader and SHA-256 tamper verifier (WO-11)."""
from __future__ import annotations

import hmac
import json
import re
from datetime import date
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.config import settings
from app.core.errors import PolicyLoadError
from app.evidence.schemas import sha256_hex

_PLACEHOLDER_VALUES = frozenset({"", "unknown", "unversioned", "unverified", "none", "n/a", "tbd"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class PolicyPackSignatureError(PolicyLoadError):
    """Raised when a policy pack or manifest fails SHA-256 integrity verification."""


def _normalize_lf_bytes(raw: bytes) -> bytes:
    """Normalize CRLF line endings to LF so git autocrlf never alters hashes."""
    return raw.replace(b"\r\n", b"\n")


def compute_file_sha256(file_path: Path) -> tuple[str, int]:
    """Compute SHA-256 hex digest and byte length of LF-normalized file bytes."""
    raw = _normalize_lf_bytes(file_path.read_bytes())
    return sha256_hex(raw), len(raw)


def compute_canonical_json_sha256(data: Any) -> str:
    """Compute SHA-256 hex digest over deterministic canonical JSON serialization."""
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256_hex(canonical)


def _require_non_placeholder(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if cleaned.lower() in _PLACEHOLDER_VALUES:
        raise ValueError(f"{field_name} must be a concrete non-placeholder value.")
    return cleaned


class AuthoritativeSourceCitation(BaseModel):
    """Versioned authoritative legal or standard source required on 100% of controls."""

    model_config = ConfigDict(extra="forbid")

    document: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    clause: str = Field(..., min_length=1)
    url: str = Field(..., min_length=1)
    verified_at: date
    gazette_id: str | None = None
    retrieved_at: date | None = None
    verification_status: Literal["verified", "unverified - legal review required"] = "verified"

    @field_validator("document", "version", "clause", "url")
    @classmethod
    def _validate_text_fields(cls, value: str, info: Any) -> str:
        return _require_non_placeholder(value, info.field_name)

    @field_validator("url")
    @classmethod
    def _validate_http_url(cls, value: str) -> str:
        if not (value.startswith("https://") or value.startswith("http://")):
            raise ValueError("source_citation.url must be an absolute HTTP/HTTPS URL.")
        return value


class AuthoritativeSourceDoc(BaseModel):
    """Top-level authoritative document entry in a policy pack."""

    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(..., min_length=1)
    document: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    issuing_authority: str = Field(..., min_length=1)
    url: str = Field(..., min_length=1)
    verified_at: date


class CommencementPhaseSpec(BaseModel):
    """Gazetted phased commencement definition."""

    model_config = ConfigDict(extra="forbid")

    phase_id: Literal["phase_1", "phase_2", "phase_3"]
    title: str = Field(..., min_length=1)
    effective_date: date
    gazette_notifications: list[str] = Field(..., min_length=1)
    act_sections: list[str] = Field(..., min_length=1)
    rules_provisions: list[str] = Field(..., min_length=1)
    summary: str = Field(..., min_length=1)
    source_citation: AuthoritativeSourceCitation


class PenaltyPolicySpec(BaseModel):
    """Invariants preventing summation or fine prediction."""

    model_config = ConfigDict(extra="forbid")

    summation_prohibited: Literal[True]
    prediction_prohibited: Literal[True]
    mandatory_caveat: str = Field(..., min_length=1)
    determination_factors_section: str = Field(..., min_length=1)


class StatutoryPenaltySpec(BaseModel):
    """Individual DPDP Act Schedule penalty ceiling entry (never summed)."""

    model_config = ConfigDict(extra="forbid")

    schedule_item: int = Field(..., ge=1, le=7)
    related_act_section: str = Field(..., min_length=1)
    breach_description: str = Field(..., min_length=1)
    statutory_ceiling_inr_display: str = Field(..., min_length=1)
    statutory_ceiling_inr_numeric: int | None = Field(default=None, ge=0)
    mandatory_caveat: str = Field(..., min_length=1)
    linked_controls: list[str] = Field(..., min_length=1)
    source_citation: AuthoritativeSourceCitation


class DpdpModuleSpec(BaseModel):
    """Master Plan §19 DPDP assessment module."""

    model_config = ConfigDict(extra="forbid")

    module_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    controls: list[str] = Field(..., min_length=1)


class DpdpControlSpec(BaseModel):
    """Single DPDP control definition with mandatory authoritative citation."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1)
    module_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    act_section: str = Field(..., min_length=1)
    rules_ref: str = Field(..., min_length=1)
    commencement_phase: Literal["phase_1", "phase_2", "phase_3"]
    effective_date: date
    evidence_tier: str = Field(..., min_length=1)
    control_nature: Literal["technical", "hybrid", "organizational"]
    legal_review_required_on_gap: bool = True
    linked_penalty_item: int = Field(..., ge=1, le=7)
    coverage_limitation: str = Field(..., min_length=1)
    source_citation: AuthoritativeSourceCitation


class DpdpPolicyPack(BaseModel):
    """Validated DPDP India v1 policy pack."""

    model_config = ConfigDict(extra="forbid")

    pack_id: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    schema_version: str = Field(..., min_length=1)
    jurisdiction: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    last_verified_at: date
    verification_note: str = Field(..., min_length=1)
    authoritative_sources: list[AuthoritativeSourceDoc] = Field(..., min_length=1)
    commencement_phases: list[CommencementPhaseSpec] = Field(..., min_length=3)
    penalty_policy: PenaltyPolicySpec
    statutory_penalties: list[StatutoryPenaltySpec] = Field(..., min_length=7)
    modules: list[DpdpModuleSpec] = Field(..., min_length=10)
    controls: list[DpdpControlSpec] = Field(..., min_length=18)

    @model_validator(mode="after")
    def _validate_cross_references(self) -> "DpdpPolicyPack":
        control_ids = {ctrl.id for ctrl in self.controls}
        module_ids = {mod.module_id for mod in self.modules}
        phase_dates = {phase.phase_id: phase.effective_date for phase in self.commencement_phases}
        for ctrl in self.controls:
            if ctrl.module_id not in module_ids:
                raise ValueError(f"Control {ctrl.id} references unknown module {ctrl.module_id}.")
            expected_date = phase_dates.get(ctrl.commencement_phase)
            if expected_date != ctrl.effective_date:
                raise ValueError(
                    f"Control {ctrl.id} effective_date {ctrl.effective_date} mismatches "
                    f"phase {ctrl.commencement_phase} ({expected_date})."
                )
        for mod in self.modules:
            for cid in mod.controls:
                if cid not in control_ids:
                    raise ValueError(f"Module {mod.module_id} references unknown control {cid}.")
        return self


class FrameworkControlSpec(BaseModel):
    """Single global framework control mapped to SecureScan controls and citing an authoritative source."""

    model_config = ConfigDict(extra="forbid")

    control_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    control_nature: Literal["technical", "hybrid", "organizational"]
    mapped_security_controls: list[str] = Field(default_factory=list)
    mapped_dpdp_controls: list[str] = Field(default_factory=list)
    coverage_scope: Literal["automated_partial", "organizational_attestation_required"]
    coverage_limitation: str = Field(..., min_length=1)
    source_citation: AuthoritativeSourceCitation


class FrameworkSpec(BaseModel):
    """Global compliance/security framework specification (Master Plan §20)."""

    model_config = ConfigDict(extra="forbid")

    framework_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    issuing_body: str = Field(..., min_length=1)
    jurisdiction: str = Field(..., min_length=1)
    effective_date: date
    authoritative_url: str = Field(..., min_length=1)
    retrieved_at: date | None = None
    verification_status: Literal["verified", "unverified - legal review required"] = "unverified - legal review required"
    coverage_limitations: str = Field(..., min_length=1)
    controls: list[FrameworkControlSpec] = Field(..., min_length=1)


class GlobalFrameworksPolicyPack(BaseModel):
    """Validated global frameworks v1 policy pack."""

    model_config = ConfigDict(extra="forbid")

    pack_id: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    schema_version: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    last_verified_at: date
    global_coverage_limitations: list[str] = Field(..., min_length=1)
    frameworks: list[FrameworkSpec] = Field(..., min_length=12)


class PolicyManifestEntry(BaseModel):
    """Integrity metadata for a single signed JSON policy pack."""

    model_config = ConfigDict(extra="forbid")

    pack_id: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    filename: str = Field(..., min_length=1)
    sha256: str = Field(..., pattern=_SHA256_RE)
    canonical_sha256: str = Field(..., pattern=_SHA256_RE)
    byte_size: int = Field(..., gt=0)
    control_count: int = Field(..., gt=0)
    signed_at: str = Field(..., min_length=1)


class PolicyManifest(BaseModel):
    """Signed policy manifest stored at policies/manifest.json."""

    model_config = ConfigDict(extra="forbid")

    manifest_version: str = Field(..., min_length=1)
    algorithm: Literal["sha256"]
    packs: dict[str, PolicyManifestEntry] = Field(..., min_length=1)


def load_manifest(policies_dir: Path | None = None) -> PolicyManifest:
    """Load and schema-validate policies/manifest.json (fails closed)."""
    base = policies_dir or settings.POLICY_DIR
    manifest_path = base / "manifest.json"
    if not manifest_path.exists():
        raise PolicyPackSignatureError(f"Policy manifest not found: {manifest_path}")
    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        return PolicyManifest.model_validate(data)
    except PolicyPackSignatureError:
        raise
    except Exception as exc:
        raise PolicyPackSignatureError(f"Invalid policy manifest {manifest_path}: {exc}") from exc


def verify_policy_pack_integrity(
    pack_filename: str,
    policies_dir: Path | None = None,
) -> tuple[PolicyManifestEntry, dict[str, Any]]:
    """Verify a JSON policy pack against policies/manifest.json before parsing/returning data."""
    base = policies_dir or settings.POLICY_DIR
    manifest = load_manifest(base)
    entry = manifest.packs.get(pack_filename)
    if entry is None:
        raise PolicyPackSignatureError(
            f"Policy pack '{pack_filename}' is not registered in {base / 'manifest.json'}."
        )

    pack_path = base / pack_filename
    if not pack_path.exists():
        raise PolicyPackSignatureError(f"Policy pack file missing: {pack_path}")

    actual_sha256, actual_size = compute_file_sha256(pack_path)
    if not hmac.compare_digest(actual_sha256, entry.sha256):
        raise PolicyPackSignatureError(
            f"Policy pack SHA-256 mismatch for '{pack_filename}': "
            f"expected {entry.sha256}, got {actual_sha256}."
        )
    if actual_size != entry.byte_size:
        raise PolicyPackSignatureError(
            f"Policy pack byte size mismatch for '{pack_filename}': "
            f"expected {entry.byte_size}, got {actual_size}."
        )

    try:
        parsed = json.loads(_normalize_lf_bytes(pack_path.read_bytes()).decode("utf-8"))
    except Exception as exc:
        raise PolicyPackSignatureError(f"Policy pack JSON parse failed for '{pack_filename}': {exc}") from exc

    actual_canonical = compute_canonical_json_sha256(parsed)
    if not hmac.compare_digest(actual_canonical, entry.canonical_sha256):
        raise PolicyPackSignatureError(
            f"Policy pack canonical SHA-256 mismatch for '{pack_filename}': "
            f"expected {entry.canonical_sha256}, got {actual_canonical}."
        )

    if parsed.get("pack_id") != entry.pack_id or parsed.get("version") != entry.version:
        raise PolicyPackSignatureError(
            f"Policy pack identity/version mismatch for '{pack_filename}'."
        )

    return entry, parsed


def load_dpdp_policy_pack(policies_dir: Path | None = None) -> DpdpPolicyPack:
    """Verify signature and load policies/dpdp_india_v1.json."""
    entry, parsed = verify_policy_pack_integrity("dpdp_india_v1.json", policies_dir=policies_dir)
    try:
        pack = DpdpPolicyPack.model_validate(parsed)
    except Exception as exc:
        raise PolicyLoadError(f"DPDP policy pack schema validation failed: {exc}") from exc
    if len(pack.controls) != entry.control_count:
        raise PolicyPackSignatureError(
            f"DPDP policy pack control count mismatch: manifest={entry.control_count}, actual={len(pack.controls)}."
        )
    return pack


def load_global_frameworks_pack(policies_dir: Path | None = None) -> GlobalFrameworksPolicyPack:
    """Verify signature and load policies/global_frameworks_v1.json."""
    entry, parsed = verify_policy_pack_integrity("global_frameworks_v1.json", policies_dir=policies_dir)
    try:
        pack = GlobalFrameworksPolicyPack.model_validate(parsed)
    except Exception as exc:
        raise PolicyLoadError(f"Global frameworks policy pack schema validation failed: {exc}") from exc
    actual_count = sum(len(fw.controls) for fw in pack.frameworks)
    if actual_count != entry.control_count:
        raise PolicyPackSignatureError(
            f"Global frameworks control count mismatch: manifest={entry.control_count}, actual={actual_count}."
        )
    return pack


def verify_all_policy_packs(policies_dir: Path | None = None) -> dict[str, PolicyManifestEntry]:
    """Verify every pack listed in policies/manifest.json."""
    base = policies_dir or settings.POLICY_DIR
    manifest = load_manifest(base)
    verified: dict[str, PolicyManifestEntry] = {}
    for filename in manifest.packs:
        entry, _ = verify_policy_pack_integrity(filename, policies_dir=base)
        verified[filename] = entry
    return verified
