"""Unified WO-08 cybersecurity engine adapter contract with EngineRegistry and WO-04 normalization."""
from __future__ import annotations

import hashlib
import uuid
from abc import ABC
from pathlib import Path
from typing import Any

from app.core.tools import check_cli_tool, find_cli_tool
from app.evidence.normalizers import NormalizedAdapterResult, normalize_adapter_output
from app.evidence.schemas import (
    EvidenceState,
    redact_evidence_text,
    redact_payload,
)
from app.execution.engine_registry import EngineNotActiveError, EngineRegistry, EngineState
from app.scanners.base import BaseScannerAdapter, RawFinding, ScannerExecutionResult
from app.schemas.enums import ScannerName
from app.schemas.finding import FindingCreate, FindingRemediation

DEFAULT_FAILURE_SEMANTICS: dict[str, str] = {
    "crash": EvidenceState.ERROR.value,
    "timeout": EvidenceState.ERROR.value,
    "malformed_output": EvidenceState.ERROR.value,
    "tool_missing": EvidenceState.NOT_VERIFIED.value,
    "target_unverified": EvidenceState.NOT_VERIFIED.value,
    "consent_missing": EvidenceState.NOT_VERIFIED.value,
    "prerequisite_missing": EvidenceState.NOT_VERIFIED.value,
}


class CybersecurityEngineAdapter(BaseScannerAdapter, ABC):
    """Base contract for all WO-08 cybersecurity engine adapters (E06-E08, E10-E12, E14, E15)."""

    engine_id: str = ""
    tool_name: str = ""
    version: str = "1.0.0"
    timeout_seconds: int = 120
    failure_semantics: dict[str, str] = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name: str | None = None
    version_arg: str = "--version"

    def capability_descriptor(self) -> dict[str, Any]:
        """Return declared engine metadata, version, timeout, and failure semantics."""
        return {
            "engine_id": self.engine_id,
            "tool_name": self.tool_name,
            "version": self.version,
            "timeout_seconds": self.timeout_seconds,
            "failure_semantics": dict(self.failure_semantics),
        }

    def check_capability(
        self,
        registry: EngineRegistry | None = None,
        *,
        require_active: bool = True,
    ) -> tuple[bool, EngineState, str]:
        """Verify engine state against the authoritative EngineRegistry."""
        reg = registry or EngineRegistry()
        entry = reg.get(self.engine_id)
        if require_active:
            if entry.state == EngineState.ACTIVE:
                return True, entry.state, f"Engine {self.engine_id} ({entry.name}) is active."
            return (
                False,
                entry.state,
                f"Engine {self.engine_id} ({entry.name}) is '{entry.state.value}', not 'active'.",
            )
        if entry.state in (EngineState.ACTIVE, EngineState.VERIFIED, EngineState.FIXTURE_ONLY):
            return True, entry.state, f"Engine {self.engine_id} ({entry.name}) permitted in '{entry.state.value}' mode."
        return False, entry.state, f"Engine {self.engine_id} ({entry.name}) is unavailable."

    def require_active_engine(self, registry: EngineRegistry | None = None) -> None:
        """Raise EngineNotActiveError if the engine is not ACTIVE in EngineRegistry."""
        reg = registry or EngineRegistry()
        reg.require_active(self.engine_id)

    def discover_binary(self) -> str | None:
        """Locate the pinned CLI binary if one is declared for this adapter."""
        if not self.binary_name:
            return None
        return find_cli_tool(self.binary_name)

    def is_binary_available(self) -> tuple[bool, str | None]:
        """Check whether the underlying external binary is installed and executable."""
        if not self.binary_name:
            return True, self.version
        return check_cli_tool(self.binary_name, self.version_arg)

    @staticmethod
    def redact_raw_finding(finding: RawFinding) -> RawFinding:
        """Apply parser-boundary [REDACTED:<type>] scrubbing to a RawFinding."""
        finding.title = redact_evidence_text(finding.title)
        finding.description = redact_evidence_text(finding.description)
        finding.raw_snippet = redact_evidence_text(finding.raw_snippet)
        if finding.technical_fix:
            finding.technical_fix = redact_evidence_text(finding.technical_fix)
        if finding.validation_steps:
            finding.validation_steps = redact_evidence_text(finding.validation_steps)
        if finding.raw_metadata:
            finding.raw_metadata = redact_payload(finding.raw_metadata)
        return finding

    def normalize(self, raw_findings: list[RawFinding], audit_id: str) -> list[FindingCreate]:
        """Convert RawFindings into legacy FindingCreate models with parser-boundary redaction."""
        normalized: list[FindingCreate] = []
        meta = self.metadata()
        scanner_enum = meta.name if isinstance(meta.name, ScannerName) else ScannerName.CUSTOM
        for raw in raw_findings:
            self.redact_raw_finding(raw)
            fp_raw = f"{self.tool_name}:{raw.rule_id}:{raw.file_path}:{raw.start_line}:{raw.end_line}"
            fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()
            normalized.append(
                FindingCreate(
                    audit_id=uuid.UUID(audit_id),
                    fingerprint=fingerprint,
                    scanner_name=scanner_enum,
                    scanner_version=raw.source_version or self.version,
                    rule_id=raw.rule_id,
                    title=raw.title,
                    description=raw.description,
                    category=raw.category,
                    severity=raw.severity,
                    confidence=raw.confidence,
                    file_path=raw.file_path,
                    start_line=raw.start_line,
                    end_line=raw.end_line,
                    cwe_ids=list(raw.cwe_ids or []),
                    owasp_refs=list(raw.owasp_refs or []),
                    redacted_snippet=raw.raw_snippet,
                    remediation=FindingRemediation(
                        technical_fix=raw.technical_fix or f"Remediate {raw.rule_id} finding.",
                        validation_steps=raw.validation_steps or f"Re-verify with {self.tool_name}.",
                    ),
                )
            )
        return normalized

    def normalize_canonical(
        self,
        raw_output: Any,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
        exit_code: int | None = 0,
        status: str | None = None,
        error_message: str | None = None,
        engine_available: bool = True,
        applicable: bool = True,
        fallback: bool = False,
        adapter_key: str | None = None,
    ) -> NormalizedAdapterResult:
        """Normalize raw output or ScannerExecutionResult into WO-04 CanonicalFinding objects."""
        result = normalize_adapter_output(
            adapter_key or self.tool_name,
            raw_output,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            exit_code=exit_code,
            status=status,
            engine_version=self.version,
            error_message=error_message,
            engine_available=engine_available,
            applicable=applicable,
            fallback=fallback,
        )
        # Stamp declared engine_id metadata for traceability without overriding provenance normalizer key
        result.metadata.setdefault("engine_id", self.engine_id)
        result.metadata.setdefault("tool_name", self.tool_name)
        result.metadata.setdefault("timeout_seconds", self.timeout_seconds)
        result.metadata.setdefault("failure_semantics", dict(self.failure_semantics))
        return result

    def not_verified_result(
        self,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        reason: str,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Return an honest NOT_VERIFIED Canonical result (never Pass)."""
        return self.normalize_canonical(
            None,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            exit_code=None,
            status="NOT_VERIFIED",
            error_message=reason,
            engine_available=False,
        )

    def error_result(
        self,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        reason: str,
        exit_code: int | None = 2,
        status: str = "FAILED",
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Return an honest ERROR Canonical result (never Pass)."""
        return self.normalize_canonical(
            None,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            exit_code=exit_code,
            status=status,
            error_message=reason,
            engine_available=True,
        )
