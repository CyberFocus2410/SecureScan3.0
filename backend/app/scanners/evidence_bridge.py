"""Normalized finding & evidence bridge for scanner execution results (WP-02 Task 08).

Enforces:
- Tool identity and version attribution on every finding and observation.
- Native severity preserved separately from normalized SecureScan severity.
- Tenant/project ownership and immutable source revision provenance.
- Parser-boundary secret redaction (`[REDACTED:<type>]`).
- Deterministic deduplication fingerprint and SHA-256 evidence digest.
- Execution receipt reference linkage.
- Strict refusal to turn readiness-only or unverified outputs into findings.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

from app.evidence.normalizers import canonicalize_rule_id, normalize_file_path
from app.evidence.schemas import redact_evidence_text
from app.scanners.base import RawFinding, ScannerExecutionResult
from app.scanners.capabilities import classify_execution_outcome


@dataclass(frozen=True)
class NormalizedFindingRecord:
    """Canonical normalized finding record with provenance, native severity, and dedupe key."""

    tool_id: str
    tool_version: str
    rule_id: str
    canonical_rule_id: str
    title: str
    description: str
    category: str
    normalized_severity: str
    native_severity: str
    confidence: str
    file_path: str
    start_line: int
    end_line: int
    redacted_snippet: str
    organization_id: str | None
    project_id: str | None
    audit_id: str
    source_revision: str | None
    execution_receipt_ref: str | None
    dedupe_fingerprint: str
    evidence_digest: str
    cwe_ids: list[str] = field(default_factory=list)
    owasp_refs: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_execution_result_to_evidence(
    result: ScannerExecutionResult,
    *,
    audit_id: str,
    organization_id: str | None = None,
    project_id: str | None = None,
    source_revision: str | None = None,
    execution_receipt_ref: str | None = None,
    readiness_only: bool = False,
) -> dict[str, Any]:
    """Convert a ``ScannerExecutionResult`` into deduplicated, provenance-bound evidence."""
    tool_id = str(result.source_tool or getattr(result.scanner, "value", result.scanner))
    tool_version = str(result.version or "unknown")
    receipt_ref = execution_receipt_ref or result.execution_ref

    outcome, canonical_state = classify_execution_outcome(
        status=result.status,
        error_code=result.error_code,
        findings_count=len(result.raw_findings),
        readiness_only=readiness_only,
    )

    # Honesty invariant: readiness-only or non-COMPLETED runs never emit findings.
    if readiness_only or str(result.status).upper() != "COMPLETED":
        return {
            "tool_id": tool_id,
            "tool_version": tool_version,
            "status": result.status,
            "outcome": outcome.value,
            "canonical_evidence_state": canonical_state,
            "error_code": result.error_code,
            "error_message": redact_evidence_text(result.error_message),
            "organization_id": organization_id,
            "project_id": project_id,
            "audit_id": audit_id,
            "source_revision": source_revision,
            "execution_receipt_ref": receipt_ref,
            "evidence_metadata": dict(result.evidence_metadata or {}),
            "findings": [],
            "deduplicated_count": 0,
        }

    records: list[NormalizedFindingRecord] = []
    seen_fingerprints: set[str] = set()
    deduplicated_count = 0

    for raw in result.raw_findings:
        norm_path = normalize_file_path(raw.file_path) or "."
        canon_rule = canonicalize_rule_id(raw.rule_id, raw.cwe_ids, raw.category)
        dedupe_payload = f"{canon_rule}|{norm_path}|{raw.start_line}|{raw.end_line}"
        dedupe_fp = hashlib.sha256(dedupe_payload.encode("utf-8")).hexdigest()
        if dedupe_fp in seen_fingerprints:
            deduplicated_count += 1
            continue
        seen_fingerprints.add(dedupe_fp)

        redacted_snip = redact_evidence_text(raw.raw_snippet)
        redacted_desc = redact_evidence_text(raw.description)
        redacted_title = redact_evidence_text(raw.title)
        norm_sev = str(getattr(raw.severity, "value", raw.severity))
        native_sev = str(raw.native_severity or norm_sev)
        conf = str(getattr(raw.confidence, "value", raw.confidence))

        digest_basis = json.dumps(
            {
                "tool_id": tool_id,
                "tool_version": tool_version,
                "rule_id": raw.rule_id,
                "canonical_rule_id": canon_rule,
                "file_path": norm_path,
                "start_line": raw.start_line,
                "end_line": raw.end_line,
                "snippet": redacted_snip,
                "source_revision": source_revision,
                "organization_id": organization_id,
                "project_id": project_id,
            },
            sort_keys=True,
        )
        ev_digest = hashlib.sha256(digest_basis.encode("utf-8")).hexdigest()

        records.append(
            NormalizedFindingRecord(
                tool_id=tool_id,
                tool_version=tool_version,
                rule_id=raw.rule_id,
                canonical_rule_id=canon_rule,
                title=redacted_title,
                description=redacted_desc,
                category=raw.category,
                normalized_severity=norm_sev,
                native_severity=native_sev,
                confidence=conf,
                file_path=norm_path,
                start_line=raw.start_line,
                end_line=raw.end_line,
                redacted_snippet=redacted_snip,
                organization_id=organization_id,
                project_id=project_id,
                audit_id=audit_id,
                source_revision=source_revision,
                execution_receipt_ref=receipt_ref,
                dedupe_fingerprint=dedupe_fp,
                evidence_digest=ev_digest,
                cwe_ids=list(raw.cwe_ids or []),
                owasp_refs=list(raw.owasp_refs or []),
                metadata=dict(raw.raw_metadata or {}),
            )
        )

    return {
        "tool_id": tool_id,
        "tool_version": tool_version,
        "status": result.status,
        "outcome": outcome.value,
        "canonical_evidence_state": canonical_state,
        "error_code": result.error_code,
        "error_message": None,
        "organization_id": organization_id,
        "project_id": project_id,
        "audit_id": audit_id,
        "source_revision": source_revision,
        "execution_receipt_ref": receipt_ref,
        "evidence_metadata": dict(result.evidence_metadata or {}),
        "findings": [r.to_dict() for r in records],
        "deduplicated_count": deduplicated_count,
    }
