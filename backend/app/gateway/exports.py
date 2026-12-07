"""Deterministic, secret-redacted, tenant-authorized Gateway exporters (WO-15)."""
from __future__ import annotations

import io
import json
import uuid
from enum import StrEnum
from typing import Any, Literal, Sequence
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.authorization.engine import AuthorizationDeniedError, require_authorized
from app.authorization.interfaces import (
    AuthenticatedPrincipal,
    AuthorizationDecision,
    AuthorizationRequest,
)
from app.authorization.permissions import Permission
from app.core.domain_enums import Severity
from app.evidence.schemas import (
    CanonicalFinding,
    CanonicalObservation,
    redact_evidence_text,
    redact_payload,
    sha256_hex,
)
from app.gateway.decisions import CrossTenantEvidenceError, ReleaseDecision, ReleaseGateResult

SARIF_2_1_0_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
CYCLONEDX_1_5_SCHEMA = "http://cyclonedx.org/schema/bom-1.5.schema.json"
MANDATORY_EXPORT_DISCLAIMER = (
    "Developer-assistance & release-gate export within assessed scope — "
    "not a security certificate or legal opinion."
)


class ExportFormat(StrEnum):
    """Supported Gateway release export formats."""

    SARIF = "sarif"
    CYCLONEDX = "cyclonedx"
    SPDX = "spdx"
    JSON = "json"
    PDF = "pdf"


class SbomComponentInput(BaseModel):
    """Normalized software component entry for CycloneDX 1.5 and SPDX 2.3 exports."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    version: str = Field(default="0.0.0", min_length=1)
    ecosystem: str = "generic"
    purl: str | None = None
    license: str = "NOASSERTION"
    scope: Literal["required", "optional", "excluded"] = "required"

    @field_validator("name", "version", "license", mode="before")
    @classmethod
    def _redact_fields(cls, value: Any) -> str:
        return redact_evidence_text(str(value) if value is not None else "")

    def resolved_purl(self) -> str:
        if self.purl:
            return redact_evidence_text(self.purl)
        return (
            f"pkg:{quote(self.ecosystem, safe='')}/"
            f"{quote(self.name, safe='/')}@{quote(self.version, safe='')}"
        )


class ExportArtifact(BaseModel):
    """Generated export artifact with deterministic content bytes and SHA-256 digest."""

    model_config = ConfigDict(extra="forbid")

    format: ExportFormat
    media_type: str
    filename: str
    content_bytes: bytes
    sha256: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    organization_id: str
    project_id: str
    scan_id: str
    decision: ReleaseDecision
    redacted: Literal[True] = True

    def text(self) -> str:
        """Return UTF-8 text representation for JSON/SARIF/SBOM artifacts."""
        return self.content_bytes.decode("utf-8")


def authorize_export(
    db: Session | None,
    principal: AuthenticatedPrincipal | None,
    *,
    organization_id: str,
    project_id: str,
    scan_id: str,
    export_format: ExportFormat,
) -> AuthorizationDecision:
    """Enforce default-deny tenant & RBAC authorization via central require_authorized."""
    if db is None or principal is None:
        denied = AuthorizationDecision(
            allowed=False,
            permission=Permission.EVIDENCE_EXPORT,
            reason="Authenticated principal and authorization session are required for export.",
            principal_id=principal.user_id if principal else "anonymous",
            organization_id=organization_id,
            project_id=project_id,
            resource_type="release_export",
            resource_id=f"{scan_id}:{export_format.value}",
            reason_code="AUTHENTICATION_REQUIRED",
            policy_revision="02.4",
        )
        raise AuthorizationDeniedError(denied, status_code=403)

    return require_authorized(
        db,
        AuthorizationRequest(
            principal=principal,
            permission=Permission.EVIDENCE_EXPORT,
            organization_id=organization_id,
            project_id=project_id,
            resource_type="release_export",
            resource_id=f"{scan_id}:{export_format.value}",
        ),
        record_audit=True,
        not_found_on_deny=True,
    )


def _validate_tenant_consistency(
    gate_result: ReleaseGateResult,
    findings: Sequence[CanonicalFinding],
    observations: Sequence[CanonicalObservation],
) -> None:
    for f in findings:
        if (
            f.organization_id != gate_result.organization_id
            or f.project_id != gate_result.project_id
        ):
            raise CrossTenantEvidenceError(
                f"Cannot export finding '{f.finding_id}' across tenants "
                f"({f.organization_id}/{f.project_id} != "
                f"{gate_result.organization_id}/{gate_result.project_id})."
            )
    for o in observations:
        if (
            o.organization_id != gate_result.organization_id
            or o.project_id != gate_result.project_id
        ):
            raise CrossTenantEvidenceError(
                f"Cannot export observation '{o.observation_id}' across tenants "
                f"({o.organization_id}/{o.project_id} != "
                f"{gate_result.organization_id}/{gate_result.project_id})."
            )


def _sort_findings(findings: Sequence[CanonicalFinding]) -> list[CanonicalFinding]:
    return sorted(
        findings,
        key=lambda f: (
            f.canonical_rule_id,
            f.severity.value,
            f.location.file_path or f.location.endpoint or "",
            f.location.start_line or 0,
            f.fingerprint,
            f.finding_id,
        ),
    )


def _sort_components(
    components: Sequence[SbomComponentInput | dict[str, Any]],
) -> list[SbomComponentInput]:
    parsed = [
        c if isinstance(c, SbomComponentInput) else SbomComponentInput.model_validate(c)
        for c in components
    ]
    return sorted(parsed, key=lambda c: (c.name.lower(), c.version, c.ecosystem, c.resolved_purl()))


def _severity_to_sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _deterministic_timestamp(gate_result: ReleaseGateResult) -> str:
    return gate_result.evaluated_at.strftime("%Y-%m-%dT%H:%M:%SZ")


def _deterministic_uuid(seed_str: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, seed_str))


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    sanitized_obj = redact_payload(payload)
    serialized = json.dumps(sanitized_obj, sort_keys=True, indent=2, ensure_ascii=False)
    redacted_text = redact_evidence_text(serialized)
    return (redacted_text + "\n").encode("utf-8")


def _build_sarif_bytes(
    gate_result: ReleaseGateResult,
    findings: Sequence[CanonicalFinding],
) -> bytes:
    sorted_findings = _sort_findings(findings)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in sorted_findings:
        rule_id = redact_evidence_text(f.canonical_rule_id or f.rule_id)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": redact_evidence_text(f.title)[:120] or rule_id,
                "shortDescription": {"text": redact_evidence_text(f.title)},
                "fullDescription": {
                    "text": redact_evidence_text(f.description or f.title)
                },
                "defaultConfiguration": {
                    "level": _severity_to_sarif_level(f.severity)
                },
                "properties": {
                    "category": redact_evidence_text(f.category),
                    "severity": f.severity.value,
                    "tags": sorted(
                        {"security", redact_evidence_text(f.category), *f.compliance_controls}
                    ),
                },
            }

        uri = (f.location.file_path or f.location.endpoint or "unknown").replace("\\", "/")
        start_line = max(1, int(f.location.start_line or 1))
        end_line = max(start_line, int(f.location.end_line or start_line))

        results.append(
            {
                "ruleId": rule_id,
                "level": _severity_to_sarif_level(f.severity),
                "message": {
                    "text": redact_evidence_text(f.description or f.title),
                },
                "fingerprints": {
                    "securescan/v1": f.fingerprint,
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": redact_evidence_text(uri),
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": start_line,
                                "endLine": end_line,
                            },
                        }
                    }
                ],
                "properties": {
                    "findingId": f.finding_id,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "evidenceState": f.evidence_state.value,
                    "validationState": f.validation_state.value,
                    "engineId": f.engine_id,
                    "engineVersion": f.engine_version,
                    "provenanceDigest": f.provenance.digest,
                },
            }
        )

    ordered_rules = [rules[k] for k in sorted(rules)]
    sarif_doc = {
        "$schema": SARIF_2_1_0_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecureScan",
                        "version": "3.0.0",
                        "informationUri": "https://github.com/CyberFocus2410/SecureScan",
                        "rules": ordered_rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": gate_result.decision
                        in (ReleaseDecision.READY, ReleaseDecision.CONDITIONALLY_READY),
                        "endTimeUtc": _deterministic_timestamp(gate_result),
                        "properties": {
                            "releaseDecision": gate_result.decision.value,
                            "decisionDigestSha256": gate_result.decision_digest_sha256,
                            "disclaimer": MANDATORY_EXPORT_DISCLAIMER,
                        },
                    }
                ],
                "properties": {
                    "organizationId": gate_result.organization_id,
                    "projectId": gate_result.project_id,
                    "scanId": gate_result.scan_id,
                    "repoRevision": gate_result.repo_revision,
                    "releaseDecision": gate_result.decision.value,
                    "missingEngines": list(gate_result.missing_engines),
                    "coverageLimitations": list(gate_result.coverage_limitations),
                    "gateBreakdown": [
                        g.model_dump(mode="json") for g in gate_result.gate_breakdown
                    ],
                },
                "results": results,
            }
        ],
    }
    return _canonical_json_bytes(sarif_doc)


def _build_cyclonedx_bytes(
    gate_result: ReleaseGateResult,
    findings: Sequence[CanonicalFinding],
    components: Sequence[SbomComponentInput | dict[str, Any]],
    *,
    project_name: str,
) -> bytes:
    sorted_components = _sort_components(components)
    sorted_findings = _sort_findings(findings)
    seed_base = (
        f"cyclonedx:{gate_result.organization_id}:{gate_result.project_id}:"
        f"{gate_result.scan_id}:{gate_result.repo_revision}"
    )

    cdx_components: list[dict[str, Any]] = []
    for c in sorted_components:
        purl = c.resolved_purl()
        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": c.name,
            "version": c.version,
            "purl": purl,
            "scope": c.scope,
            "properties": [
                {"name": "securescan:ecosystem", "value": c.ecosystem},
            ],
        }
        if c.license and c.license not in {"UNKNOWN", "NOASSERTION"}:
            entry["licenses"] = [{"license": {"id": c.license}}]
        cdx_components.append(entry)

    root_ref = f"pkg:securescan/{quote(project_name, safe='')}@{quote(gate_result.repo_revision, safe='')}"
    vulnerabilities: list[dict[str, Any]] = []
    for f in sorted_findings:
        sev = f.severity.value.lower()
        vulnerabilities.append(
            {
                "id": redact_evidence_text(f.canonical_rule_id or f.rule_id),
                "source": {"name": f"SecureScan:{f.engine_id}"},
                "ratings": [
                    {
                        "severity": sev,
                        "method": "other",
                    }
                ],
                "description": redact_evidence_text(f.description or f.title),
                "affects": [{"ref": root_ref}],
                "properties": [
                    {"name": "securescan:finding_id", "value": f.finding_id},
                    {"name": "securescan:evidence_state", "value": f.evidence_state.value},
                    {"name": "securescan:fingerprint", "value": f.fingerprint},
                ],
            }
        )

    bom: dict[str, Any] = {
        "$schema": CYCLONEDX_1_5_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{_deterministic_uuid(seed_base)}",
        "version": 1,
        "metadata": {
            "timestamp": _deterministic_timestamp(gate_result),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "SecureScan Gateway",
                        "version": "3.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": redact_evidence_text(project_name),
                "version": redact_evidence_text(gate_result.repo_revision),
            },
            "properties": [
                {"name": "securescan:organization_id", "value": gate_result.organization_id},
                {"name": "securescan:project_id", "value": gate_result.project_id},
                {"name": "securescan:scan_id", "value": gate_result.scan_id},
                {"name": "securescan:release_decision", "value": gate_result.decision.value},
                {"name": "securescan:decision_digest_sha256", "value": gate_result.decision_digest_sha256},
                {"name": "securescan:missing_engines", "value": ",".join(gate_result.missing_engines) or "none"},
                {"name": "securescan:coverage_limitations", "value": " | ".join(gate_result.coverage_limitations)},
            ],
        },
        "components": cdx_components,
        "vulnerabilities": vulnerabilities,
    }
    return _canonical_json_bytes(bom)


def _build_spdx_bytes(
    gate_result: ReleaseGateResult,
    components: Sequence[SbomComponentInput | dict[str, Any]],
    *,
    project_name: str,
) -> bytes:
    sorted_components = _sort_components(components)
    ts = _deterministic_timestamp(gate_result)
    ns_uuid = _deterministic_uuid(
        f"spdx:{gate_result.organization_id}:{gate_result.project_id}:"
        f"{gate_result.scan_id}:{gate_result.repo_revision}"
    )

    packages: list[dict[str, Any]] = [
        {
            "SPDXID": "SPDXRef-RootPackage",
            "name": redact_evidence_text(project_name),
            "versionInfo": redact_evidence_text(gate_result.repo_revision),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
        }
    ]
    relationships: list[dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-RootPackage",
        }
    ]

    for idx, c in enumerate(sorted_components, start=1):
        spdx_id = f"SPDXRef-Package-{idx}"
        declared_lic = (
            c.license if c.license not in ("", "UNKNOWN", "NOASSERTION") else "NOASSERTION"
        )
        packages.append(
            {
                "SPDXID": spdx_id,
                "name": c.name,
                "versionInfo": c.version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": declared_lic,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": c.resolved_purl(),
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            }
        )

    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{redact_evidence_text(project_name)}-SBOM",
        "documentNamespace": f"https://securescanbox.xyz/spdx/{quote(project_name, safe='')}-{ns_uuid}",
        "creationInfo": {
            "created": ts,
            "creators": ["Tool: SecureScan-3.0.0"],
        },
        "packages": packages,
        "relationships": relationships,
        "annotations": [
            {
                "annotationDate": ts,
                "annotationType": "OTHER",
                "annotator": "Tool: SecureScan-3.0.0",
                "comment": json.dumps(
                    {
                        "organization_id": gate_result.organization_id,
                        "project_id": gate_result.project_id,
                        "scan_id": gate_result.scan_id,
                        "decision": gate_result.decision.value,
                        "decision_digest_sha256": gate_result.decision_digest_sha256,
                        "missing_engines": gate_result.missing_engines,
                        "coverage_limitations": gate_result.coverage_limitations,
                        "disclaimer": MANDATORY_EXPORT_DISCLAIMER,
                    },
                    sort_keys=True,
                ),
            }
        ],
    }
    return _canonical_json_bytes(spdx_doc)


def _build_canonical_json_bytes(
    gate_result: ReleaseGateResult,
    findings: Sequence[CanonicalFinding],
    components: Sequence[SbomComponentInput | dict[str, Any]],
) -> bytes:
    sorted_findings = _sort_findings(findings)
    sorted_components = _sort_components(components)
    doc = {
        "schema_version": "3.0.0",
        "disclaimer": MANDATORY_EXPORT_DISCLAIMER,
        "release_gate": gate_result.model_dump(mode="json"),
        "findings": [f.model_dump(mode="json") for f in sorted_findings],
        "components": [c.model_dump(mode="json") for c in sorted_components],
    }
    return _canonical_json_bytes(doc)


def _escape_pdf_text(text: str) -> str:
    ascii_safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_minimal_pdf_1_4(lines: list[str]) -> bytes:
    """Pure-Python deterministic %PDF-1.4 fallback without external dependencies."""
    content_ops = ["BT", "/F1 10 Tf", "50 780 Td", "14 TL"]
    for idx, line in enumerate(lines[:50]):
        escaped = _escape_pdf_text(line)
        if idx == 0:
            content_ops.append(f"({escaped}) Tj")
        else:
            content_ops.append(f"T* ({escaped}) Tj")
    content_ops.append("ET")
    stream_bytes = "\n".join(content_ops).encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        ),
    ]

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("latin-1"))
    buf.write(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "latin-1"
        )
    )
    return buf.getvalue()


def _build_pdf_bytes(
    gate_result: ReleaseGateResult,
    findings: Sequence[CanonicalFinding],
) -> bytes:
    """Generate a deterministic, secret-redacted %PDF-1.4 executive release-gate report."""
    sorted_findings = _sort_findings(findings)
    lines: list[str] = [
        "SecureScan 3.0 Release Gate Summary",
        MANDATORY_EXPORT_DISCLAIMER,
        f"Decision: {gate_result.decision.value}",
        f"Organization: {gate_result.organization_id} | Project: {gate_result.project_id}",
        f"Scan ID: {gate_result.scan_id} | Revision: {gate_result.repo_revision}",
        f"Policy: {gate_result.policy_id} v{gate_result.policy_version}",
        f"Decision Digest: {gate_result.decision_digest_sha256}",
        f"Evaluated At: {_deterministic_timestamp(gate_result)}",
        f"Assessed Scopes: {', '.join(gate_result.assessed_scopes) or 'NONE'}",
        f"Missing Engines: {', '.join(gate_result.missing_engines) or 'none'}",
        "Gate Breakdown:",
    ]
    for g in gate_result.gate_breakdown:
        lines.append(
            f"  - [{g.status.value}] {g.gate_id} ({g.name}) -> {g.decision_impact.value}"
        )
    lines.append("Coverage Limitations:")
    for lim in gate_result.coverage_limitations[:8]:
        lines.append(f"  * {lim[:110]}")
    lines.append(f"Findings ({len(sorted_findings)} total):")
    for f in sorted_findings[:25]:
        loc = f.location.file_path or f.location.endpoint or "unknown"
        lines.append(
            f"  - [{f.severity.value}/{f.evidence_state.value}] {f.canonical_rule_id}: {f.title[:65]} ({loc})"
        )

    sanitized_lines = [redact_evidence_text(line) for line in lines]

    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas

        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=A4, pdfVersion=(1, 4), invariant=1)
        c.setPageCompression(0)
        c._doc._ID = _deterministic_uuid(
            f"pdf:{gate_result.organization_id}:{gate_result.project_id}:{gate_result.scan_id}"
        ).encode("ascii")
        c.setTitle("SecureScan 3.0 Release Gate Report")
        c.setAuthor("SecureScan Gateway")
        c.setFont("Helvetica", 9)

        y = 805
        for idx, line in enumerate(sanitized_lines):
            if y < 48:
                c.showPage()
                c.setFont("Helvetica", 9)
                y = 805
            if idx == 0:
                c.setFont("Helvetica-Bold", 13)
                c.drawString(40, y, line)
                c.setFont("Helvetica", 9)
                y -= 20
            else:
                c.drawString(40, y, line[:120])
                y -= 13
        c.save()
        return buf.getvalue()
    except Exception:
        return _build_minimal_pdf_1_4(sanitized_lines)


def render_release_export(
    *,
    export_format: ExportFormat | str,
    gate_result: ReleaseGateResult,
    findings: Sequence[CanonicalFinding] = (),
    observations: Sequence[CanonicalObservation] = (),
    components: Sequence[SbomComponentInput | dict[str, Any]] = (),
    project_name: str | None = None,
) -> ExportArtifact:
    """Render a deterministic, secret-redacted export artifact (pure formatting, tenant-checked)."""
    _validate_tenant_consistency(gate_result, findings, observations)
    fmt = export_format if isinstance(export_format, ExportFormat) else ExportFormat(str(export_format).lower())
    resolved_project = project_name or gate_result.project_id

    if fmt == ExportFormat.SARIF:
        content = _build_sarif_bytes(gate_result, findings)
        media_type = "application/sarif+json"
        ext = "sarif.json"
    elif fmt == ExportFormat.CYCLONEDX:
        content = _build_cyclonedx_bytes(
            gate_result, findings, components, project_name=resolved_project
        )
        media_type = "application/vnd.cyclonedx+json"
        ext = "cyclonedx.json"
    elif fmt == ExportFormat.SPDX:
        content = _build_spdx_bytes(
            gate_result, components, project_name=resolved_project
        )
        media_type = "application/spdx+json"
        ext = "spdx.json"
    elif fmt == ExportFormat.JSON:
        content = _build_canonical_json_bytes(gate_result, findings, components)
        media_type = "application/json"
        ext = "release-gate.json"
    elif fmt == ExportFormat.PDF:
        content = _build_pdf_bytes(gate_result, findings)
        media_type = "application/pdf"
        ext = "release-gate.pdf"
    else:
        raise ValueError(f"Unsupported export format: {export_format!r}")

    return ExportArtifact(
        format=fmt,
        media_type=media_type,
        filename=f"{gate_result.scan_id}.{ext}",
        content_bytes=content,
        sha256=sha256_hex(content),
        organization_id=gate_result.organization_id,
        project_id=gate_result.project_id,
        scan_id=gate_result.scan_id,
        decision=gate_result.decision,
    )


def export_release_artifact(
    *,
    db: Session | None,
    principal: AuthenticatedPrincipal | None,
    export_format: ExportFormat | str,
    gate_result: ReleaseGateResult,
    findings: Sequence[CanonicalFinding] = (),
    observations: Sequence[CanonicalObservation] = (),
    components: Sequence[SbomComponentInput | dict[str, Any]] = (),
    project_name: str | None = None,
) -> ExportArtifact:
    """Authorize via central RBAC (`require_authorized`) and render deterministic redacted export."""
    fmt = export_format if isinstance(export_format, ExportFormat) else ExportFormat(str(export_format).lower())
    authorize_export(
        db,
        principal,
        organization_id=gate_result.organization_id,
        project_id=gate_result.project_id,
        scan_id=gate_result.scan_id,
        export_format=fmt,
    )
    return render_release_export(
        export_format=fmt,
        gate_result=gate_result,
        findings=findings,
        observations=observations,
        components=components,
        project_name=project_name,
    )
