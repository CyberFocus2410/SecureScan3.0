"""SecureScan 3.0 Release Gate CI CLI entrypoint (`securescan ci`, WO-15)."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.authorization.engine import AuthorizationDeniedError
from app.authorization.interfaces import AuthenticatedPrincipal
from app.authorization.permissions import PrincipalType
from app.compliance.dpdp import DpdpAssessmentReport
from app.compliance.frameworks import FrameworksAssessmentReport
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import CanonicalFinding, CanonicalObservation, redact_evidence_text
from app.gateway.decisions import (
    CrossTenantEvidenceError,
    EngineAssessmentInput,
    ReleaseDecision,
    ReleaseGateEvaluator,
    ReleaseGateResult,
)
from app.gateway.exports import (
    ExportArtifact,
    ExportFormat,
    SbomComponentInput,
    export_release_artifact,
    render_release_export,
)
from app.gateway.policy_as_code import (
    PolicyValidationError,
    PolicyWaiver,
    ReleasePolicyPack,
    load_policy_file,
)
from app.risk.model import RiskAssessmentReport

EXIT_READY = 0
EXIT_CONDITIONAL_STRICT = 1
EXIT_BLOCKED = 2
EXIT_INSUFFICIENT_EVIDENCE = 3
EXIT_UNAUTHORIZED = 4
EXIT_INVALID_INPUT = 5


class CiAssessmentBundle(BaseModel):
    """Input JSON bundle consumed by `securescan ci`."""

    model_config = ConfigDict(extra="forbid")

    organization_id: str = Field(..., min_length=1)
    project_id: str = Field(..., min_length=1)
    scan_id: str = Field(..., min_length=1)
    repo_revision: str = "HEAD"
    project_name: str | None = None
    assessed_scopes: list[str] = Field(default_factory=lambda: ["SECURITY"])
    findings: list[CanonicalFinding] = Field(default_factory=list)
    observations: list[CanonicalObservation] = Field(default_factory=list)
    engine_results: list[NormalizedAdapterResult | EngineAssessmentInput] = Field(
        default_factory=list
    )
    dpdp_report: DpdpAssessmentReport | None = None
    frameworks_report: FrameworksAssessmentReport | None = None
    risk_report: RiskAssessmentReport | None = None
    policy: ReleasePolicyPack | None = None
    waivers: list[PolicyWaiver] = Field(default_factory=list)
    components: list[SbomComponentInput] = Field(default_factory=list)
    as_of_time: datetime | None = None
    extra_coverage_limitations: list[str] = Field(default_factory=list)
    declared_score_percent: float | None = None


def exit_code_for_decision(decision: ReleaseDecision, *, strict: bool = False) -> int:
    """Map ReleaseDecision to deterministic CI exit code."""
    if decision == ReleaseDecision.READY:
        return EXIT_READY
    if decision == ReleaseDecision.CONDITIONALLY_READY:
        return EXIT_CONDITIONAL_STRICT if strict else EXIT_READY
    if decision == ReleaseDecision.BLOCKED:
        return EXIT_BLOCKED
    if decision == ReleaseDecision.INSUFFICIENT_EVIDENCE:
        return EXIT_INSUFFICIENT_EVIDENCE
    return EXIT_BLOCKED


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securescan ci",
        description="SecureScan 3.0 Release Gate Evaluator and Artifact Exporter",
    )
    parser.add_argument(
        "--input",
        "-i",
        required=True,
        help="Path to the assessment bundle JSON file.",
    )
    parser.add_argument(
        "--policy",
        "-p",
        default=None,
        help="Optional path to declarative YAML or JSON release policy file.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat 'Conditionally ready' as a non-zero CI exit code (exit 1).",
    )
    parser.add_argument("--sarif", default=None, help="Output file path for SARIF 2.1.0 JSON.")
    parser.add_argument(
        "--cyclonedx", default=None, help="Output file path for CycloneDX 1.5 JSON."
    )
    parser.add_argument("--spdx", default=None, help="Output file path for SPDX 2.3 JSON.")
    parser.add_argument("--json", default=None, help="Output file path for Canonical JSON.")
    parser.add_argument("--pdf", default=None, help="Output file path for PDF summary.")
    parser.add_argument(
        "--digest-manifest",
        default=None,
        help="Optional output path for SHA-256 export digest manifest JSON.",
    )
    parser.add_argument(
        "--db-url",
        default=None,
        help="Optional SQLAlchemy DB URL to enforce live RBAC authorization via require_authorized.",
    )
    parser.add_argument(
        "--principal-user-id",
        default=None,
        help="Authenticated user_id for live RBAC authorization check (requires --db-url).",
    )
    return parser


def _write_artifact(path_str: str, artifact: ExportArtifact) -> dict[str, Any]:
    target = Path(path_str)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(artifact.content_bytes)
    return {
        "format": artifact.format.value,
        "path": str(target),
        "sha256": artifact.sha256,
        "bytes": len(artifact.content_bytes),
    }


def run_ci_gate(argv: Sequence[str] | None = None) -> tuple[int, ReleaseGateResult | None, dict[str, ExportArtifact]]:
    """Execute CI release-gate evaluation and optional export generation."""
    arg_list = list(sys.argv[1:] if argv is None else argv)
    if arg_list and arg_list[0] == "ci":
        arg_list = arg_list[1:]

    parser = _build_parser()
    try:
        args = parser.parse_args(arg_list)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_INVALID_INPUT
        return code, None, {}

    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"[!] Input bundle not found: {input_path}", file=sys.stderr)
        return EXIT_INVALID_INPUT, None, {}

    try:
        raw_bundle = json.loads(input_path.read_text(encoding="utf-8"))
        bundle = CiAssessmentBundle.model_validate(raw_bundle)
    except Exception as exc:
        print(
            f"[!] Invalid assessment bundle: {redact_evidence_text(str(exc))}",
            file=sys.stderr,
        )
        return EXIT_INVALID_INPUT, None, {}

    policy: ReleasePolicyPack | None = bundle.policy
    if args.policy:
        try:
            policy = load_policy_file(args.policy)
        except PolicyValidationError as exc:
            print(
                f"[!] Policy load error: {redact_evidence_text(str(exc))}",
                file=sys.stderr,
            )
            return EXIT_INVALID_INPUT, None, {}

    try:
        gate_result = ReleaseGateEvaluator.evaluate(
            organization_id=bundle.organization_id,
            project_id=bundle.project_id,
            scan_id=bundle.scan_id,
            repo_revision=bundle.repo_revision,
            assessed_scopes=bundle.assessed_scopes,
            findings=bundle.findings,
            observations=bundle.observations,
            engine_results=bundle.engine_results,
            dpdp_report=bundle.dpdp_report,
            frameworks_report=bundle.frameworks_report,
            risk_report=bundle.risk_report,
            policy=policy,
            waivers=bundle.waivers,
            as_of_time=bundle.as_of_time,
            extra_coverage_limitations=bundle.extra_coverage_limitations,
            declared_score_percent=bundle.declared_score_percent,
        )
    except CrossTenantEvidenceError as exc:
        print(
            f"[!] Cross-tenant evidence rejected: {redact_evidence_text(str(exc))}",
            file=sys.stderr,
        )
        return EXIT_UNAUTHORIZED, None, {}

    requested_exports: list[tuple[ExportFormat, str]] = []
    if args.sarif:
        requested_exports.append((ExportFormat.SARIF, args.sarif))
    if args.cyclonedx:
        requested_exports.append((ExportFormat.CYCLONEDX, args.cyclonedx))
    if args.spdx:
        requested_exports.append((ExportFormat.SPDX, args.spdx))
    if args.json:
        requested_exports.append((ExportFormat.JSON, args.json))
    if args.pdf:
        requested_exports.append((ExportFormat.PDF, args.pdf))

    if bool(args.db_url) != bool(args.principal_user_id):
        print(
            "[!] Both --db-url and --principal-user-id must be supplied together.",
            file=sys.stderr,
        )
        return EXIT_INVALID_INPUT, gate_result, {}

    written_artifacts: dict[str, ExportArtifact] = {}
    manifest_entries: list[dict[str, Any]] = []

    if requested_exports:
        db_engine = None
        db_session = None
        principal: AuthenticatedPrincipal | None = None
        try:
            if args.db_url and args.principal_user_id:
                db_engine = create_engine(args.db_url, connect_args={"check_same_thread": False} if args.db_url.startswith("sqlite") else {})
                SessionMaker = sessionmaker(autocommit=False, autoflush=False, bind=db_engine)
                db_session = SessionMaker()
                principal = AuthenticatedPrincipal(
                    user_id=args.principal_user_id,
                    principal_type=PrincipalType.HUMAN_USER,
                    is_active=True,
                )

            for fmt, out_path in requested_exports:
                if db_session is not None:
                    artifact = export_release_artifact(
                        db=db_session,
                        principal=principal,
                        export_format=fmt,
                        gate_result=gate_result,
                        findings=bundle.findings,
                        observations=bundle.observations,
                        components=bundle.components,
                        project_name=bundle.project_name,
                    )
                else:
                    artifact = render_release_export(
                        export_format=fmt,
                        gate_result=gate_result,
                        findings=bundle.findings,
                        observations=bundle.observations,
                        components=bundle.components,
                        project_name=bundle.project_name,
                    )
                written_artifacts[fmt.value] = artifact
                manifest_entries.append(_write_artifact(out_path, artifact))
        except AuthorizationDeniedError as exc:
            print(
                f"[!] Export authorization denied: {redact_evidence_text(str(exc))}",
                file=sys.stderr,
            )
            return EXIT_UNAUTHORIZED, gate_result, {}
        except CrossTenantEvidenceError as exc:
            print(
                f"[!] Cross-tenant export rejected: {redact_evidence_text(str(exc))}",
                file=sys.stderr,
            )
            return EXIT_UNAUTHORIZED, gate_result, {}
        finally:
            if db_session is not None:
                db_session.close()
            if db_engine is not None:
                db_engine.dispose()

    if args.digest_manifest:
        manifest_path = Path(args.digest_manifest)
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_payload = {
            "decision": gate_result.decision.value,
            "decision_digest_sha256": gate_result.decision_digest_sha256,
            "exports": manifest_entries,
        }
        manifest_path.write_text(
            json.dumps(manifest_payload, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )

    code = exit_code_for_decision(gate_result.decision, strict=bool(args.strict))
    print(f"[*] SecureScan Release Gate Decision: {gate_result.decision.value}")
    print(f"[*] Decision Digest: {gate_result.decision_digest_sha256}")
    if gate_result.missing_engines:
        print(f"[*] Missing/Not Verified Engines: {', '.join(gate_result.missing_engines)}")
    for entry in manifest_entries:
        print(f"[+] Wrote {entry['format']}: {entry['path']} (sha256={entry['sha256']})")
    return code, gate_result, written_artifacts


def securescan_ci(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for `securescan ci` / `securescan_ci`."""
    code, _, _ = run_ci_gate(argv)
    return code


def main(argv: Sequence[str] | None = None) -> int:
    """Module execution entrypoint (`python -m app.gateway.cli ci ...`)."""
    return securescan_ci(argv)


if __name__ == "__main__":
    sys.exit(main())
