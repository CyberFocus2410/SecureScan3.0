"""Finding normalization, deduplication, and persistence service."""
import hashlib
import uuid
from typing import List, Dict, Tuple
from sqlalchemy.orm import Session

from app.core.security import redact_text, assert_no_raw_secret
from app.models.models import (
    AuditModel,
    FindingModel,
    EvidenceModel,
    RepositoryModel,
    ScannerRunModel
)
from app.schemas.finding import FindingCreate
from app.schemas.enums import EvidenceTier
from app.evidence.normalizers import normalize_file_path
from app.scanners.base import ScannerExecutionResult
from app.scanners.evidence_bridge import normalize_execution_result_to_evidence
from app.services.finding_engine import compute_unified_priority, enrich_standards_mapping


def normalize_and_persist_scan_results(
    db: Session,
    audit_id: str,
    scanner_results: list[ScannerExecutionResult]
) -> tuple[int, bool]:
    """
    Normalize disparate scanner outputs into single Finding and Evidence records.
    Deduplicates findings ONLY when source file, line range, and category match.
    Enforces Partial-Failure Rule: any scanner failure sets audit status to PARTIAL.
    Returns (total_findings_count, has_failures).
    """
    audit = db.query(AuditModel).filter(AuditModel.id == audit_id).first()
    if not audit:
        return 0, False

    repo = db.query(RepositoryModel).filter(RepositoryModel.id == audit.repository_id).first() if audit.repository_id else None
    source_revision = (
        getattr(repo, "last_commit_sha", None)
        or getattr(repo, "commit_sha", None)
        or (audit.coverage_json or {}).get("commit_sha")
    )

    has_failures = False
    total_findings = 0

    # 1. Normalize via Evidence Bridge and record Scanner Runs
    bridge_results: list[tuple[ScannerExecutionResult, dict]] = []
    for res in scanner_results:
        if res.status not in ("COMPLETED", "NOT_APPLICABLE"):
            has_failures = True

        bridge_ev = normalize_execution_result_to_evidence(
            res,
            audit_id=audit_id,
            organization_id=getattr(audit, "organization_id", None),
            project_id=getattr(audit, "project_id", None),
            source_revision=source_revision,
            execution_receipt_ref=res.execution_ref,
        )
        bridge_results.append((res, bridge_ev))

        scanner_name = res.scanner.value if hasattr(res.scanner, "value") else str(res.scanner)
        run_model = ScannerRunModel(
            id=res.execution_ref or str(uuid.uuid4()),
            audit_id=audit_id,
            scanner=res.source_tool or scanner_name,
            version=res.version,
            status=res.status,
            duration_ms=res.duration_ms,
            findings_count=len(res.raw_findings),
            provenance={
                "engine": res.source_tool or scanner_name,
                "fallback": res.fallback,
                "external_status": res.external_status,
                "exit_code": res.exit_code,
                "validation": "RECORDED_EXECUTION" if res.status == "COMPLETED" else "NOT_VERIFIED",
                "outcome": bridge_ev.get("outcome"),
                "canonical_evidence_state": bridge_ev.get("canonical_evidence_state"),
                "deduplicated_count": bridge_ev.get("deduplicated_count", 0),
                "evidence_metadata": bridge_ev.get("evidence_metadata") or {},
                "source_revision": source_revision,
            },
            error_code=res.error_code or (res.error_message[:50] if res.error_message else None)
        )
        db.add(run_model)
        db.commit()

    # 2. Collect and deduplicate findings across scanners
    # Deduplication map key: (canonical_path, start_line, end_line, category, canonical_rule_id)
    dedupe_map: dict[tuple[str, int, int, str, str], FindingModel] = {}

    TEST_AND_FIXTURE_PREFIXES = (
        "fixtures/",
        "tests/",
        "backend/tests/",
        "frontend/tests/",
        "test/",
        "__tests__/",
        "scripts/",
        "backend/app/scanners/",
        "backend/app/rules/",
        "node_modules/",
        "frontend/node_modules/",
        "dist/",
        "frontend/dist/",
        "build/",
        ".cache/",
        "__pycache__/",
        ".pytest_cache/",
        ".venv/",
        "venv/",
    )

    for res, bridge_ev in bridge_results:
        # Normalize raw findings through adapter (skip non-COMPLETED/readiness-only outputs)
        if not res.raw_findings or str(res.status).upper() != "COMPLETED":
            continue

        bridge_by_rule_loc = {
            (bf["rule_id"], bf["file_path"], bf["start_line"], bf["end_line"]): bf
            for bf in (bridge_ev.get("findings") or [])
        }

        for raw in res.raw_findings:
            # Deterministic fingerprint
            clean_path = raw.file_path.replace("\\", "/").lstrip("/")

            # Clean up absolute worktree prefix if present
            if "worktrees/" in clean_path:
                clean_path = clean_path.split("worktrees/")[-1]
                if "/" in clean_path:
                    clean_path = clean_path.split("/", 1)[-1]
                else:
                    clean_path = "."

            # Exclude test fixtures, unit test suites, demo scripts, build/cache assets, and scanner internal rules
            if (
                any(clean_path.startswith(prefix) for prefix in TEST_AND_FIXTURE_PREFIXES)
                or "/fixtures/" in clean_path
                or "/tests/" in clean_path
                or "/node_modules/" in clean_path
                or "/dist/" in clean_path
                or "/__pycache__/" in clean_path
                or clean_path.endswith(("_report.json", ".pyc"))
            ):
                continue

            fp_raw = f"{raw.rule_id}:{clean_path}:{raw.start_line}:{raw.end_line}:{raw.category}"
            fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()

            # Parser-level redaction assertion
            clean_snippet = redact_text(raw.raw_snippet)

            scanner_name = res.scanner.value if hasattr(res.scanner, "value") else str(res.scanner)
            tool_name = raw.source_tool or res.source_tool or scanner_name
            source_version = raw.source_version or res.version
            scanner_signal = f"Reported by {tool_name}"

            norm_lookup_path = normalize_file_path(raw.file_path) or "."
            bf_meta = (
                bridge_by_rule_loc.get((raw.rule_id, norm_lookup_path, raw.start_line, raw.end_line))
                or bridge_by_rule_loc.get((raw.rule_id, clean_path, raw.start_line, raw.end_line))
                or {}
            )
            canon_rule_id = str(bf_meta.get("canonical_rule_id") or raw.rule_id)
            native_sev = str(
                bf_meta.get("native_severity")
                or raw.native_severity
                or (raw.severity.value if hasattr(raw.severity, "value") else str(raw.severity))
            )
            ev_digest = str(bf_meta.get("evidence_digest") or fingerprint)
            dedupe_fp = str(bf_meta.get("dedupe_fingerprint") or fingerprint)

            dedupe_key = (clean_path, raw.start_line, raw.end_line, raw.category, canon_rule_id)

            if dedupe_key in dedupe_map:
                # Merge secondary scanner metadata into existing finding AND preserve supporting evidence
                existing = dedupe_map[dedupe_key]
                merged_cwes = sorted(list(set(existing.cwe_ids or []).union(set(raw.cwe_ids))))
                merged_owasps = sorted(list(set(existing.owasp_refs or []).union(set(raw.owasp_refs))))
                existing.cwe_ids = merged_cwes
                existing.owasp_refs = merged_owasps

                signals = list(existing.signals or [])
                if scanner_signal not in signals:
                    signals.append(scanner_signal)
                existing.signals = signals

                # Preserve secondary supporting evidence row so corroboration is never discarded
                db.add(EvidenceModel(
                    id=str(uuid.uuid4()),
                    audit_id=audit_id,
                    finding_id=existing.id,
                    tier=EvidenceTier.E1_SOURCE_CODE.value,
                    path=clean_path,
                    start_line=raw.start_line,
                    end_line=raw.end_line,
                    redacted_excerpt=clean_snippet,
                    raw_data={
                        **(raw.raw_metadata or {}),
                        "tool_id": tool_name,
                        "tool_version": source_version,
                        "native_severity": native_sev,
                        "normalized_severity": raw.severity.value if hasattr(raw.severity, "value") else str(raw.severity),
                        "canonical_rule_id": canon_rule_id,
                        "dedupe_fingerprint": dedupe_fp,
                        "evidence_digest": ev_digest,
                        "source_revision": source_revision,
                        "organization_id": getattr(audit, "organization_id", None),
                        "project_id": getattr(audit, "project_id", None),
                        "scanner_execution_ref": res.execution_ref,
                        "corroborated_secondary": True,
                    },
                    provenance=f"{tool_name}:{source_version}:{raw.rule_id}",
                ))
            else:
                finding_id = str(uuid.uuid4())
                sev_val = raw.severity.value if hasattr(raw.severity, "value") else str(raw.severity)
                conf_val = raw.confidence.value if hasattr(raw.confidence, "value") else str(raw.confidence)
                prio = compute_unified_priority(severity=sev_val, confidence=conf_val)
                stds = enrich_standards_mapping(raw.cwe_ids, raw.owasp_refs)

                # Determine engine and tool provenance (Section 5 & 6)
                engine_val = "sast"
                if raw.category == "secrets":
                    engine_val = "secrets"
                elif raw.category == "dependency":
                    engine_val = "sca"
                elif raw.rule_id.startswith("iac-docker"):
                    engine_val = "container"
                elif raw.rule_id.startswith("ci-"):
                    engine_val = "ci"
                elif raw.rule_id.startswith("iac-") or raw.rule_id.startswith("cloud-"):
                    engine_val = "iac"
                elif raw.rule_id.startswith("db-"):
                    engine_val = "db"
                elif raw.category in ("injection", "auth", "api", "misconfig"):
                    engine_val = "sast"

                clean_title = redact_text(raw.title or "")
                clean_desc = redact_text(raw.description or "")

                finding_model = FindingModel(
                    id=finding_id,
                    audit_id=audit_id,
                    fingerprint=fingerprint,
                    scanner_name=scanner_name,
                    scanner_version=source_version,
                    rule_id=raw.rule_id,
                    category=raw.category,
                    severity=sev_val,
                    confidence=conf_val,
                    title=clean_title,
                    description=clean_desc,
                    file_path=clean_path,
                    start_line=raw.start_line,
                    end_line=raw.end_line,
                    cwe_ids=raw.cwe_ids,
                    owasp_refs=raw.owasp_refs,
                    redacted_snippet=clean_snippet,
                    technical_fix=raw.technical_fix,
                    validation_steps=raw.validation_steps,
                    engine=engine_val,
                    tool=tool_name,
                    tool_version=source_version,
                    verified_state="CONFIRMED" if conf_val == "CONFIRMED" else "LIKELY",
                    priority=prio,
                    standards=stds,
                    plain_title=clean_title,
                    plain_summary=clean_desc,
                    why_it_matters=f"Vulnerability in {clean_path} affecting application security posture.",
                    how_to_fix=raw.technical_fix or "Remediate source code according to safe patterns.",
                    how_to_verify_fix=raw.validation_steps or "Re-scan repository worktree.",
                    fix_effort="30 minutes",
                    signals=[scanner_signal],
                    status="open"
                )
                db.add(finding_model)

                # Persist corresponding Evidence record
                is_config_file = any(clean_path.endswith(ext) for ext in [".yaml", ".yml", ".json", ".tf", ".env", ".rules", ".toml"]) or "dockerfile" in clean_path.lower()
                tier_val = EvidenceTier.E2_CONFIG_MANIFEST.value if (raw.category == "dependency" or is_config_file) else EvidenceTier.E1_SOURCE_CODE.value

                evidence_model = EvidenceModel(
                    id=str(uuid.uuid4()),
                    audit_id=audit_id,
                    finding_id=finding_id,
                    tier=tier_val,
                    path=clean_path,
                    start_line=raw.start_line,
                    end_line=raw.end_line,
                    redacted_excerpt=clean_snippet,
                    raw_data={
                        **(raw.raw_metadata or {}),
                        "tool_id": tool_name,
                        "tool_version": source_version,
                        "native_severity": native_sev,
                        "normalized_severity": sev_val,
                        "canonical_rule_id": canon_rule_id,
                        "dedupe_fingerprint": dedupe_fp,
                        "evidence_digest": ev_digest,
                        "source_revision": source_revision,
                        "organization_id": getattr(audit, "organization_id", None),
                        "project_id": getattr(audit, "project_id", None),
                        "scanner_execution_ref": res.execution_ref,
                    },
                    provenance=f"{tool_name}:{source_version}:{raw.rule_id}"
                )
                db.add(evidence_model)

                dedupe_map[dedupe_key] = finding_model
                total_findings += 1

    db.commit()

    # 3. Update Audit status
    if has_failures:
        audit.status = "PARTIAL"
        audit.current_stage = "NORMALIZING"
    else:
        audit.status = "NORMALIZING"
        audit.current_stage = "NORMALIZING"

    db.commit()
    return total_findings, has_failures
