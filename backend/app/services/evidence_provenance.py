"""Serialize execution evidence with proof from the authoritative reconciliation."""
from app.core.evidence import (
    classify_evidence as classify_evidence, known_version as known_version,
    known_engine as known_engine, known_confidence as known_confidence,
)


def serialize_scanner_run(run, evidence_status, accepted_refs=frozenset()):
    return {
        "id": run.id, "audit_id": run.audit_id, "scanner": run.scanner, "version": run.version,
        "status": run.status, "duration_ms": run.duration_ms, "findings_count": run.findings_count,
        "error_code": run.error_code, "provenance": run.provenance, "evidence_status": evidence_status,
        "evidence_classification": classify_evidence(
            evidence_status, status=run.status, engine=run.scanner, version=run.version, execution=run.provenance,
            accepted_execution=run.id in accepted_refs,
        ),
    }



def classify_finding(finding, evidence, audit, reconciliation):
    raw = evidence.raw_data if evidence is not None else None
    reference = raw.get("scanner_execution_ref") if isinstance(raw, dict) else None
    scanner = reconciliation.accepted_scanners.get(reference) if isinstance(reference, str) else None
    engine = finding.tool or finding.scanner_name
    version = finding.tool_version or finding.scanner_version
    accepted = bool(
        scanner and str(evidence.audit_id) == str(audit.id) and str(evidence.finding_id) == str(finding.id)
        and scanner.scanner == engine and scanner.version == version
    )
    return classify_evidence(
        audit.evidence_status, engine=engine, version=version,
        status=scanner.status if accepted else None,
        execution=scanner.provenance if accepted else None, accepted_execution=accepted,
    )
