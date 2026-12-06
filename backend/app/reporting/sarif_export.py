"""SARIF 2.1.0 Report Exporter adhering to OASIS SARIF standard (Step 13, ADR-002)."""
import json
import logging
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.models.models import AuditModel, EvidenceModel, FindingModel, HISTORICAL_EVIDENCE_NOTICE
from app.services.evidence_provenance import classify_evidence, classify_finding, known_confidence, known_engine, known_version
from app.services.assessment_outcome import reconcile_assessment
from app.core.security import redact_text

logger = logging.getLogger(__name__)

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


def map_severity_to_sarif_level(severity: str) -> str:
    sev = str(severity).upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    elif sev == "MEDIUM":
        return "warning"
    else:
        return "note"


def generate_sarif_report(audit_id: str, db: Session) -> str:
    """Generates standard SARIF 2.1.0 JSON representation of scan findings."""
    audit = db.query(AuditModel).filter(AuditModel.id == audit_id).first()
    findings = db.query(FindingModel).filter(FindingModel.audit_id == audit_id).all()

    reconciliation = reconcile_assessment(db, audit) if audit else None
    evidence = {row.finding_id: row for row in db.query(EvidenceModel).filter_by(audit_id=audit_id)}

    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        rule_id = f.rule_id
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "defaultConfiguration": {
                    "level": map_severity_to_sarif_level(f.severity)
                },
                "help": {
                    "text": f"Remediation: {f.how_to_fix or f.technical_fix or 'Review code and apply input validation.'}"
                },
                "properties": {
                    "tags": ["security", f.category or "sast"] + (f.cwe_ids or []),
                }
            }

        start_line = max(1, int(f.start_line or 1))
        end_line = max(start_line, int(f.end_line or start_line))

        result_entry = {
            "ruleId": rule_id,
            "level": map_severity_to_sarif_level(f.severity),
            "message": {
                "text": f.description or f.title
            },
            "properties": {
                "scanner": known_engine(f.scanner_name) or "unknown",
                "scannerVersion": known_version(f.scanner_version) or "unknown",
                "confidence": known_confidence(f.confidence) or "unknown",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": (f.file_path or "unknown").replace("\\", "/"),
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": start_line,
                            "endLine": end_line
                        }
                    }
                }
            ]
        }
        classification = classify_finding(f, evidence.get(f.id), audit, reconciliation) if audit else None
        # The run-level marker carries legacy status, while findings with evidence links carry their own decision.
        if classification and evidence.get(f.id) is not None:
            result_entry["properties"]["evidenceClassification"] = classification
        results.append(result_entry)

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecureScan",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/CyberFocus2410/SecureScan",
                        "rules": list(rules.values())
                    }
                },
                "properties": {
                    "evidenceStatus": audit.evidence_status if audit else "REASSESSMENT_REQUIRED",
                    "evidenceClassification": classify_evidence(audit.evidence_status, status=audit.status) if audit else classify_evidence("REASSESSMENT_REQUIRED"),
                    **({"evidenceNotice": HISTORICAL_EVIDENCE_NOTICE}
                       if not audit or audit.evidence_status == "REASSESSMENT_REQUIRED" else {}),
                },
                "results": results
            }
        ]
    }

    raw_json = json.dumps(sarif_doc, indent=2)
    return redact_text(raw_json)
