#!/usr/bin/env python3
"""Benchmark Universal Evidence Engine against a multi-scanner fixture corpus (WO-04).

Measures and enforces ACCEPTANCE_GATES §C targets:
- duplicate_reduction >= 80%
- provenance_coverage == 100%
- schema_validity == 100%
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.evidence.correlator import check_provenance_coverage, correlate_findings  # noqa: E402
from app.evidence.normalizers import normalize_adapter_output  # noqa: E402
from app.evidence.schemas import CanonicalFinding, EvidenceState  # noqa: E402


def build_benchmark_corpus() -> list[tuple[str, str, dict | list]]:
    """Build a deterministic multi-adapter corpus with cross-tool overlaps and contradictions."""
    org_id = "org-bench-001"
    proj_id = "proj-bench-001"
    scan_id = "scan-bench-001"
    asset_id = "repo-bench-api"
    rev = "a1b2c3d4e5f60123456789abcdef0123456789ab"

    # Canonical cluster 1: SQL Injection in src/db/users.py:42 detected by Semgrep (x3 rules), Bandit (x2), Custom (x2) = 7 -> 1
    semgrep_sqli_results = [
        {
            "check_id": f"python.sqlalchemy.security.sql-injection-{idx}",
            "path": "./src/db/users.py",
            "start": {"line": 42},
            "end": {"line": 42},
            "extra": {
                "message": "SQL injection via f-string query",
                "severity": "ERROR",
                "lines": 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
                "metadata": {"cwe": ["CWE-89"], "owasp": ["A03:2021"], "confidence": "HIGH"},
            },
        }
        for idx in range(3)
    ]
    # Canonical cluster 2: Hardcoded AWS access key in config/aws.py:10 detected by Gitleaks (x3) + TruffleHog (x3) = 6 -> 1
    gitleaks_secrets = [
        {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Key",
            "File": "config/aws.py",
            "StartLine": 10,
            "EndLine": 10,
            "Match": "AWS_ACCESS_KEY_ID='AKIAIOSFODNN7EXAMPLE'",
            "Commit": rev,
            "Fingerprint": f"gl-aws-{i}",
        }
        for i in range(3)
    ]
    trufflehog_secrets = [
        {
            "DetectorName": "AWS",
            "Verified": True,
            "Raw": "AKIAIOSFODNN7EXAMPLE",
            "SourceMetadata": {"Data": {"Filesystem": {"file": "config/aws.py", "line": 10}}},
        }
        for _ in range(3)
    ]

    # Canonical cluster 3: Command injection in src/worker/exec.py:88 detected by Semgrep (x4) + Bandit (x3) = 7 -> 1
    semgrep_cmdi = [
        {
            "check_id": f"python.lang.security.audit.subprocess-shell-{i}",
            "path": "src/worker/exec.py",
            "start": {"line": 88},
            "end": {"line": 88},
            "extra": {
                "message": "Command injection via shell=True",
                "severity": "ERROR",
                "lines": "subprocess.run(cmd, shell=True)",
                "metadata": {"cwe": ["CWE-78"], "confidence": "HIGH"},
            },
        }
        for i in range(4)
    ]
    bandit_items = [
        {
            "test_id": "B608",
            "test_name": "hardcoded_sql_expressions",
            "issue_text": "Possible SQL injection vector",
            "issue_severity": "HIGH",
            "issue_confidence": "HIGH",
            "filename": "src/db/users.py",
            "line_number": 42,
            "line_range": [42],
            "code": 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
            "issue_cwe": {"id": 89},
        }
        for _ in range(2)
    ] + [
        {
            "test_id": "B602",
            "test_name": "subprocess_popen_with_shell_equals_true",
            "issue_text": "subprocess call with shell=True identified",
            "issue_severity": "HIGH",
            "issue_confidence": "HIGH",
            "filename": "src/worker/exec.py",
            "line_number": 88,
            "line_range": [88],
            "code": "subprocess.run(cmd, shell=True)",
            "issue_cwe": {"id": 78},
        }
        for _ in range(3)
    ]

    # Canonical cluster 4: Vulnerable dependency CVE-2024-9999 in requirements.txt:1 (x5 OSV duplicates -> 1)
    osv_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "urllib3", "version": "1.26.4", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "CVE-2024-9999",
                                "summary": "Proxy-Authorization header leak",
                                "database_specific": {"cwe_ids": ["CWE-200"]},
                            }
                            for _ in range(5)
                        ],
                    }
                ],
            }
        ]
    }

    # Canonical cluster 5: Dockerfile root user in Dockerfile:2 detected by Checkov (x5) + Custom (x2) = 7 -> 1
    checkov_payload = {
        "check_type": "dockerfile",
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_DOCKER_3",
                    "check_name": "Ensure that a user for the container has been created",
                    "file_path": "/Dockerfile",
                    "file_line_range": [2, 2],
                    "resource": "Dockerfile.USER",
                    "severity": "MEDIUM",
                }
                for _ in range(5)
            ]
        },
    }

    # Canonical cluster 6: Custom SQLi x2 + Dockerfile root x2 + Rate limit x4 (14 -> 3; SQLi merges into cluster 1, root into 5)
    custom_payload = {
        "findings": [
            {
                "rule_id": "custom.sqli.fstring",
                "title": "Formatted SQL query",
                "category": "injection",
                "severity": "CRITICAL",
                "confidence": "HIGH",
                "file_path": "src/db/users.py",
                "start_line": 42,
                "end_line": 42,
                "cwe_ids": ["CWE-89"],
                "snippet": "SELECT * FROM users",
            }
            for _ in range(2)
        ]
        + [
            {
                "rule_id": "custom.dockerfile.run-as-root",
                "title": "Container runs as root",
                "category": "misconfig",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "file_path": "Dockerfile",
                "start_line": 2,
                "end_line": 2,
                "snippet": "USER root",
            }
            for _ in range(2)
        ]
        + [
            {
                "rule_id": "custom.api.missing-rate-limit",
                "title": "Missing rate limiting on /api/login",
                "category": "api",
                "severity": "MEDIUM",
                "confidence": "MEDIUM",
                "file_path": "src/routes/auth.py",
                "start_line": 15,
                "end_line": 15,
                "cwe_ids": ["CWE-770"],
                "evidence_state": EvidenceState.POTENTIAL_GAP.value,
            }
            for _ in range(4)
        ]
        + [
            {
                "rule_id": "custom.cmdi.heuristic",
                "title": "Possible subprocess usage requires review",
                "category": "injection",
                "severity": "MEDIUM",
                "confidence": "LOW",
                "file_path": "src/worker/exec.py",
                "start_line": 88,
                "end_line": 88,
                "cwe_ids": ["CWE-78"],
                "evidence_state": EvidenceState.POTENTIAL_GAP.value,
            }
        ]
    }

    # Canonical cluster 7: DAST CORS wildcard on https://app.example.com/api/v1/profile (x6 -> 1)
    dast_payload = {
        "target_url": "https://app.example.com",
        "target_verified": True,
        "consent_recorded": True,
        "findings": [
            {
                "rule_id": "dast.cors.wildcard-origin",
                "title": "Wildcard CORS Access-Control-Allow-Origin",
                "category": "dast",
                "severity": "HIGH",
                "confidence": "HIGH",
                "endpoint": "https://app.example.com/api/v1/profile/",
                "method": "GET",
                "cwe_ids": ["CWE-942"],
                "request_evidence": "GET /api/v1/profile Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234567890",
            }
            for _ in range(6)
        ],
    }

    # Canonical cluster 8: DPDP consent control gap DPDP-003 (x5 -> 1)
    dpdp_payload = {
        "controls": [
            {
                "control_id": "DPDP-003",
                "title": "Consent / lawful basis records",
                "act_section": "Sections 4, 6-7",
                "state": "POTENTIAL_GAP",
                "rationale": "Consent artifact logging incomplete in registration flow",
                "file_path": "src/routes/auth.py",
                "line_number": 30,
            }
            for _ in range(5)
        ]
    }

    base_ctx = {
        "organization_id": org_id,
        "project_id": proj_id,
        "scan_id": scan_id,
        "asset_id": asset_id,
        "repo_revision": rev,
        "environment": "isolated-ci",
        "scope": "full-repo",
    }

    return [
        ("semgrep", "1.102.0", {"results": semgrep_sqli_results + semgrep_cmdi}, base_ctx),
        ("bandit", "1.8.0", {"results": bandit_items}, base_ctx),
        ("gitleaks", "8.21.2", gitleaks_secrets, base_ctx),
        ("trufflehog", "3.88.3", trufflehog_secrets, base_ctx),
        ("osv", "1.9.2", osv_payload, base_ctx),
        ("checkov", "3.2.0", checkov_payload, base_ctx),
        ("custom", "1.0.0", custom_payload, base_ctx),
        ("dast", "1.0.0", dast_payload, base_ctx),
        ("dpdp", "1.0.0", dpdp_payload, base_ctx),
    ]


def run_benchmark() -> dict[str, object]:
    """Execute normalization, schema validation, provenance check, and correlation."""
    all_findings: list[CanonicalFinding] = []
    schema_valid_count = 0

    for adapter, version, payload, ctx in build_benchmark_corpus():
        res = normalize_adapter_output(
            adapter,
            payload,
            engine_version=version,
            **ctx,
        )
        for finding in res.findings:
            CanonicalFinding.model_validate(finding.model_dump())
            schema_valid_count += 1
            all_findings.append(finding)

    correlation = correlate_findings(all_findings)
    for correlated_finding in correlation.findings:
        CanonicalFinding.model_validate(correlated_finding.model_dump())

    prov_report = check_provenance_coverage(correlation.findings)
    schema_validity_ratio = (schema_valid_count / len(all_findings)) if all_findings else 0.0

    metrics = {
        "input_findings": correlation.input_count,
        "deduplicated_findings": correlation.deduplicated_count,
        "duplicate_reduction_ratio": round(correlation.duplicate_reduction_ratio, 4),
        "duplicate_reduction_pct": round(correlation.duplicate_reduction_ratio * 100.0, 2),
        "provenance_coverage_ratio": round(prov_report.coverage_ratio, 4),
        "provenance_coverage_pct": round(prov_report.coverage_ratio * 100.0, 2),
        "schema_validity_ratio": round(schema_validity_ratio, 4),
        "schema_validity_pct": round(schema_validity_ratio * 100.0, 2),
        "contradictions_detected": correlation.contradictions_detected,
    }
    return metrics


def main() -> int:
    metrics = run_benchmark()
    print(json.dumps(metrics, indent=2))
    assert metrics["duplicate_reduction_ratio"] >= 0.80, (
        f"Duplicate reduction below 80%: {metrics['duplicate_reduction_pct']}%"
    )
    assert metrics["provenance_coverage_ratio"] == 1.0, (
        f"Provenance coverage below 100%: {metrics['provenance_coverage_pct']}%"
    )
    assert metrics["schema_validity_ratio"] == 1.0, (
        f"Schema validity below 100%: {metrics['schema_validity_pct']}%"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
