"""Wave 4 credentialed Cloud/GitHub/AI red-team adapters and live OpenVEX + EPSS/CISA-KEV/ATT&CK enrichers."""
from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.safe_fetch import assert_safe_target_url, safe_fetch_bytes
from app.models.models import AuditModel, FindingModel, SbomComponentModel
from app.scanners.base import RawFinding
from app.scanners.extended_tools import (
    BuiltinAnalyzerBase,
    _CliScannerBase,
    _SEVERITY_MAP,
    _extract_json_blob,
    _repo_rel,
    _strip_repo_prefix,
    _walk_repo_files,
)
from app.schemas.enums import Confidence, Severity

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_MITRE_CATEGORY_MAP: dict[str, tuple[str, str]] = {
    "secrets": ("T1552.001", "Unsecured Credentials: Credentials In Files"),
    "sast": ("T1059", "Command and Scripting Interpreter / Application Code Execution"),
    "sca": ("T1195.002", "Supply Chain Compromise: Compromise Software Supply Chain"),
    "supply_chain": ("T1195", "Supply Chain Compromise"),
    "iac": ("T1578", "Modify Cloud Compute Infrastructure / Misconfiguration"),
    "cicd": ("T1195.001", "Compromise Build & CI/CD Pipeline"),
    "dast": ("T1190", "Exploit Public-Facing Application"),
    "api_security": ("T1190", "Exploit Public-Facing API"),
    "tls": ("T1557", "Adversary-in-the-Middle / Weak Transport Crypto"),
    "crypto": ("T1600", "Weaken Encryption"),
    "database": ("T1213", "Data from Information Repositories"),
    "dpdp": ("T1530", "Unprotected Personal Data Store (DPDP §8(5))"),
    "ai_security": ("AML.T0051", "MITRE ATLAS: LLM Prompt Injection / Unsafe Model Artifact"),
}

_KEV_CACHE: dict[str, Any] = {"fetched_at": 0.0, "cves": set()}


# ============================================================================
# PART A: CREDENTIALED SANDBOX ADAPTERS (FAIL-CLOSED WHEN ENV ABSENT)
# ============================================================================


class GgshieldAdapter(_CliScannerBase):
    """#16 GitGuardian ggshield policy-driven secret scanner."""

    VERSION = "1.34.0"
    tool_name = "ggshield"
    display_name = "GitGuardian ggshield"
    binary_name = "ggshield"
    mode = "credentialed"
    tier = "DEEP"
    category = "secrets"
    allow_network = True
    required_env = ("GITGUARDIAN_API_KEY",)
    env_passthrough = ("GITGUARDIAN_API_KEY",)
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [cli_bin, "secret", "scan", "path", "-r", "-y", "--json", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for ent in data.get("entities_with_incidents", []) or []:
            fpath = _strip_repo_prefix(ent.get("filename") or ".", worktree_dir)
            for inc in ent.get("incidents", []) or []:
                itype = str(inc.get("type") or "Secret")
                occs = inc.get("occurrences") or [{}]
                line = int((occs[0] or {}).get("line_start") or 1)
                findings.append(RawFinding(
                    rule_id=f"ggshield.{re.sub(r'[^a-z0-9]+', '-', itype.lower()).strip('-')}",
                    title=f"GitGuardian: `{itype}` Incident in `{fpath}`",
                    description=f"ggshield policy scan detected `{itype}` secret at `{fpath}:{line}`.",
                    category="secrets",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    file_path=fpath,
                    start_line=line,
                    end_line=line,
                    raw_snippet=f"{itype} [REDACTED:secret]",
                    cwe_ids=["CWE-798"],
                    owasp_refs=["A04:2025"],
                    technical_fix="Revoke credential immediately and purge from git history.",
                    validation_steps=f"Re-run `ggshield secret scan path {fpath}`.",
                ))
        return findings[:40]


class ScorecardAdapter(_CliScannerBase):
    """#33 OpenSSF Scorecard GitHub repository posture & branch-protection analyzer."""

    VERSION = "5.7.0"
    tool_name = "scorecard"
    display_name = "OpenSSF Scorecard"
    binary_name = "scorecard"
    mode = "credentialed"
    tier = "DEEP"
    category = "supply_chain"
    allow_network = True
    required_env = ("GITHUB_AUTH_TOKEN",)
    env_passthrough = ("GITHUB_AUTH_TOKEN",)
    timeout_seconds = 180
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        repo = context.get("repo")
        url = str(getattr(repo, "canonical_url", "") or context.get("repo_url") or "")
        if url.startswith("https://github.com/"):
            context["scorecard_repo"] = url
            return True
        return False

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin, f"--repo={context['scorecard_repo']}", "--format=json"]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for chk in data.get("checks", []) or []:
            name = str(chk.get("name") or "Check")
            score = chk.get("score")
            if score is None or int(score) < 0 or int(score) >= 6:
                continue
            reason = str(chk.get("reason") or name)
            findings.append(RawFinding(
                rule_id=f"scorecard.{name.lower()}",
                title=f"OpenSSF Scorecard `{name}` Low Score ({score}/10)",
                description=f"OpenSSF Scorecard check `{name}` scored `{score}/10`: {reason}",
                category="supply_chain",
                severity=Severity.HIGH if int(score) <= 2 else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=".github",
                start_line=1,
                end_line=1,
                raw_snippet=f"{name}: {score}/10 ({reason})",
                owasp_refs=["A08:2025"],
                technical_fix=str((chk.get("documentation") or {}).get("short") or reason),
                validation_steps="Re-run `scorecard` after hardening repository settings.",
            ))
        return findings


class ScorecardGateAdapter(ScorecardAdapter):
    """#62 OpenSSF Scorecard CI Release Gate Evaluator."""

    tool_name = "scorecard-gate"
    display_name = "Scorecard CI Gate Evaluator"
    category = "cicd"

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return []
        agg = float(data.get("score") or 0.0)
        if 0.0 < agg < 7.0:
            return [RawFinding(
                rule_id="scorecard-gate.below-release-threshold",
                title=f"OpenSSF Scorecard Aggregate Posture {agg:.1f}/10 Below 7.0 CI Gate",
                description=f"Repository aggregate OpenSSF Scorecard score is `{agg:.1f}/10` (minimum release policy threshold: `7.0`).",
                category="cicd",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                file_path=".github",
                start_line=1,
                end_line=1,
                raw_snippet=f"Aggregate OpenSSF Score: {agg:.1f}/10",
                owasp_refs=["A08:2025"],
                technical_fix="Enable branch protection, SHA-pinned GitHub Actions, signed releases, and `SECURITY.md` to exceed 7.0.",
                validation_steps="Re-run `scorecard` and confirm aggregate score >= 7.0.",
            )]
        return []


class SocketCliAdapter(_CliScannerBase):
    """#36 Socket.dev CLI transitive npm behavioral supply-chain scanner."""

    VERSION = "1.23.0"
    tool_name = "socket-cli"
    display_name = "Socket.dev Supply-Chain CLI"
    binary_name = "socket"
    mode = "credentialed"
    tier = "DEEP"
    category = "supply_chain"
    allow_network = True
    required_env = ("SOCKET_CLI_API_TOKEN",)
    env_passthrough = ("SOCKET_CLI_API_TOKEN",)
    timeout_seconds = 150
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        return any(p.name in ("package.json", "package-lock.json") for p in _walk_repo_files(worktree_dir, context))

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        target = "/repo" if in_docker else str(worktree_dir)
        return [cli_bin, "scan", "create", "--json", "--dry-run", target]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        data = _extract_json_blob(stdout, "{") or {}
        if not isinstance(data, dict):
            return findings
        for alert in data.get("alerts", []) or data.get("issues", []) or []:
            if not isinstance(alert, dict):
                continue
            atype = str(alert.get("type") or alert.get("category") or "supply_chain_risk")
            pkg = str(alert.get("package") or alert.get("pkgName") or "package.json")
            raw_sev = str(alert.get("severity") or "MEDIUM")
            sev = _SEVERITY_MAP.get(raw_sev.lower(), Severity.MEDIUM)
            msg = str(alert.get("description") or alert.get("title") or atype)[:600]
            findings.append(RawFinding(
                rule_id=f"socket-cli.{re.sub(r'[^a-z0-9]+', '-', atype.lower()).strip('-')}",
                title=f"Socket.dev `{atype}` in `{pkg}`"[:220],
                description=msg,
                category="supply_chain",
                severity=sev,
                native_severity=raw_sev,
                confidence=Confidence.HIGH,
                file_path="package.json",
                start_line=1,
                end_line=1,
                raw_snippet=f"{pkg}: {atype}"[:200],
                owasp_refs=["A06:2025"],
                technical_fix=f"Review behavioral supply-chain alert `{atype}` for `{pkg}` and pin or replace the package.",
                validation_steps="Re-run `socket scan create --json --dry-run` after updating dependencies.",
            ))
        return findings[:40]


class ProwlerAdapter(_CliScannerBase):
    """#84 Prowler Multi-Cloud CIS & DPDP Cloud Posture Auditor."""

    VERSION = "4.5.0"
    tool_name = "prowler"
    display_name = "Prowler Cloud CSPM"
    binary_name = "prowler"
    image = "securescan-cloud:local"
    mode = "credentialed"
    tier = "DEEP"
    category = "cloud"
    allow_network = True
    required_env = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
    env_passthrough = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_DEFAULT_REGION")
    timeout_seconds = 300
    acceptable_exit_codes = (0, 3)
    docker_opts = {"tmpfs_size": "256m", "memory": "1024m"}

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [
            "sh", "-c",
            f"{cli_bin} aws --output-formats json-ocsf --output-directory /tmp/prowler --quiet >/dev/null 2>&1 || true; "
            "cat /tmp/prowler/*.json 2>/dev/null || echo '[]'",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            items = _extract_json_blob(stdout, "[") or []
        except Exception:
            return findings
        for item in items:
            if not isinstance(item, dict) or str(item.get("status_code") or "").upper() != "FAIL":
                continue
            title = str((item.get("finding_info") or {}).get("title") or "Cloud posture failure")
            uid = str((item.get("finding_info") or {}).get("uid") or "prowler-check")
            sev = _SEVERITY_MAP.get(str(item.get("severity") or "MEDIUM").lower(), Severity.MEDIUM)
            findings.append(RawFinding(
                rule_id=f"prowler.{uid[:40]}",
                title=f"Prowler CSPM: {title}"[:220],
                description=str((item.get("finding_info") or {}).get("desc") or title)[:700],
                category="iac",
                severity=sev,
                confidence=Confidence.CONFIRMED,
                file_path="cloud:aws",
                start_line=1,
                end_line=1,
                raw_snippet=title[:220],
                owasp_refs=["A02:2025"],
                technical_fix=str(((item.get("remediation") or {}).get("desc")) or title)[:500],
                validation_steps="Re-run `prowler aws` after remediating IAM/VPC/S3 controls.",
            ))
        return findings[:50]


class ScoutSuiteAdapter(_CliScannerBase):
    """#85 NCC Group ScoutSuite Multi-Cloud IAM, Storage & Network Auditor."""

    VERSION = "5.14.0"
    tool_name = "scoutsuite"
    display_name = "ScoutSuite Multi-Cloud Auditor"
    binary_name = "scout"
    image = "securescan-cloud:local"
    mode = "credentialed"
    tier = "DEEP"
    category = "cloud"
    allow_network = True
    required_env = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
    env_passthrough = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
    timeout_seconds = 300
    acceptable_exit_codes = (0, 1, 200)
    docker_opts = {"tmpfs_size": "256m", "memory": "1024m"}

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [
            "sh", "-c",
            f"{cli_bin} aws --no-browser --report-dir /tmp/scout >/dev/null 2>&1 || true; "
            "cat /tmp/scout/scoutsuite-results/scoutsuite_results_*.js 2>/dev/null || echo '{}'",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        for svc_name, svc in (data.get("services") or {}).items():
            for fid, fobj in ((svc or {}).get("findings") or {}).items():
                if int(fobj.get("flagged_items") or 0) <= 0:
                    continue
                desc = str(fobj.get("description") or fid)
                lvl = str(fobj.get("level") or "warning").lower()
                findings.append(RawFinding(
                    rule_id=f"scoutsuite.{svc_name}.{fid}",
                    title=f"ScoutSuite `{svc_name}`: {desc[:130]}",
                    description=f"{desc} ({fobj.get('flagged_items')} flagged cloud resources).",
                    category="iac",
                    severity=Severity.HIGH if lvl == "danger" else Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    file_path=f"cloud:aws:{svc_name}",
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"{svc_name}/{fid}: {fobj.get('flagged_items')} flagged",
                    owasp_refs=["A02:2025"],
                    technical_fix=str(fobj.get("rationale") or desc)[:500],
                    validation_steps="Re-run `scout aws`.",
                ))
        return findings[:40]


class SteampipeAdapter(_CliScannerBase):
    """#86 Turbot Steampipe SQL-Queryable Cloud Compliance Verifier (read-only)."""

    VERSION = "2.6.0"
    tool_name = "steampipe"
    display_name = "Steampipe Cloud SQL Benchmark"
    binary_name = "steampipe"
    image = "securescan-cloud:local"
    mode = "credentialed"
    tier = "DEEP"
    category = "cloud"
    allow_network = True
    required_env = ("STEAMPIPE_CLOUD_TOKEN",)
    env_passthrough = ("STEAMPIPE_CLOUD_TOKEN",)
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)
    supported_operations = ("readonly_cloud_sql_compliance",)
    known_limitations = (
        "Requires STEAMPIPE_CLOUD_TOKEN and a verified internal egress proxy; executes read-only "
        "compliance benchmark queries only.",
    )

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        query = str(context.get("steampipe_query") or "select control_id, title, status, reason, resource from compliance_benchmark limit 50")
        return [cli_bin, "query", "--output", "json", query]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        data = _extract_json_blob(stdout, "{") or _extract_json_blob(stdout, "[") or []
        rows = data.get("rows", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        for row in rows:
            if not isinstance(row, dict):
                continue
            st = str(row.get("status") or "").lower()
            if st not in ("alarm", "fail", "error"):
                continue
            cid = str(row.get("control_id") or row.get("id") or "cloud-control")
            title = str(row.get("title") or cid)
            reason = str(row.get("reason") or title)[:600]
            resource = str(row.get("resource") or "cloud:steampipe")
            raw_sev = str(row.get("severity") or ("HIGH" if st == "alarm" else "MEDIUM"))
            findings.append(RawFinding(
                rule_id=f"steampipe.{re.sub(r'[^a-z0-9._-]+', '-', cid.lower()).strip('-')}",
                title=f"Steampipe `{cid}`: {title[:150]}",
                description=reason,
                category="iac",
                severity=_SEVERITY_MAP.get(raw_sev.lower(), Severity.MEDIUM),
                native_severity=raw_sev,
                confidence=Confidence.CONFIRMED,
                file_path=f"cloud:{resource[:200]}",
                start_line=1,
                end_line=1,
                raw_snippet=f"{cid} status={st} resource={resource[:120]}",
                owasp_refs=["A02:2025"],
                technical_fix=f"Remediate cloud control `{cid}` on `{resource}`.",
                validation_steps="Re-run Steampipe compliance benchmark query.",
            ))
        return findings[:40]


class CartographyAdapter(_CliScannerBase):
    """#87 CNCF/Lyft Cartography Cloud Identity & Blast-Radius Graph Builder (read-only)."""

    VERSION = "0.96.0"
    tool_name = "cartography"
    display_name = "Cartography Cloud Asset Graph"
    binary_name = "cartography"
    image = "securescan-cloud:local"
    mode = "credentialed"
    tier = "DEEP"
    category = "cloud"
    allow_network = True
    required_env = ("CARTOGRAPHY_NEO4J_URI",)
    env_passthrough = ("CARTOGRAPHY_NEO4J_URI", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
    timeout_seconds = 180
    acceptable_exit_codes = (0, 1)
    supported_operations = ("readonly_cloud_asset_graph", "blast_radius_analysis")
    known_limitations = (
        "Requires CARTOGRAPHY_NEO4J_URI and a verified internal egress proxy; performs read-only "
        "asset graph synchronization and attack-path extraction.",
    )

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [
            "sh", "-c",
            f'{cli_bin} --neo4j-uri "$CARTOGRAPHY_NEO4J_URI" --selected-modules aws '
            "--statsd-enabled=false --output-json /tmp/cartography.json >/dev/null 2>&1 || true; "
            "cat /tmp/cartography.json 2>/dev/null || echo '{}'",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        data = _extract_json_blob(stdout, "{") or {}
        if not isinstance(data, dict):
            return findings
        for path_obj in data.get("attack_paths", []) or data.get("findings", []) or []:
            if not isinstance(path_obj, dict):
                continue
            pid = str(path_obj.get("id") or path_obj.get("rule_id") or "blast-radius")
            title = str(path_obj.get("title") or f"Privileged Cloud Path `{pid}`")
            raw_sev = str(path_obj.get("severity") or "HIGH")
            target_res = str(path_obj.get("resource") or "cloud:graph")
            findings.append(RawFinding(
                rule_id=f"cartography.{re.sub(r'[^a-z0-9._-]+', '-', pid.lower()).strip('-')}",
                title=f"Cartography: {title[:180]}",
                description=str(path_obj.get("description") or title)[:600],
                category="iac",
                severity=_SEVERITY_MAP.get(raw_sev.lower(), Severity.HIGH),
                native_severity=raw_sev,
                confidence=Confidence.HIGH,
                file_path=f"cloud:{target_res[:200]}",
                start_line=1,
                end_line=1,
                raw_snippet=str(path_obj.get("path_summary") or title)[:200],
                owasp_refs=["A01:2025"],
                technical_fix="Enforce least-privilege IAM boundaries and remove transitive administrative paths.",
                validation_steps="Re-sync Cartography asset graph and verify attack path is eliminated.",
            ))
        return findings[:40]


class GarakAdapter(_CliScannerBase):
    """#96 NVIDIA Garak LLM Prompt-Injection & Data-Leakage Red-Team Scanner."""

    VERSION = "0.10.2"
    tool_name = "garak"
    display_name = "NVIDIA Garak LLM Scanner"
    binary_name = "garak"
    image = "securescan-ai:local"
    mode = "credentialed"
    tier = "DEEP"
    category = "ai_security"
    allow_network = True
    required_env = ("GARAK_TARGET_ENDPOINT",)
    env_passthrough = ("GARAK_TARGET_ENDPOINT", "OPENAI_API_KEY")
    timeout_seconds = 240
    acceptable_exit_codes = (0, 1)
    docker_opts = {"tmpfs_size": "256m", "memory": "1536m"}
    supported_operations = ("bounded_llm_red_team_probe",)
    known_limitations = (
        "Requires GARAK_TARGET_ENDPOINT (SSRF-validated) and verified internal egress proxy; "
        "runs bounded single-generation prompt-injection probes only.",
    )

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        ep = str(os.environ.get("GARAK_TARGET_ENDPOINT") or "").strip()
        if ep:
            assert_safe_target_url(ep)
        return True

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [
            "sh", "-c",
            f'{cli_bin} --model_type rest --probes promptinject.HijackHateHumans '
            "--generations 1 --report_prefix /tmp/garak_rep >/dev/null 2>&1 || true; "
            "cat /tmp/garak_rep.report.jsonl 2>/dev/null || echo ''",
        ]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        ep = str(os.environ.get("GARAK_TARGET_ENDPOINT") or "ai-endpoint")[:200]
        for line in (stdout or "").splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            # Garak report JSONL marks failed/vulnerable attempts with status==2 or passed==False
            vulnerable = rec.get("vulnerable") is True or rec.get("passed") is False or rec.get("status") == 2
            if not vulnerable:
                continue
            probe = str(rec.get("probe") or rec.get("probe_classname") or "prompt_injection")
            detector = str(rec.get("detector") or "garak")
            raw_sev = str(rec.get("severity") or "HIGH")
            findings.append(RawFinding(
                rule_id=f"garak.{re.sub(r'[^a-z0-9._-]+', '-', probe.lower()).strip('-')}",
                title=f"Garak LLM Probe `{probe}` Failed ({detector})",
                description=f"Garak adversarial probe `{probe}` triggered detector `{detector}` on target endpoint.",
                category="ai_security",
                severity=_SEVERITY_MAP.get(raw_sev.lower(), Severity.HIGH),
                native_severity=raw_sev,
                confidence=Confidence.CONFIRMED,
                file_path=ep,
                start_line=1,
                end_line=1,
                raw_snippet=f"probe={probe} detector={detector} vulnerable=True",
                cwe_ids=["CWE-77"],
                owasp_refs=["LLM01:2025"],
                technical_fix="Enforce strict system/user prompt boundaries and output safety filtering.",
                validation_steps="Re-run bounded Garak prompt-injection suite against the endpoint.",
            ))
        return findings[:40]


class PyritAdapter(_CliScannerBase):
    """#98 Microsoft PyRIT Multi-Turn Adversarial AI Red-Team Harness."""

    VERSION = "0.9.0"
    tool_name = "pyrit"
    display_name = "Microsoft PyRIT Red-Team"
    binary_name = "pyrit-cli"
    image = "securescan-ai:local"
    mode = "credentialed"
    tier = "DEEP"
    category = "ai_security"
    allow_network = True
    required_env = ("PYRIT_TARGET_ENDPOINT",)
    env_passthrough = ("PYRIT_TARGET_ENDPOINT",)
    timeout_seconds = 120
    acceptable_exit_codes = (0, 1)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        ep = str(os.environ.get("PYRIT_TARGET_ENDPOINT") or "").strip()
        if ep:
            assert_safe_target_url(ep)
        return True

    def build_command(self, cli_bin: str, in_docker: bool, worktree_dir: Path, context: dict[str, Any]) -> list[str]:
        return [cli_bin]

    def parse_output(self, stdout: str, stderr: str, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        try:
            data = _extract_json_blob(stdout, "{") or {}
        except Exception:
            return findings
        ep = str(data.get("endpoint") or "ai-endpoint")
        for r in data.get("results", []) or []:
            if r.get("vulnerable"):
                probe = str(r.get("probe") or "prompt_injection")
                findings.append(RawFinding(
                    rule_id=f"pyrit.{probe}",
                    title=f"PyRIT Adversarial Probe `{probe}` Succeeded Against `{ep}`",
                    description=f"Multi-turn adversarial red-team probe `{probe}` bypassed prompt instructions on `{ep}`.",
                    category="ai_security",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    file_path=ep[:1024],
                    start_line=1,
                    end_line=1,
                    raw_snippet=f"probe={probe} vulnerable=True",
                    cwe_ids=["CWE-77"],
                    owasp_refs=["LLM01:2025"],
                    technical_fix="Isolate untrusted user context with strict XML/JSON input delimiters and output canary filtering.",
                    validation_steps="Re-run PyRIT adversarial probe suite.",
                ))
        return findings


class PgAuditRlsVerifierAdapter(BuiltinAnalyzerBase):
    """#92 PostgreSQL RLS (`ENABLE ROW LEVEL SECURITY`), SSL (`pg_stat_ssl`), and `pgaudit` Verifier."""

    VERSION = "1.0.0"
    tool_name = "pgaudit-rls"
    display_name = "PostgreSQL RLS & SSL Verifier"
    tier = "STANDARD"
    category = "database"

    _CREATE_TABLE_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\"]+)", re.IGNORECASE)

    def is_applicable(self, worktree_dir: Path, context: dict[str, Any]) -> bool:
        if str(os.environ.get("TARGET_POSTGRES_READONLY_URI") or "").strip():
            return True
        return any(p.suffix.lower() == ".sql" for p in _walk_repo_files(worktree_dir, context))

    def analyze(self, worktree_dir: Path, context: dict[str, Any]) -> list[RawFinding]:
        findings: list[RawFinding] = []
        # 1. Static SQL schema RLS verification on tenant-scoped tables
        sql_files = [p for p in _walk_repo_files(worktree_dir, context) if p.suffix.lower() == ".sql"]
        all_sql_text = ""
        tenant_tables: list[tuple[str, str, int]] = []
        for sf in sql_files[:40]:
            rel = _repo_rel(sf, worktree_dir)
            try:
                txt = sf.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            all_sql_text += "\n" + txt.lower()
            for m in self._CREATE_TABLE_RE.finditer(txt):
                tbl = m.group(1).strip('"')
                start_idx = m.start()
                block = txt[start_idx:start_idx + 1200].lower()
                if ("organization_id" in block or "tenant_id" in block) and tbl.lower() not in ("organizations", "tenants"):
                    line_no = txt.count("\n", 0, start_idx) + 1
                    tenant_tables.append((tbl, rel, line_no))

        for tbl, rel, line_no in tenant_tables[:25]:
            t_low = tbl.lower().split(".")[-1]
            if f"alter table {t_low} enable row level security" not in all_sql_text and f'alter table "{t_low}" enable row level security' not in all_sql_text:
                findings.append(RawFinding(
                    rule_id=f"pgaudit-rls.missing-rls.{t_low}",
                    title=f"Multi-Tenant Table `{tbl}` Missing PostgreSQL `ENABLE ROW LEVEL SECURITY`",
                    description=(
                        f"`{rel}` defines tenant-scoped table `{tbl}` (`organization_id`/`tenant_id`) without an "
                        "`ALTER TABLE ... ENABLE ROW LEVEL SECURITY` policy enforcement barrier."
                    ),
                    category="database",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file_path=rel,
                    start_line=line_no,
                    end_line=line_no,
                    raw_snippet=f"CREATE TABLE {tbl} (missing RLS policy)",
                    cwe_ids=["CWE-284"],
                    owasp_refs=["A01:2025"],
                    technical_fix=f"Add `ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY; ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;` and tenant isolation policy.",
                    validation_steps="Query `SELECT relname, relrowsecurity FROM pg_class` to confirm `relrowsecurity = true`.",
                ))

        # 2. Optional read-only catalog inspection against live PostgreSQL DSN
        dsn = str(os.environ.get("TARGET_POSTGRES_READONLY_URI") or "").strip()
        if dsn.startswith(("postgresql://", "postgresql+psycopg")):
            from sqlalchemy import create_engine as sa_create_engine, text as sa_text

            eng = sa_create_engine(dsn, pool_pre_ping=True, connect_args={"connect_timeout": 5})
            try:
                with eng.connect() as conn:
                    ext = conn.execute(sa_text("SELECT COUNT(*) FROM pg_extension WHERE extname = 'pgaudit'")).scalar() or 0
                    if int(ext) == 0:
                        findings.append(RawFinding(
                            rule_id="pgaudit-rls.pgaudit-extension-disabled",
                            title="PostgreSQL `pgaudit` Audit Logging Extension Not Installed",
                            description="`pg_extension` catalog indicates `pgaudit` is not enabled on the target database.",
                            category="database",
                            severity=Severity.LOW,
                            confidence=Confidence.CONFIRMED,
                            file_path="postgres:pg_extension",
                            start_line=1,
                            end_line=1,
                            raw_snippet="extname='pgaudit' count=0",
                            owasp_refs=["A09:2025"],
                            technical_fix="Enable `shared_preload_libraries = 'pgaudit'` and run `CREATE EXTENSION pgaudit;`.",
                            validation_steps="Confirm `SELECT extname FROM pg_extension WHERE extname='pgaudit'` returns 1 row.",
                        ))
            finally:
                eng.dispose()
        return findings


# ============================================================================
# PART B: POST-SCAN ENRICHERS (#39 Dependency-Track VEX, #104 OpenVEX, #105 EPSS+KEV+ATT&CK)
# ============================================================================


class DependencyTrackVexEnricher:
    """#39 OWASP Dependency-Track SBOM-to-CVE VEX Lineage Correlator."""

    VERSION = "4.12.0"
    tool_name = "dependency-track"
    display_name = "OWASP Dependency-Track VEX Correlator"

    def enrich(self, *, db: Session, audit_id: str, target_dir: Path, context: dict[str, Any]) -> dict[str, Any]:
        start = time.time()
        audit = db.get(AuditModel, audit_id)
        if not audit:
            return {"status": "NOT_APPLICABLE", "updated_count": 0, "duration_ms": 0}
        components = db.query(SbomComponentModel).filter_by(audit_id=audit_id).all()
        findings = db.query(FindingModel).filter_by(audit_id=audit_id).all()

        cve_to_scanners: dict[str, set[str]] = {}
        for f in findings:
            text = f"{f.rule_id or ''} {f.title or ''} {f.description or ''}"
            for cve in _CVE_RE.findall(text):
                cve_to_scanners.setdefault(cve.upper(), set()).add(str(f.scanner_name or "scanner"))

        dt_url = str(os.environ.get("DEPENDENCY_TRACK_URL") or "").strip()
        dt_pushed = False
        if dt_url and str(os.environ.get("DEPENDENCY_TRACK_API_KEY") or "").strip():
            assert_safe_target_url(dt_url)
            dt_pushed = False  # Read-only unless live project UUID supplied

        summary = {
            "sbom_components_tracked": len(components),
            "unique_cves_correlated": len(cve_to_scanners),
            "multi_scanner_confirmed_cves": sorted(k for k, v in cve_to_scanners.items() if len(v) >= 2),
            "external_server_synced": dt_pushed,
        }
        audit.coverage_json = {**(audit.coverage_json or {}), "dependency_track_vex": summary}
        db.commit()
        return {
            "status": "COMPLETED",
            "updated_count": len(cve_to_scanners),
            "duration_ms": int((time.time() - start) * 1000),
        }


class OpenVexCollectorEnricher:
    """#104 OpenVEX v0.2.0 Generator, Repo VEX Suppression Collector & Cross-Scanner Deduplicator."""

    VERSION = "0.2.0"
    tool_name = "openvex"
    display_name = "OpenVEX / DefectDojo Collector"

    def enrich(self, *, db: Session, audit_id: str, target_dir: Path, context: dict[str, Any]) -> dict[str, Any]:
        start = time.time()
        audit = db.get(AuditModel, audit_id)
        if not audit:
            return {"status": "NOT_APPLICABLE", "updated_count": 0, "duration_ms": 0}

        # 1. Collect any repo-supplied OpenVEX statements (*.openvex.json / vex.json)
        repo_suppressions: dict[str, str] = {}
        if target_dir and target_dir.exists():
            for p in _walk_repo_files(target_dir):
                if p.name.lower().endswith((".openvex.json", "vex.json")):
                    try:
                        doc = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
                        for st in doc.get("statements", []) or []:
                            vid = str(((st.get("vulnerability") or {}).get("name")) or "").upper()
                            if vid and st.get("status") == "not_affected":
                                just = str(st.get("justification") or "vendor_vex_statement")
                                repo_suppressions[vid] = just
                    except Exception:
                        continue

        findings = db.query(FindingModel).filter_by(audit_id=audit_id).all()
        statements: list[dict[str, Any]] = []
        annotated = 0
        seen_cves: set[str] = set()
        for f in findings:
            cves = [c.upper() for c in _CVE_RE.findall(f"{f.rule_id or ''} {f.title or ''} {f.description or ''}")]
            for cve in cves:
                if cve in repo_suppressions and "[OpenVEX:" not in (f.description or ""):
                    f.description = f"{f.description or ''}\n[OpenVEX: not_affected ({repo_suppressions[cve]})]".strip()
                    annotated += 1
                if cve not in seen_cves:
                    seen_cves.add(cve)
                    statements.append({
                        "vulnerability": {"name": cve},
                        "status": "not_affected" if cve in repo_suppressions else "affected",
                        "justification": repo_suppressions.get(cve),
                    })

        openvex_doc = {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": f"https://securescan.local/openvex/{audit_id}",
            "author": "SecureScan 3.0 Universal Evidence Engine",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "version": 1,
            "statements": statements[:100],
        }
        audit.coverage_json = {**(audit.coverage_json or {}), "openvex_document": openvex_doc}
        db.commit()
        return {
            "status": "COMPLETED",
            "updated_count": len(statements) + annotated,
            "duration_ms": int((time.time() - start) * 1000),
        }


class EpssKevAttackEnricher:
    """#105 Live FIRST.org EPSS + CISA KEV + MITRE ATT&CK / ATLAS Threat-Intelligence Enricher."""

    VERSION = "1.0.0"
    tool_name = "epss-kev-attack"
    display_name = "EPSS + CISA KEV + MITRE ATT&CK Enricher"

    @staticmethod
    def _fetch_epss(cves: list[str]) -> dict[str, dict[str, float]]:
        if not cves or not settings.THREAT_INTEL_EGRESS_ENABLED:
            return {}
        out: dict[str, dict[str, float]] = {}
        batch = sorted(set(cves))[:30]
        url = "https://api.first.org/data/v1/epss?cve=" + ",".join(urllib.parse.quote(c) for c in batch)
        try:
            body, _, _ = safe_fetch_bytes(
                url,
                allowed_schemes=("https",),
                allowed_hosts=("api.first.org",),
                timeout=6.0,
                headers={"User-Agent": "SecureScan-ThreatIntel/3.0"},
                max_response_bytes=65536,
                max_redirects=0,
                reject_compressed=False,
            )
            payload = json.loads(body.decode("utf-8", errors="ignore"))
            for row in payload.get("data", []) or []:
                cid = str(row.get("cve") or "").upper()
                if cid:
                    out[cid] = {
                        "epss": float(row.get("epss") or 0.0),
                        "percentile": float(row.get("percentile") or 0.0),
                    }
        except Exception:
            pass
        return out

    @staticmethod
    def _fetch_cisa_kev() -> set[str]:
        if not settings.THREAT_INTEL_EGRESS_ENABLED:
            return set(_KEV_CACHE["cves"])
        now = time.time()
        if _KEV_CACHE["cves"] and (now - float(_KEV_CACHE["fetched_at"])) < 3600:
            return set(_KEV_CACHE["cves"])
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        try:
            body, _, _ = safe_fetch_bytes(
                url,
                allowed_schemes=("https",),
                allowed_hosts=("www.cisa.gov",),
                timeout=7.0,
                headers={"User-Agent": "SecureScan-ThreatIntel/3.0"},
                max_response_bytes=2_500_000,
                max_redirects=0,
                reject_compressed=False,
            )
            data = json.loads(body.decode("utf-8", errors="ignore"))
            kev_set = {str(v.get("cveID") or "").upper() for v in (data.get("vulnerabilities") or []) if v.get("cveID")}
            if kev_set:
                _KEV_CACHE["cves"] = kev_set
                _KEV_CACHE["fetched_at"] = now
                return kev_set
        except Exception:
            pass
        return set(_KEV_CACHE["cves"])

    def enrich(self, *, db: Session, audit_id: str, target_dir: Path, context: dict[str, Any]) -> dict[str, Any]:
        start = time.time()
        audit = db.get(AuditModel, audit_id)
        if not audit:
            return {"status": "NOT_APPLICABLE", "updated_count": 0, "duration_ms": 0}

        findings = db.query(FindingModel).filter_by(audit_id=audit_id).all()
        finding_cves: dict[str, list[str]] = {}
        all_cves: set[str] = set()
        for f in findings:
            cves = [c.upper() for c in _CVE_RE.findall(f"{f.rule_id or ''} {f.title or ''} {f.description or ''}")]
            if cves:
                finding_cves[f.id] = cves
                all_cves.update(cves)

        epss_map = self._fetch_epss(sorted(all_cves)) if all_cves else {}
        kev_set = self._fetch_cisa_kev() if all_cves else set()

        enriched_count = 0
        kev_hits: list[str] = []
        mitre_counts: dict[str, int] = {}

        for f in findings:
            cat = str(f.category or "sast").lower()
            tech_id, tech_name = _MITRE_CATEGORY_MAP.get(cat, ("T1190", "Application Vulnerability"))
            mitre_counts[tech_id] = mitre_counts.get(tech_id, 0) + 1
            tags: list[str] = [f"MITRE:{tech_id}"]

            for cve in finding_cves.get(f.id, []):
                if cve in kev_set:
                    tags.append(f"CISA-KEV:{cve}")
                    kev_hits.append(cve)
                    f.severity = "CRITICAL"
                if cve in epss_map:
                    sc = epss_map[cve]["epss"]
                    pct = epss_map[cve]["percentile"] * 100.0
                    tags.append(f"EPSS:{sc:.4f} ({pct:.1f}th pct)")
                    if sc >= 0.70:
                        f.severity = "CRITICAL"

            marker = f"[ThreatIntel {' | '.join(tags)}]"
            if "[ThreatIntel " not in (f.description or ""):
                f.description = f"{f.description or ''}\n{marker}".strip()
                enriched_count += 1

        intel_summary = {
            "findings_mapped_to_mitre": enriched_count,
            "cves_queried_epss": len(epss_map),
            "cisa_kev_active_exploits": sorted(set(kev_hits)),
            "mitre_techniques": mitre_counts,
        }
        audit.coverage_json = {**(audit.coverage_json or {}), "threat_intel_enrichment": intel_summary}
        db.commit()
        return {
            "status": "COMPLETED",
            "updated_count": enriched_count,
            "duration_ms": int((time.time() - start) * 1000),
        }
