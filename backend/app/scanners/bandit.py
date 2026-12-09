"""Bandit adapter: Python AST security scanner (FR-SCN)."""
import hashlib
import importlib.util
import json
import shutil
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from app.core.config import settings
from app.core.security import redact_text
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.engine_registry import EngineRegistry, EngineState
from app.sandbox.subprocess_dev import SubprocessDevSandbox
from app.schemas.enums import ScannerName, Severity, Confidence
from app.schemas.finding import FindingCreate, FindingRemediation
from app.scanners.base import (
    ScannerMetadata,
    RawFinding,
    ScannerExecutionResult
)
from app.scanners.cyber_adapter import CybersecurityEngineAdapter, DEFAULT_FAILURE_SEMANTICS
from app.scanners.runner import execute_sandboxed_command, is_docker_sandbox_active, sandbox_tool_available
from app.core.tools import find_cli_tool


class BanditAdapter(CybersecurityEngineAdapter):
    """
    Adapter for Bandit Python AST vulnerability scanner.
    Conditional tool in P0/P1 scope-cut order (D-04).
    """
    VERSION = "1.8.0"
    engine_id = "E06"
    tool_name = "bandit"
    version = VERSION
    timeout_seconds = 120
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = "bandit"

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.BANDIT,
            version=self.VERSION,
            rules_version=self.VERSION,
            supported_languages=["Python"]
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        return "Python" in detected_languages

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {"report_file": worktree_dir / "bandit_report.json"}

    @staticmethod
    def _resolve_bandit_cmd() -> list[str] | None:
        if importlib.util.find_spec("bandit") is not None:
            return [sys.executable, "-m", "bandit"]
        cli_bin = find_cli_tool("bandit") or ("bandit" if shutil.which("bandit") else None)
        if cli_bin:
            return [cli_bin]
        return None

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        in_docker = is_docker_sandbox_active() and sandbox_tool_available("bandit")
        cmd_prefix = None if in_docker else self._resolve_bandit_cmd()
        has_cli = in_docker or cmd_prefix is not None
        report_file = context.get("report_file") or (worktree_dir / "bandit_report.json")

        if has_cli:
            if not in_docker and (report_file.exists() or report_file.is_symlink()):
                return ScannerExecutionResult(
                    ScannerName.BANDIT, "unknown", "NOT_VERIFIED", 0, error_code="PREEXISTING_REPORT"
                )
            if in_docker:
                cmd = [
                    "bandit",
                    "-r", "/repo",
                    "-f", "json",
                    "-q",
                    "-x", "/repo/.git,/repo/node_modules,/repo/.venv,/repo/venv,/repo/dist,/repo/build",
                ]
            else:
                cmd = [
                    *cmd_prefix,
                    "-r", str(worktree_dir),
                    "-f", "json",
                    "-o", str(report_file),
                    "-q"
                ]
            code, stdout, stderr, duration_ms = execute_sandboxed_command(
                cmd, worktree_dir, timeout_seconds=self.timeout_seconds
            )
            if code in (126, 127):
                # Minimal sandbox container lacks host Python/bandit binary; use honest AST fallback
                result = self._fallback_bandit(worktree_dir)
            else:
                result = ScannerExecutionResult(
                    scanner=ScannerName.BANDIT,
                    version=self.VERSION,
                    exit_code=code,
                    status="TIMEOUT" if code in (124, -9) else ("COMPLETED" if code in (0, 1) else "FAILED"),
                    duration_ms=duration_ms,
                    stdout=redact_evidence_text(stdout),
                    stderr=redact_evidence_text(stderr),
                    error_message=redact_evidence_text(stderr) if code not in (0, 1) else None,
                )
        else:
            result = self._fallback_bandit(worktree_dir)

        result.raw_findings = self.parse(
            result,
            report_file=None if in_docker else report_file,
            worktree_dir=worktree_dir,
            raw_stdout=stdout if has_cli and code not in (126, 127) else None,
        )
        return result

    def _fallback_bandit(self, worktree_dir: Path) -> ScannerExecutionResult:
        start = time.time()
        findings: list[RawFinding] = []
        import os

        for root, _, files in os.walk(worktree_dir):
            if ".git" in root:
                continue
            for fname in files:
                if not fname.endswith(".py"):
                    continue
                fpath = Path(root) / fname
                try:
                    rel_path = str(fpath.relative_to(worktree_dir)).replace("\\", "/")
                    if any(skip in rel_path.lower() for skip in ["app/scanners/", "backend/app/scanners/", "app/rules/"]):
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                    lines = content.splitlines()

                    for idx, line in enumerate(lines, start=1):
                        # B108: Hardcoded /tmp file usage
                        if "/tmp/" in line or "/var/tmp/" in line:
                            findings.append(RawFinding(
                                rule_id="B108",
                                title="Probable Insecure Usage of /tmp File",
                                description="Hardcoded temporary file paths can lead to race conditions or symlink attacks.",
                                category="misconfig",
                                severity=Severity.LOW,
                                confidence=Confidence.MEDIUM,
                                file_path=rel_path,
                                start_line=idx,
                                end_line=idx,
                                raw_snippet=line.strip(),
                                cwe_ids=["CWE-377"],
                                owasp_refs=["A01:2025"],
                                technical_fix="Use the tempfile module (e.g. tempfile.NamedTemporaryFile).",
                                validation_steps="Verify tempfile handles file creation safely."
                            ))
                except Exception:
                    continue

        for finding in findings:
            finding.source_tool = "builtin_python_patterns"
            finding.source_version = "unversioned"
        duration_ms = int((time.time() - start) * 1000)
        return ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version="unversioned",
            status="COMPLETED",
            duration_ms=duration_ms,
            raw_findings=findings
        )

    def parse(
        self,
        result: ScannerExecutionResult,
        report_file: Path | None = None,
        worktree_dir: Path | None = None,
        raw_stdout: str | None = None,
    ) -> list[RawFinding]:
        if result.raw_findings or result.scanner == ScannerName.CUSTOM:
            return result.raw_findings

        findings: list[RawFinding] = []
        raw_json: str | None = None
        if report_file and report_file.exists():
            raw_json = report_file.read_text(encoding="utf-8", errors="ignore")
        else:
            candidate = raw_stdout if raw_stdout is not None else result.stdout
            if candidate and "{" in candidate:
                raw_json = candidate[candidate.find("{"):]

        if raw_json:
            try:
                data = json.loads(raw_json)
                if not isinstance(data, dict) or not isinstance(data.get("results"), list) or data.get("errors"):
                    raise ValueError("Incomplete scanner report")
                for res in data.get("results", []):
                    rel_file = res.get("filename", "")
                    if rel_file.startswith("/repo/"):
                        rel_file = rel_file[len("/repo/"):]
                    elif worktree_dir and Path(rel_file).is_absolute():
                        try:
                            rel_file = str(Path(rel_file).relative_to(worktree_dir)).replace("\\", "/")
                        except ValueError:
                            pass

                    issue_text = res.get("issue_text", "")
                    clean_text = redact_evidence_text(issue_text) if issue_text else "Bandit AST Finding"
                    sev_str = str(res.get("issue_severity") or "MEDIUM").upper()
                    conf_str = str(res.get("issue_confidence") or "HIGH").upper()
                    sev = Severity[sev_str] if sev_str in Severity.__members__ else Severity.MEDIUM
                    conf = Confidence[conf_str] if conf_str in Confidence.__members__ else Confidence.HIGH
                    cwe_id = (res.get("issue_cwe") or {}).get("id")
                    cwes = [f"CWE-{cwe_id}"] if cwe_id else []
                    findings.append(RawFinding(
                        rule_id=res.get("test_id", "B000"),
                        title=clean_text,
                        description=clean_text,
                        category="secrets" if str(res.get("test_id", "")) in {"B105", "B106", "B107"} else "misconfig",
                        severity=sev,
                        confidence=conf,
                        file_path=rel_file,
                        start_line=res.get("line_number", 1),
                        end_line=res.get("line_number", 1),
                        raw_snippet=redact_evidence_text(res.get("code", "").strip()),
                        cwe_ids=cwes,
                        owasp_refs=["A05:2025"],
                        technical_fix="Refactor code according to Python secure coding standards.",
                        validation_steps="Rescan using Bandit.",
                        source_tool="bandit",
                        source_version=self.VERSION,
                    ))
            except Exception:
                if result.status == "COMPLETED":
                    result.status = "NOT_VERIFIED"
                    result.error_code = "MALFORMED_REPORT"
                return []
        elif result.status == "COMPLETED":
            result.status = "NOT_VERIFIED"
            result.error_code = "MISSING_REPORT"
        return findings

    def normalize(self, raw_findings: list[RawFinding], audit_id: str) -> list[FindingCreate]:
        normalized: list[FindingCreate] = []
        for raw in raw_findings:
            fp_raw = f"{raw.rule_id}:{raw.file_path}:{raw.start_line}:{raw.end_line}"
            fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()

            fc = FindingCreate(
                audit_id=uuid.UUID(audit_id),
                fingerprint=fingerprint,
                scanner_name=ScannerName.BANDIT,
                scanner_version=raw.source_version or "unknown",
                rule_id=raw.rule_id,
                title=redact_evidence_text(raw.title),
                description=redact_evidence_text(raw.description),
                category=raw.category,
                severity=raw.severity,
                confidence=raw.confidence,
                file_path=raw.file_path,
                start_line=raw.start_line,
                end_line=raw.end_line,
                cwe_ids=raw.cwe_ids,
                owasp_refs=raw.owasp_refs,
                redacted_snippet=redact_evidence_text(raw.raw_snippet),
                remediation=FindingRemediation(
                    technical_fix=raw.technical_fix or "Remediate AST security finding.",
                    validation_steps=raw.validation_steps or "Rerun Bandit."
                )
            )
            normalized.append(fc)
        return normalized

    def execute_canonical(
        self,
        worktree_dir: Path,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        registry: EngineRegistry | None = None,
        allow_fixture_fallback: bool = False,
        environment: str = "isolated",
        scope: str = "full",
    ) -> NormalizedAdapterResult:
        """Run Bandit gated by EngineRegistry and normalize into WO-04 CanonicalFinding."""
        ok, state, msg = self.check_capability(registry, require_active=not allow_fixture_fallback)
        if not ok:
            return self.not_verified_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=msg,
            )

        cmd_prefix = self._resolve_bandit_cmd()
        if not cmd_prefix:
            if not allow_fixture_fallback:
                return self.not_verified_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason="Bandit CLI binary unavailable; cannot execute live Bandit scan.",
                )
            fb = self._fallback_bandit(worktree_dir)
            return self.normalize_canonical(
                fb,
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                fallback=True,
            )

        worktree_dir = worktree_dir.resolve()
        with tempfile.TemporaryDirectory(prefix="securescan-bandit-") as tmp_report_dir:
            report_file = Path(tmp_report_dir) / "bandit_report.json"
            cmd = [*cmd_prefix, "-r", str(worktree_dir), "-f", "json", "-o", str(report_file), "-q"]
            try:
                try:
                    code, stdout, stderr, _ = execute_sandboxed_command(cmd, worktree_dir, timeout_seconds=self.timeout_seconds)
                except HTTPException as http_exc:
                    if (
                        http_exc.status_code == 503
                        and registry is not None
                        and registry.is_runnable(self.engine_id)
                        and settings.ENVIRONMENT.lower() != "production"
                    ):
                        code, stdout, stderr, _ = SubprocessDevSandbox().execute(
                            cmd, worktree_dir, timeout_seconds=self.timeout_seconds
                        )
                    else:
                        return self.not_verified_result(
                            organization_id=organization_id,
                            project_id=project_id,
                            scan_id=scan_id,
                            asset_id=asset_id,
                            repo_revision=repo_revision,
                            environment=environment,
                            scope=scope,
                            reason=str(http_exc.detail),
                        )
            except TimeoutError as exc:
                return self.error_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason=f"Bandit timed out: {exc}",
                    exit_code=124,
                    status="TIMEOUT",
                )
            except Exception as exc:
                return self.error_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason=f"Bandit execution crashed: {exc}",
                    exit_code=2,
                    status="FAILED",
                )

            if code in (124, -9) or (code == -1 and "timed out" in stderr.lower()):
                return self.error_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason=redact_evidence_text(stderr) or "Bandit timed out.",
                    exit_code=code,
                    status="TIMEOUT",
                )
            if code not in (0, 1):
                return self.error_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason=redact_evidence_text(stderr) or f"Bandit exited with code {code}.",
                    exit_code=code,
                    status="FAILED",
                )
            raw_payload = report_file.read_text(encoding="utf-8", errors="ignore") if report_file.exists() else stdout
        return self.normalize_canonical(
            raw_payload,
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
            exit_code=code,
            status="COMPLETED",
        )

