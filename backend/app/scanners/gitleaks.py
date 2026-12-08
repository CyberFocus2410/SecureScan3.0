"""Gitleaks adapter: secret detection with parser-level redaction (FR-SCN, Rules.md §D)."""
import json
import hashlib
import re
import shutil
import uuid
from pathlib import Path
from typing import Any

from app.core.security import redact_text, redact
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.engine_registry import EngineRegistry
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


class GitleaksAdapter(CybersecurityEngineAdapter):
    """
    Adapter for Gitleaks secret scanner.
    Mandatory Rule: Secrets are redacted at the parser boundary.
    The literal secret string never reaches database models or log entries.
    """
    VERSION = "8.21.2"
    engine_id = "E10"
    tool_name = "gitleaks"
    version = VERSION
    timeout_seconds = 120
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = "gitleaks"
    version_arg = "version"

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.GITLEAKS,
            version=self.VERSION,
            rules_version=self.VERSION,
            supported_languages=["*"]
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        # Gitleaks runs on all repositories to detect secrets in any file format
        return True

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {"report_path": worktree_dir / "gitleaks_report.json"}

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        report_path = context.get("report_path") or (worktree_dir / "gitleaks_report.json")
        cli_bin = find_cli_tool("gitleaks")
        in_docker = cli_bin is None and sandbox_tool_available("gitleaks")
        has_gitleaks_cli = cli_bin is not None or in_docker

        if has_gitleaks_cli:
            if report_path.exists() or report_path.is_symlink():
                return ScannerExecutionResult(
                    ScannerName.GITLEAKS, "unknown", "NOT_VERIFIED", 0, error_code="PREEXISTING_REPORT"
                )
            cmd = [
                "gitleaks" if in_docker else cli_bin,
                "detect",
                "--no-git",
                "--source", "/repo" if in_docker else str(worktree_dir),
                "--report-format", "json",
                "--report-path", "/dev/stdout" if in_docker else str(report_path),
                "--exit-code", "0"
            ]
            code, stdout, stderr, duration_ms = execute_sandboxed_command(cmd, worktree_dir)
            result = ScannerExecutionResult(
                scanner=ScannerName.GITLEAKS,
                version=self.VERSION,
                exit_code=code,
                status="COMPLETED" if code == 0 else "FAILED",
                duration_ms=duration_ms,
                stdout=stdout,
                stderr=stderr
            )
            parsed = self.parse(result, report_path=report_path, worktree_dir=worktree_dir)
            if not parsed:
                # Augment with native fallback if gitleaks CLI filtered out example/mock tokens
                fb = self._fallback_scan(worktree_dir)
                parsed = fb.raw_findings
            result.raw_findings = parsed
        else:
            # Native fallback regex pattern matcher for environments without gitleaks CLI installed
            result = self._fallback_scan(worktree_dir)
            result.raw_findings = self.parse(result, report_path=report_path, worktree_dir=worktree_dir)

        return result

    def _fallback_scan(self, worktree_dir: Path) -> ScannerExecutionResult:
        """High-precision fallback scanner matching standard Gitleaks patterns."""
        import os
        import time
        start = time.time()
        findings: list[RawFinding] = []

        patterns = [
            (re.compile(r"AKIA[0-9A-Z]{16,30}"), "aws-access-token", "AWS Access Key ID", Severity.CRITICAL),
            (re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}"), "github-pat", "GitHub Personal Access Token", Severity.CRITICAL),
            (re.compile(r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*"), "slack-token", "Slack API Token", Severity.HIGH),
            (re.compile(r"(?:password|passwd|secret|api_key|apikey|private_key)\s*[:=]\s*['\"]([^'\"]{8,})['\"]", re.IGNORECASE), "generic-secret", "Hardcoded Secret / Password", Severity.HIGH),
        ]

        for root, _, files in os.walk(worktree_dir):
            if ".git" in root:
                continue
            for fname in files:
                fpath = Path(root) / fname
                try:
                    rel_path = str(fpath.resolve().relative_to(Path(worktree_dir).resolve())).replace("\\", "/")
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                    lines = content.splitlines()

                    for idx, line in enumerate(lines, start=1):
                        for regex, rule_id, title, sev in patterns:
                            match = regex.search(line)
                            if match:
                                # Redact literal secret immediately
                                raw_secret = match.group(0)
                                redacted_line = redact_text(line)

                                findings.append(RawFinding(
                                    rule_id=rule_id,
                                    title=title,
                                    description=f"Exposed credential pattern detected: {rule_id}",
                                    category="secrets",
                                    severity=sev,
                                    confidence=Confidence.CONFIRMED,
                                    file_path=rel_path,
                                    start_line=idx,
                                    end_line=idx,
                                    raw_snippet=redacted_line,  # Scrubbed snippet
                                    cwe_ids=["CWE-798"],
                                    owasp_refs=["A07:2025"],
                                    technical_fix="Revoke and rotate the exposed credential immediately. Store secrets in environment variables or a key vault.",
                                    validation_steps="Verify with Gitleaks that the credential literal is absent from all files in the worktree."
                                ))
                except Exception:
                    continue

        duration_ms = int((time.time() - start) * 1000)
        for finding in findings:
            finding.source_tool = "builtin_secret_patterns"
            finding.source_version = "unversioned"
        return ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version="unversioned",
            status="COMPLETED",
            duration_ms=duration_ms,
            raw_findings=findings
        )

    def parse(self, result: ScannerExecutionResult, report_path: Path | None = None, worktree_dir: Path | None = None) -> list[RawFinding]:
        if result.raw_findings or result.scanner == ScannerName.CUSTOM:
            return result.raw_findings

        findings: list[RawFinding] = []
        raw_json_text: str | None = None
        if report_path and report_path.exists():
            raw_json_text = report_path.read_text(encoding="utf-8", errors="ignore")
        elif result.stdout and result.stdout.strip().startswith(("[", "null")):
            raw_json_text = result.stdout.strip()

        if raw_json_text is not None:
            try:
                data = json.loads(raw_json_text)
                if data is None:
                    data = []  # Gitleaks may encode an empty report as JSON null.
                if not isinstance(data, list):
                    raise ValueError("Invalid Gitleaks report")
                if isinstance(data, list):
                    for item in data:
                        raw_secret = item.get("Secret", "")
                        # Parser-level redaction
                        raw_line = item.get("Match", "")
                        if raw_secret and raw_line:
                            raw_line = raw_line.replace(raw_secret, redact(raw_secret))
                        redacted_snippet = redact_evidence_text(raw_line) if raw_line else redact(raw_secret)

                        rel_file = item.get("File", "")
                        if rel_file.startswith("/repo/"):
                            rel_file = rel_file[len("/repo/"):]
                        elif worktree_dir:
                            try:
                                rel_file = str(Path(rel_file).resolve().relative_to(Path(worktree_dir).resolve())).replace("\\", "/")
                            except Exception:
                                pass

                        findings.append(RawFinding(
                            rule_id=item.get("RuleID", "generic-secret"),
                            title=redact_evidence_text(item.get("Description", "Hardcoded Secret")),
                            description=f"Potential credential exposure: {item.get('RuleID')}",
                            category="secrets",
                            severity=Severity.CRITICAL if "key" in item.get("RuleID", "").lower() else Severity.HIGH,
                            confidence=Confidence.CONFIRMED,
                            file_path=rel_file,
                            start_line=item.get("StartLine", 1),
                            end_line=item.get("EndLine", 1),
                            raw_snippet=redacted_snippet,
                            cwe_ids=["CWE-798"],
                            owasp_refs=["A07:2025"],
                            technical_fix="Rotate the exposed secret in your provider dashboard and load via environment variables.",
                            validation_steps="Run Gitleaks locally to ensure the secret is removed.",
                            source_tool="gitleaks",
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
            # Deterministic fingerprint: sha256(rule_id:file_path:start_line:end_line)
            fp_raw = f"{raw.rule_id}:{raw.file_path}:{raw.start_line}:{raw.end_line}"
            fingerprint = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()

            # Ensure snippet contains NO raw secret
            scrubbed_snippet = redact_evidence_text(raw.raw_snippet)

            fc = FindingCreate(
                audit_id=uuid.UUID(audit_id),
                fingerprint=fingerprint,
                scanner_name=ScannerName.GITLEAKS,
                scanner_version=self.VERSION,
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
                redacted_snippet=scrubbed_snippet,
                remediation=FindingRemediation(
                    technical_fix=raw.technical_fix or "Rotate credential and load from environment variables.",
                    validation_steps=raw.validation_steps or "Rescan with Gitleaks to ensure secret is eliminated."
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
        """Run Gitleaks gated by EngineRegistry and normalize into WO-04 CanonicalFinding."""
        ok, _, msg = self.check_capability(registry, require_active=not allow_fixture_fallback)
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

        cli_bin = find_cli_tool("gitleaks")
        if not cli_bin:
            if not allow_fixture_fallback:
                return self.not_verified_result(
                    organization_id=organization_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    asset_id=asset_id,
                    repo_revision=repo_revision,
                    environment=environment,
                    scope=scope,
                    reason="Gitleaks verified CLI binary unavailable; cannot execute live Gitleaks scan.",
                )
            fb = self._fallback_scan(worktree_dir)
            for f in fb.raw_findings:
                self.redact_raw_finding(f)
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

        report_path = worktree_dir / "gitleaks_report.json"
        if report_path.exists() or report_path.is_symlink():
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Pre-existing Gitleaks report file rejected.",
                status="ERROR",
            )
        cmd = [
            cli_bin,
            "detect",
            "--no-git",
            "--source", str(worktree_dir),
            "--report-format", "json",
            "--report-path", str(report_path),
            "--exit-code", "0",
        ]
        try:
            code, stdout, stderr, _ = execute_sandboxed_command(cmd, worktree_dir, timeout_seconds=self.timeout_seconds)
        except TimeoutError as exc:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=f"Gitleaks timed out: {exc}",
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
                reason=f"Gitleaks execution crashed: {exc}",
                exit_code=2,
                status="FAILED",
            )

        if code in (124, -9):
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=redact_evidence_text(stderr) or "Gitleaks timed out.",
                exit_code=code,
                status="TIMEOUT",
            )
        if code != 0:
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason=redact_evidence_text(stderr) or f"Gitleaks exited with code {code}.",
                exit_code=code,
                status="FAILED",
            )
        raw_payload = report_path.read_text(encoding="utf-8", errors="ignore") if report_path.exists() else stdout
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


def os_walk_safe(base_dir: Path):
    """Walk directories while skipping .git."""
    for root, dirs, files in Path(base_dir).walk() if hasattr(Path(base_dir), "walk") else __walk_compat(base_dir):
        yield root, dirs, files


def __walk_compat(base_dir: Path):
    import os
    for root, dirs, files in os.walk(base_dir):
        if ".git" in dirs:
            dirs.remove(".git")
        yield root, dirs, files
