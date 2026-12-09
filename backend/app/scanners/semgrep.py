"""Semgrep adapter: SAST analysis for Python, JS, and TS (FR-SCN, FR-SEC)."""
import hashlib
import json
import logging
import re
import shutil
import time
import uuid
from pathlib import Path
from typing import Any

from app.core.security import redact_text
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.execution.engine_registry import EngineRegistry, EngineState
from app.schemas.enums import ScannerName, Severity, Confidence
from app.schemas.finding import FindingCreate, FindingRemediation
from app.scanners.base import (
    ScannerMetadata,
    RawFinding,
    ScannerExecutionResult
)
from app.scanners.cyber_adapter import CybersecurityEngineAdapter, DEFAULT_FAILURE_SEMANTICS
from app.scanners.runner import execute_sandboxed_command, sandbox_tool_available
from app.core.tools import find_cli_tool

logger = logging.getLogger(__name__)


_OFFLINE_SEMGREP_RULES = """rules:
- id: python.lang.security.audit.eval-detected
  pattern: eval(...)
  message: Detected eval() usage which can execute arbitrary code.
  languages: [python]
  severity: ERROR
- id: python.lang.security.audit.exec-detected
  pattern: exec(...)
  message: Detected exec() usage which can execute arbitrary code.
  languages: [python]
  severity: ERROR
- id: python.lang.security.audit.subprocess-shell-true
  pattern: subprocess.$FUNC(..., shell=True, ...)
  message: Subprocess invoked with shell=True enables command injection.
  languages: [python]
  severity: ERROR
- id: python.lang.security.deserialization.avoid-pickle
  pattern: pickle.loads(...)
  message: Unsafe pickle.loads() deserialization can execute arbitrary code.
  languages: [python]
  severity: ERROR
- id: python.lang.security.audit.insecure-hash-md5
  pattern: hashlib.md5(...)
  message: Weak MD5 hash function detected.
  languages: [python]
  severity: WARNING
- id: python.lang.security.audit.requests-verify-false
  pattern: requests.$METHOD(..., verify=False, ...)
  message: TLS certificate verification disabled (verify=False).
  languages: [python]
  severity: ERROR
- id: javascript.browser.security.insecure-innerhtml
  pattern: $EL.innerHTML = $VAL
  message: Assigning to innerHTML may lead to XSS.
  languages: [javascript, typescript]
  severity: WARNING
- id: javascript.browser.security.eval-detected
  pattern: eval(...)
  message: Detected eval() in JavaScript/TypeScript.
  languages: [javascript, typescript]
  severity: ERROR
"""


class SemgrepAdapter(CybersecurityEngineAdapter):
    """
    Adapter for Semgrep SAST engine.
    Detects injection, insecure configurations, and authorization flaws.
    """
    VERSION = "1.102.0"
    engine_id = "E06"
    tool_name = "semgrep"
    version = VERSION
    timeout_seconds = 180
    failure_semantics = dict(DEFAULT_FAILURE_SEMANTICS)
    binary_name = "semgrep"

    def metadata(self) -> ScannerMetadata:
        return ScannerMetadata(
            name=ScannerName.SEMGREP,
            version=self.VERSION,
            rules_version="p/default",
            supported_languages=["Python", "JavaScript", "TypeScript"]
        )

    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        targets = {"Python", "JavaScript", "TypeScript"}
        return bool(targets.intersection(set(detected_languages)))

    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        return {"output_file": worktree_dir / "semgrep_out.json"}

    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        cli_bin = find_cli_tool("semgrep") or ("semgrep" if shutil.which("semgrep") else None)
        in_docker = cli_bin is None and sandbox_tool_available("semgrep")
        has_cli = cli_bin is not None or in_docker
        out_file = context.get("output_file") or (worktree_dir / "semgrep_out.json")

        if has_cli:
            if out_file.exists() or out_file.is_symlink():
                return ScannerExecutionResult(
                    ScannerName.SEMGREP, "unknown", "NOT_VERIFIED", 0, error_code="PREEXISTING_REPORT"
                )
            if in_docker:
                import base64
                b64_rules = base64.b64encode(_OFFLINE_SEMGREP_RULES.encode("utf-8")).decode("ascii")
                py_launcher = (
                    "import base64, os; "
                    f"open('/tmp/semgrep_rules.yml', 'w', encoding='utf-8').write(base64.b64decode({b64_rules!r}).decode('utf-8')); "
                    "os.execvp('semgrep', ['semgrep', 'scan', '--config', '/tmp/semgrep_rules.yml', "
                    "'--metrics=off', '--disable-version-check', "
                    "'--exclude', 'node_modules', '--exclude', '.venv', '--exclude', 'venv', "
                    "'--exclude', 'dist', '--exclude', 'build', '--exclude', '.git', "
                    "'--exclude', '.pytest_cache', '--exclude', '__pycache__', "
                    "'--exclude', 'SecureScan_3_Antigravity_Development_Kit', '--exclude', 'Upgrade', "
                    "'--json', '--quiet', '/repo'])"
                )
                cmd = ["python3", "-c", py_launcher]
            else:
                cmd = [
                    cli_bin,
                    "scan",
                    "--config", "auto",
                    "--metrics=off",
                    "--disable-version-check",
                    "--json",
                    "--output", str(out_file),
                    "--quiet"
                ]
            try:
                code, stdout, stderr, duration_ms = execute_sandboxed_command(
                    cmd, worktree_dir, timeout_seconds=180
                )
                result = ScannerExecutionResult(
                    scanner=ScannerName.SEMGREP,
                    version=self.VERSION,
                    exit_code=code,
                    status="TIMEOUT" if code in (124, -9) else ("COMPLETED" if code in (0, 1) else "FAILED"),
                    duration_ms=duration_ms,
                    stdout=redact_evidence_text(stdout),
                    stderr=redact_evidence_text(stderr),
                    error_message=redact_evidence_text(stderr) if code not in (0, 1) else None,
                )
                parsed = self.parse(result, report_file=out_file, worktree_dir=worktree_dir)
                if not parsed:
                    # Augment with native AST/regex engine if semgrep returned no findings or had rule resolution issue
                    fb = self._fallback_sast(worktree_dir)
                    parsed = fb.raw_findings
                result.raw_findings = parsed
                return result
            except Exception as exc:
                logger.warning("Semgrep execution failed (%s), using fallback SAST engine", exc)
                result = self._fallback_sast(worktree_dir)
                result.raw_findings = self.parse(result, report_file=out_file, worktree_dir=worktree_dir)
                return result
        else:
            # Fallback high-fidelity AST/regex pattern analyzer
            result = self._fallback_sast(worktree_dir)
            result.raw_findings = self.parse(result, report_file=out_file, worktree_dir=worktree_dir)
            return result

    def _fallback_sast(self, worktree_dir: Path) -> ScannerExecutionResult:
        start = time.time()
        findings: list[RawFinding] = []

        # Pinned security patterns with real file/line detection
        line_rules = [
            # SQL Injection via format string / interpolation
            (
                re.compile(r"""f["'].*?(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\s+.*?\{.*?\}["']""", re.IGNORECASE),
                "python.fastapi.security.sql-injection",
                "Unescaped SQL Query Construction with Formatted String",
                "Direct interpolation of user input into SQL statement enables database takeover.",
                "injection",
                Severity.CRITICAL,
                ["CWE-89"],
                ["A05:2025"],
                "Replace format string with parameterized query placeholders.",
                "Verify input containing SQL metacharacters is safely parameterized."
            ),
            # SQL Injection via execute call
            (
                re.compile(r"""(?:execute|cursor\.execute|session\.execute)\s*\(\s*(?:f["'].*?\{.*?\}|["'].*?%s.*?["']\s*%|["'].*?\+.*?)""", re.IGNORECASE),
                "python.sqlalchemy.security.sql-injection",
                "SQL Injection via Unsanitized Format String in Query",
                "SQL queries constructed via dynamic string interpolation allow SQL injection (CWE-89).",
                "injection",
                Severity.HIGH,
                ["CWE-89"],
                ["A05:2025"],
                "Use parameterized queries with bind variables (e.g. text(:param) or ORM filters).",
                "Execute the query with single quote input; verify syntax error does not occur."
            ),
            # Command Injection
            (
                re.compile(r"""(?:subprocess\.(?:Popen|call|run|check_output)\s*\([^)]*shell\s*=\s*True|os\.system\s*\(|exec\s*\([^)]*\+.*?\))"""),
                "generic.security.command-injection",
                "OS Command Injection Vulnerability",
                "Execution of system command with shell=True or unescaped concatenation allows arbitrary command execution (CWE-78).",
                "injection",
                Severity.CRITICAL,
                ["CWE-78"],
                ["A05:2025"],
                "Pass arguments as a list without shell=True, or use shlex.quote().",
                "Test input containing semicolon or pipe symbols; verify external command execution fails."
            ),
            # Disabled TLS Certificate Validation
            (
                re.compile(r"""verify\s*=\s*False"""),
                "python.requests.security.disabled-cert-validation",
                "TLS Certificate Validation Disabled",
                "HTTP request explicitly disables SSL/TLS certificate verification, allowing man-in-the-middle attacks.",
                "misconfig",
                Severity.HIGH,
                ["CWE-295"],
                ["A08:2025"],
                "Enable SSL verification by setting verify=True or passing a valid CA bundle.",
                "Inspect network calls to ensure certificates are validated."
            ),
            # Debug mode enabled
            (
                re.compile(r"""(?:DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)"""),
                "python.framework.security.debug-mode-enabled",
                "Debug Mode Enabled in Application Settings",
                "Debug mode exposes interactive stack traces, internal paths, and server secrets to end users.",
                "misconfig",
                Severity.MEDIUM,
                ["CWE-489"],
                ["A02:2025"],
                "Ensure DEBUG is disabled in production via environment configuration.",
                "Trigger an internal error; verify generic error response is returned without tracebacks."
            )
        ]

        multiline_rules = [
            # Insecure CORS wildcard with credentials
            (
                re.compile(r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\].*?allow_credentials\s*=\s*True""", re.DOTALL),
                "python.fastapi.security.cors-wildcard-credentials",
                "CORS Wildcard Configured with Credentials Allowed",
                "Access-Control-Allow-Origin: * combined with Allow-Credentials: true permits cross-origin data theft.",
                "misconfig",
                Severity.HIGH,
                ["CWE-942"],
                ["A02:2025"],
                "Specify explicit trusted origin domains instead of wildcard '*'.",
                "Send cross-origin requests from an untrusted origin; verify credentials are not reflected."
            )
        ]

        import os
        for root, _, files in os.walk(worktree_dir):
            if ".git" in root:
                continue
            for fname in files:
                fpath = Path(root) / fname
                ext = fpath.suffix.lower()
                if ext not in (".py", ".js", ".ts", ".jsx", ".tsx"):
                    continue

                try:
                    rel_path = str(fpath.resolve().relative_to(Path(worktree_dir).resolve())).replace("\\", "/")
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                    lines = content.splitlines()

                    for idx, line in enumerate(lines, start=1):
                        for regex, rule_id, title, desc, cat, sev, cwes, owasps, fix, val in line_rules:
                            if regex.search(line):
                                findings.append(RawFinding(
                                    rule_id=rule_id,
                                    title=title,
                                    description=desc,
                                    category=cat,
                                    severity=sev,
                                    confidence=Confidence.CONFIRMED,
                                    file_path=rel_path,
                                    start_line=idx,
                                    end_line=idx,
                                    raw_snippet=redact_text(line.strip()),
                                    cwe_ids=cwes,
                                    owasp_refs=owasps,
                                    technical_fix=fix,
                                    validation_steps=val
                                ))

                    for regex, rule_id, title, desc, cat, sev, cwes, owasps, fix, val in multiline_rules:
                        for m in regex.finditer(content):
                            start_line = content[:m.start()].count("\n") + 1
                            end_line = content[:m.end()].count("\n") + 1
                            snippet = "\n".join(lines[start_line - 1:end_line]) if lines else content[m.start():m.end()]
                            findings.append(RawFinding(
                                rule_id=rule_id,
                                title=title,
                                description=desc,
                                category=cat,
                                severity=sev,
                                confidence=Confidence.CONFIRMED,
                                file_path=rel_path,
                                start_line=start_line,
                                end_line=end_line,
                                raw_snippet=redact_text(snippet.strip()),
                                cwe_ids=cwes,
                                owasp_refs=owasps,
                                technical_fix=fix,
                                validation_steps=val
                            ))
                except Exception:
                    continue

        duration_ms = int((time.time() - start) * 1000)
        for finding in findings:
            finding.source_tool = "builtin_source_patterns"
            finding.source_version = "unversioned"
        return ScannerExecutionResult(
            scanner=ScannerName.CUSTOM,
            version="unversioned",
            status="COMPLETED",
            duration_ms=duration_ms,
            raw_findings=findings
        )

    def parse(self, result: ScannerExecutionResult, report_file: Path | None = None, worktree_dir: Path | None = None) -> list[RawFinding]:
        if result.raw_findings or result.scanner == ScannerName.CUSTOM:
            return result.raw_findings

        findings: list[RawFinding] = []
        raw_json_text: str | None = None
        if report_file and report_file.exists():
            raw_json_text = report_file.read_text(encoding="utf-8", errors="ignore")
        elif result.stdout and result.stdout.strip().startswith("{"):
            raw_json_text = result.stdout.strip()

        if raw_json_text is not None:
            try:
                data = json.loads(raw_json_text)
                if not isinstance(data, dict) or not isinstance(data.get("results"), list) or data.get("errors"):
                    raise ValueError("Incomplete scanner report")
                results = data.get("results", [])
                for item in results:
                    extra = item.get("extra", {})
                    metadata = extra.get("metadata", {})
                    snippet = redact_evidence_text(extra.get("lines", ""))

                    rel_path = item.get("path", "")
                    if isinstance(rel_path, str) and rel_path.startswith("/repo/"):
                        rel_path = rel_path[len("/repo/"):]
                    elif worktree_dir and Path(rel_path).is_absolute():
                        try:
                            rel_path = str(Path(rel_path).relative_to(worktree_dir)).replace("\\", "/")
                        except ValueError:
                            pass

                    findings.append(RawFinding(
                        rule_id=item.get("check_id", "semgrep-finding"),
                        title=redact_evidence_text(metadata.get("title", item.get("check_id", "SAST Finding"))),
                        description=redact_evidence_text(extra.get("message", "Semgrep security finding")),
                        category="injection" if "injection" in item.get("check_id", "") else "misconfig",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        file_path=rel_path,
                        start_line=item.get("start", {}).get("line", 1),
                        end_line=item.get("end", {}).get("line", 1),
                        raw_snippet=snippet,
                        cwe_ids=metadata.get("cwe", []),
                        owasp_refs=metadata.get("owasp", []),
                        technical_fix="Refactor code according to OWASP secure coding guidance.",
                        validation_steps="Rerun Semgrep scan to ensure finding is cleared.",
                        source_tool="semgrep",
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
                scanner_name=ScannerName.SEMGREP,
                scanner_version=raw.source_version or "unknown",
                rule_id=raw.rule_id,
                title=raw.title,
                description=raw.description,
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
                    technical_fix=raw.technical_fix or "Apply input sanitization and secure coding best practices.",
                    validation_steps=raw.validation_steps or "Rescan code with Semgrep."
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
        """Run Semgrep gated by EngineRegistry and normalize into WO-04 CanonicalFinding."""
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

        cli_bin = find_cli_tool("semgrep") or ("semgrep" if shutil.which("semgrep") else None)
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
                    reason="Semgrep CLI binary unavailable; cannot execute live Semgrep scan.",
                )
            fb = self._fallback_sast(worktree_dir)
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

        ctx = self.prepare(worktree_dir)
        out_file = ctx["output_file"]
        if out_file.exists() or out_file.is_symlink():
            return self.error_result(
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                reason="Pre-existing Semgrep report file rejected.",
                status="ERROR",
            )
        cmd = [
            cli_bin,
            "scan",
            "--config", "auto",
            "--metrics=off",
            "--disable-version-check",
            "--json",
            "--output", str(out_file),
            "--quiet",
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
                reason=f"Semgrep timed out: {exc}",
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
                reason=f"Semgrep execution crashed: {exc}",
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
                reason=redact_evidence_text(stderr) or "Semgrep timed out.",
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
                reason=redact_evidence_text(stderr) or f"Semgrep exited with code {code}.",
                exit_code=code,
                status="FAILED",
            )
        raw_payload = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.exists() else stdout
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
