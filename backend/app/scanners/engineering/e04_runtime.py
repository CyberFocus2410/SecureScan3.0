"""E04: Runtime Log & Exception Analysis adapter."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.normalizers import NormalizedAdapterResult
from app.evidence.schemas import EvidenceState, redact_evidence_text
from app.scanners.engineering.base import BaseEngineeringAdapter, iter_repo_files

_LOG_EXTS = frozenset({".log", ".jsonl", ".txt"})

_PY_TRACEBACK_START = re.compile(r"Traceback \(most recent call last\):")
_PY_FRAME_RE = re.compile(r'^\s*File\s+"(?P<file>[^"]+)",\s+line\s+(?P<line>\d+)(?:,\s+in\s+(?P<func>\S+))?')
_PY_EXC_RE = re.compile(r"^(?P<exc>[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Warning|Exit|Interrupt)):\s*(?P<msg>.*)$")
_NODE_ERR_RE = re.compile(r"^(?P<exc>(?:Type|Reference|Syntax|Range|URI|Eval)?Error|UnhandledPromiseRejection(?:Warning)?):\s*(?P<msg>.+)$")
_NODE_FRAME_RE = re.compile(r"^\s*at\s+(?:(?P<func>\S+)\s+\()?(?P<file>[^():\s]+):(?P<line>\d+):(?P<col>\d+)\)?")
_FATAL_RE = re.compile(r"\b(OOMKilled|OutOfMemoryError|MemoryError|SIGKILL|SIGSEGV|exit code 137|FATAL|PANIC)\b", re.I)
_RUNTIME_ERR_LINE_RE = re.compile(
    r"\b(?:ERROR|CRITICAL|FATAL|OperationalError|ConnectionRefusedError|TimeoutError|DeadlockDetected|ETIMEDOUT|ECONNREFUSED|500 Internal Server Error)\b",
    re.I,
)


def _classify_exception(exc_name: str, message: str) -> tuple[str, Severity]:
    combined = f"{exc_name} {message}".lower()
    if any(k in combined for k in ("oomkilled", "outofmemory", "memoryerror", "sigkill", "sigsegv", "panic", "fatal", "exit code 137")):
        return "runtime.fatal_crash", Severity.CRITICAL
    if any(k in combined for k in ("operationalerror", "deadlock", "connectionrefused", "econnrefused", "database", "psycopg", "sqlite")):
        return "runtime.database_or_connection_error", Severity.HIGH
    if any(k in combined for k in ("timeout", "etimedout", "timed out")):
        return "runtime.timeout_exception", Severity.HIGH
    if any(k in combined for k in ("unhandledpromiserejection", "typeerror", "referenceerror", "keyerror", "attributeerror", "valueerror")):
        return "runtime.unhandled_exception", Severity.HIGH
    return "runtime.error_event", Severity.MEDIUM


class RuntimeLogAdapter(BaseEngineeringAdapter):
    """E04 adapter for runtime log, traceback, and fatal crash analysis."""

    engine_id = "E04"
    tool_name = "runtime_log_analyzer"
    tools_lock_key = "runtime-log-analyzer"
    version = "3.0.0"
    declared_inputs = ("runtime_logs", "structured_logs", "stack_traces")
    capabilities = (
        "exception_extraction",
        "traceback_classification",
        "oom_crash_detection",
        "secret_redaction",
    )
    timeout_seconds = 60
    valid_exit_codes = frozenset({0, 1})
    default_tier = EvidenceTier.E5_RUNTIME_TEST
    validation_method = "e04_runtime_log_analysis"
    requires_external_cli = False
    allows_empty_stdout_on_zero_exit = False

    def supports(self, worktree_dir: Path) -> bool:
        return bool(iter_repo_files(worktree_dir, _LOG_EXTS))

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return ["python", "-m", "app.scanners.engineering.e04_runtime", str(worktree_dir)]

    def analyze_logs_directory(
        self,
        log_dir: Path,
        *,
        organization_id: str,
        project_id: str,
        scan_id: str,
        asset_id: str,
        repo_revision: str = "HEAD",
        environment: str = "isolated",
        scope: str = "runtime_logs",
    ) -> NormalizedAdapterResult:
        """Analyze all log files under log_dir safely and normalize into CanonicalFindings."""
        log_files = iter_repo_files(log_dir, _LOG_EXTS)
        if not log_files:
            return self.normalize(
                "",
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                status="NOT_VERIFIED",
                error_message="No runtime log files found for E04 analysis.",
            )

        combined_events: list[dict[str, Any]] = []
        raw_chunks: list[str] = []
        for fpath in log_files:
            rel = str(fpath.relative_to(log_dir.resolve())).replace("\\", "/")
            text = fpath.read_text(encoding="utf-8", errors="replace")
            if not text.strip():
                continue
            if fpath.suffix.lower() == ".jsonl":
                for lineno, line in enumerate(text.splitlines(), start=1):
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                    except json.JSONDecodeError as exc:
                        return self.normalize(
                            s,
                            organization_id=organization_id,
                            project_id=project_id,
                            scan_id=scan_id,
                            asset_id=asset_id,
                            repo_revision=repo_revision,
                            environment=environment,
                            scope=scope,
                            status="MALFORMED",
                            error_message=f"Malformed JSONL log in {rel}:{lineno}: {exc}",
                        )
                    if not isinstance(obj, dict):
                        return self.normalize(
                            s,
                            organization_id=organization_id,
                            project_id=project_id,
                            scan_id=scan_id,
                            asset_id=asset_id,
                            repo_revision=repo_revision,
                            environment=environment,
                            scope=scope,
                            status="MALFORMED",
                            error_message=f"JSONL log entry must be an object in {rel}:{lineno}",
                        )
                    obj.setdefault("file", rel)
                    obj.setdefault("line", lineno)
                    combined_events.append(obj)
            else:
                raw_chunks.append(text)

        if combined_events and not raw_chunks:
            return self.normalize(
                {"events": combined_events},
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
            )
        if not raw_chunks and not combined_events:
            return self.normalize(
                "",
                organization_id=organization_id,
                project_id=project_id,
                scan_id=scan_id,
                asset_id=asset_id,
                repo_revision=repo_revision,
                environment=environment,
                scope=scope,
                status="NOT_VERIFIED",
                error_message="Runtime log files are empty.",
            )
        return self.normalize(
            "\n".join(raw_chunks),
            organization_id=organization_id,
            project_id=project_id,
            scan_id=scan_id,
            asset_id=asset_id,
            repo_revision=repo_revision,
            environment=environment,
            scope=scope,
        )

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if isinstance(payload, dict):
            if "events" in payload:
                events = payload["events"]
                if not isinstance(events, list):
                    raise ValueError("Expected 'events' list in runtime log JSON")
                return self._extract_from_json_events(events)
            raise ValueError("Expected runtime log JSON object with 'events' list")

        if isinstance(payload, list):
            return self._extract_from_json_events(payload)

        if not isinstance(payload, str):
            raise ValueError("Unsupported runtime log payload type")

        if "\x00" in payload:
            raise ValueError("Binary/NUL bytes encountered in runtime log stream")

        lines = payload.splitlines()
        non_empty = [ln for ln in lines if ln.strip()]
        if not non_empty:
            raise ValueError("Empty runtime log stream")

        # Detect JSONL text streams passed directly as string
        if all(ln.strip().startswith("{") for ln in non_empty[:3]) and non_empty[0].strip().startswith("{"):
            parsed_events: list[dict[str, Any]] = []
            for idx, ln in enumerate(non_empty, start=1):
                try:
                    obj = json.loads(ln)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Malformed JSONL log line {idx}: {exc}") from exc
                if not isinstance(obj, dict):
                    raise ValueError(f"JSONL log line {idx} must be an object")
                parsed_events.append(obj)
            return self._extract_from_json_events(parsed_events)

        return self._extract_from_text_lines(lines)

    def _extract_from_json_events(self, events: list[Any]) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        clean_count = 0
        for idx, item in enumerate(events, start=1):
            if not isinstance(item, dict):
                raise ValueError(f"Runtime log event {idx} must be an object")
            level = str(item.get("level") or item.get("severity") or "INFO").upper()
            msg = redact_evidence_text(str(item.get("message") or item.get("msg") or ""))
            exc_name = str(item.get("exception") or item.get("error_type") or "")
            tb = redact_evidence_text(str(item.get("traceback") or item.get("stack") or ""))
            combined = f"{exc_name} {msg} {tb}".strip()
            if level in ("ERROR", "CRITICAL", "FATAL", "PANIC") or exc_name or _FATAL_RE.search(combined):
                rule_id, sev = _classify_exception(exc_name, combined)
                file_path = str(item.get("file") or item.get("logger") or "runtime.jsonl")
                line_num = max(1, int(item.get("line") or idx))
                records.append(
                    {
                        "rule_id": rule_id,
                        "title": redact_evidence_text(f"{exc_name or level}: {msg[:120] or 'Runtime error'}"),
                        "description": msg or tb[:240],
                        "category": "runtime_assurance",
                        "severity": sev,
                        "confidence": Confidence.HIGH,
                        "file_path": file_path,
                        "start_line": line_num,
                        "end_line": line_num,
                        "snippet": (tb or msg)[:500],
                        "evidence_state": EvidenceState.FAIL,
                        "tier": EvidenceTier.E5_RUNTIME_TEST,
                        "metadata": {"level": level, "exception": exc_name or None},
                    }
                )
            else:
                clean_count += 1

        if not records:
            records.append(
                {
                    "rule_id": "runtime.clean_log_stream",
                    "title": f"Runtime log stream verified clean ({clean_count} structured events)",
                    "description": f"Inspected {clean_count} structured log events with zero errors or exceptions.",
                    "category": "runtime_assurance",
                    "severity": Severity.INFO,
                    "confidence": Confidence.HIGH,
                    "file_path": "runtime.jsonl",
                    "start_line": 1,
                    "end_line": max(1, clean_count),
                    "snippet": f"events_scanned={clean_count}, errors=0",
                    "evidence_state": EvidenceState.PASS,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"events_scanned": clean_count},
                }
            )
        return records

    def _extract_from_text_lines(self, lines: list[str]) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        i = 0
        n = len(lines)
        while i < n:
            line = lines[i]
            if _PY_TRACEBACK_START.search(line):
                tb_start = i + 1
                frames: list[tuple[str, int, str]] = []
                exc_type = "RuntimeException"
                exc_msg = ""
                j = i + 1
                while j < n:
                    cur = lines[j]
                    fm = _PY_FRAME_RE.match(cur)
                    if fm:
                        frames.append((fm.group("file"), int(fm.group("line")), fm.group("func") or ""))
                        j += 1
                        continue
                    em = _PY_EXC_RE.match(cur.strip())
                    if em:
                        exc_type = em.group("exc")
                        exc_msg = em.group("msg")
                        j += 1
                        break
                    if cur.startswith((" ", "\t")):
                        j += 1
                        continue
                    break
                file_path, line_num, func_name = frames[-1] if frames else ("runtime.log", tb_start, "")
                rule_id, sev = _classify_exception(exc_type, exc_msg)
                snippet = redact_evidence_text("\n".join(lines[i:j])[:600])
                records.append(
                    {
                        "rule_id": rule_id,
                        "title": redact_evidence_text(f"{exc_type}: {exc_msg[:120]}"),
                        "description": redact_evidence_text(f"Python traceback ending at {file_path}:{line_num}: {exc_msg}"),
                        "category": "runtime_assurance",
                        "severity": sev,
                        "confidence": Confidence.CONFIRMED,
                        "file_path": file_path,
                        "start_line": line_num,
                        "end_line": line_num,
                        "symbol": func_name or None,
                        "snippet": snippet,
                        "evidence_state": EvidenceState.FAIL,
                        "tier": EvidenceTier.E5_RUNTIME_TEST,
                        "metadata": {"exception_type": exc_type, "frame_count": len(frames)},
                    }
                )
                i = max(i + 1, j)
                continue

            nm = _NODE_ERR_RE.match(line.strip())
            if nm:
                exc_type = nm.group("exc")
                exc_msg = nm.group("msg")
                frames_js: list[tuple[str, int]] = []
                j = i + 1
                while j < n:
                    fm = _NODE_FRAME_RE.match(lines[j])
                    if fm:
                        frames_js.append((fm.group("file"), int(fm.group("line"))))
                        j += 1
                        continue
                    break
                file_path, line_num = frames_js[0] if frames_js else ("runtime.log", i + 1)
                rule_id, sev = _classify_exception(exc_type, exc_msg)
                snippet = redact_evidence_text("\n".join(lines[i:j])[:600])
                records.append(
                    {
                        "rule_id": rule_id,
                        "title": redact_evidence_text(f"{exc_type}: {exc_msg[:120]}"),
                        "description": redact_evidence_text(f"Node.js exception at {file_path}:{line_num}: {exc_msg}"),
                        "category": "runtime_assurance",
                        "severity": sev,
                        "confidence": Confidence.CONFIRMED,
                        "file_path": file_path,
                        "start_line": line_num,
                        "end_line": line_num,
                        "snippet": snippet,
                        "evidence_state": EvidenceState.FAIL,
                        "tier": EvidenceTier.E5_RUNTIME_TEST,
                        "metadata": {"exception_type": exc_type, "frame_count": len(frames_js)},
                    }
                )
                i = max(i + 1, j)
                continue

            if _FATAL_RE.search(line) or _RUNTIME_ERR_LINE_RE.search(line):
                rule_id, sev = _classify_exception("", line)
                records.append(
                    {
                        "rule_id": rule_id,
                        "title": redact_evidence_text(line.strip()[:120]),
                        "description": redact_evidence_text(line.strip()),
                        "category": "runtime_assurance",
                        "severity": sev,
                        "confidence": Confidence.HIGH,
                        "file_path": "runtime.log",
                        "start_line": i + 1,
                        "end_line": i + 1,
                        "snippet": redact_evidence_text(line.strip()[:500]),
                        "evidence_state": EvidenceState.FAIL,
                        "tier": EvidenceTier.E5_RUNTIME_TEST,
                        "metadata": {"source": "log_line"},
                    }
                )
            i += 1

        if not records:
            records.append(
                {
                    "rule_id": "runtime.clean_log_stream",
                    "title": f"Runtime logs verified clean ({len(lines)} lines)",
                    "description": f"Inspected {len(lines)} runtime log lines with zero exceptions or fatal errors.",
                    "category": "runtime_assurance",
                    "severity": Severity.INFO,
                    "confidence": Confidence.HIGH,
                    "file_path": "runtime.log",
                    "start_line": 1,
                    "end_line": max(1, len(lines)),
                    "snippet": f"lines_scanned={len(lines)}, errors=0",
                    "evidence_state": EvidenceState.PASS,
                    "tier": EvidenceTier.E5_RUNTIME_TEST,
                    "metadata": {"lines_scanned": len(lines)},
                }
            )
        return records
