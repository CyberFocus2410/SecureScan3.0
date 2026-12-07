"""E01: Code Quality & Static Typing adapters (Ruff, mypy, ESLint, TypeScript tsc)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.schemas import EvidenceState
from app.scanners.engineering.base import BaseEngineeringAdapter, iter_repo_files

_PYTHON_EXTS = frozenset({".py"})
_JS_TS_EXTS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"})
_TS_EXTS = frozenset({".ts", ".tsx"})

_MYPY_TEXT_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+)(?::(?P<col>\d+))?:\s*(?P<sev>error|warning|note):\s*(?P<msg>.+?)(?:\s+\[(?P<code>[^\]]+)\])?$"
)
_TSC_TEXT_RE = re.compile(
    r"^(?P<file>.+?)\((?P<line>\d+),(?P<col>\d+)\):\s*(?P<sev>error|warning)\s+(?P<code>TS\d+):\s*(?P<msg>.+)$"
)
_TSC_GLOBAL_RE = re.compile(
    r"^(?P<sev>error|warning)\s+(?P<code>TS\d+):\s*(?P<msg>.+)$"
)


class RuffAdapter(BaseEngineeringAdapter):
    """E01 adapter for Ruff Python linter."""

    engine_id = "E01"
    tool_name = "ruff"
    tools_lock_key = "ruff"
    version = "0.8.6"
    declared_inputs = ("python_sources", "pyproject.toml", "ruff.toml")
    capabilities = ("python_lint", "code_quality", "static_analysis")
    timeout_seconds = 120
    valid_exit_codes = frozenset({0, 1})
    default_tier = EvidenceTier.E1_SOURCE_CODE
    validation_method = "e01_ruff_static_lint"
    allows_empty_stdout_on_zero_exit = False
    cli_binary_names = ("ruff",)

    def supports(self, worktree_dir: Path) -> bool:
        return bool(iter_repo_files(worktree_dir, _PYTHON_EXTS))

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return ["ruff", "check", "--output-format", "json", "--no-fix", "."]

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if not isinstance(payload, list):
            raise ValueError("Expected Ruff JSON array")
        records: list[dict[str, Any]] = []
        for item in payload:
            if not isinstance(item, dict):
                raise ValueError("Ruff diagnostic entry must be an object")
            code = item.get("code")
            filename = item.get("filename")
            if not code or not filename:
                raise ValueError("Ruff entry missing required 'code' or 'filename'")
            loc = item.get("location") or {}
            end_loc = item.get("end_location") or loc
            code_str = str(code)
            if code_str.startswith(("S", "B")):
                sev = Severity.MEDIUM if code_str.startswith("B") else Severity.HIGH
                state = EvidenceState.FAIL
            elif code_str.startswith(("F", "E9")):
                sev = Severity.MEDIUM
                state = EvidenceState.FAIL
            else:
                sev = Severity.LOW
                state = EvidenceState.POTENTIAL_GAP
            records.append(
                {
                    "rule_id": f"ruff.{code_str}",
                    "title": f"Ruff {code_str}: {item.get('message') or code_str}",
                    "description": str(item.get("message") or ""),
                    "category": "code_quality",
                    "severity": sev,
                    "confidence": Confidence.HIGH,
                    "file_path": str(filename),
                    "start_line": int(loc.get("row", 1)),
                    "end_line": int(end_loc.get("row", loc.get("row", 1))),
                    "snippet": str(item.get("message") or ""),
                    "evidence_state": state,
                    "metadata": {
                        "code": code_str,
                        "column": loc.get("column"),
                        "fixable": item.get("fix") is not None,
                    },
                }
            )
        return records


class MypyAdapter(BaseEngineeringAdapter):
    """E01 adapter for mypy static type checker."""

    engine_id = "E01"
    tool_name = "mypy"
    tools_lock_key = "mypy"
    version = "1.14.1"
    declared_inputs = ("python_sources", "pyproject.toml", "mypy.ini")
    capabilities = ("python_static_typing", "type_checking")
    timeout_seconds = 180
    valid_exit_codes = frozenset({0, 1})
    default_tier = EvidenceTier.E1_SOURCE_CODE
    validation_method = "e01_mypy_typecheck"
    allows_empty_stdout_on_zero_exit = True
    cli_binary_names = ("mypy",)

    def supports(self, worktree_dir: Path) -> bool:
        return bool(iter_repo_files(worktree_dir, _PYTHON_EXTS))

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return [
            "mypy",
            "--output",
            "json",
            "--no-error-summary",
            "--ignore-missing-imports",
            ".",
        ]

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if payload == "" and exit_code == 0:
            return []

        items: list[dict[str, Any]] = []
        if isinstance(payload, list):
            for entry in payload:
                if not isinstance(entry, dict) or "file" not in entry or "message" not in entry:
                    raise ValueError("Mypy JSON item missing 'file' or 'message'")
                items.append(entry)
        elif isinstance(payload, dict):
            if "results" in payload and isinstance(payload["results"], list):
                for entry in payload["results"]:
                    if not isinstance(entry, dict) or "file" not in entry or "message" not in entry:
                        raise ValueError("Mypy results item missing 'file' or 'message'")
                    items.append(entry)
            elif "file" in payload and "message" in payload:
                items.append(payload)
            else:
                raise ValueError("Unexpected mypy JSON object schema")
        elif isinstance(payload, str):
            lines = [ln.strip() for ln in payload.splitlines() if ln.strip()]
            if not lines:
                if exit_code == 0:
                    return []
                raise ValueError("Empty mypy output on non-zero exit")
            for ln in lines:
                if ln.startswith("{"):
                    try:
                        obj = json.loads(ln)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Malformed mypy JSONL line: {exc}") from exc
                    if not isinstance(obj, dict) or "file" not in obj or "message" not in obj:
                        raise ValueError("Mypy JSONL item missing 'file' or 'message'")
                    items.append(obj)
                else:
                    m = _MYPY_TEXT_RE.match(ln)
                    if not m:
                        if ln.startswith("Found ") and "error" in ln:
                            continue
                        raise ValueError(f"Unrecognized mypy output line: {ln[:120]}")
                    items.append(
                        {
                            "file": m.group("file"),
                            "line": int(m.group("line")),
                            "column": int(m.group("col") or 0),
                            "severity": m.group("sev"),
                            "message": m.group("msg"),
                            "code": m.group("code") or "misc",
                        }
                    )
        else:
            raise ValueError("Unsupported mypy payload type")

        records: list[dict[str, Any]] = []
        for entry in items:
            sev_raw = str(entry.get("severity") or "error").lower()
            code_raw = str(entry.get("code") or "type-error")
            line_num = max(0, int(entry.get("line") or 1))
            if sev_raw == "error":
                sev = Severity.HIGH
                state = EvidenceState.FAIL
            elif sev_raw == "warning":
                sev = Severity.MEDIUM
                state = EvidenceState.POTENTIAL_GAP
            else:
                sev = Severity.INFO
                state = EvidenceState.PASS
            records.append(
                {
                    "rule_id": f"mypy.{code_raw}",
                    "title": f"mypy [{code_raw}]: {entry.get('message')}",
                    "description": str(entry.get("message") or ""),
                    "category": "static_typing",
                    "severity": sev,
                    "confidence": Confidence.HIGH,
                    "file_path": str(entry["file"]),
                    "start_line": line_num,
                    "end_line": line_num,
                    "snippet": str(entry.get("message") or ""),
                    "evidence_state": state,
                    "metadata": {
                        "code": code_raw,
                        "column": entry.get("column"),
                        "hint": entry.get("hint"),
                    },
                }
            )
        return records


class EslintAdapter(BaseEngineeringAdapter):
    """E01 adapter for ESLint JS/TS code quality linter."""

    engine_id = "E01"
    tool_name = "eslint"
    tools_lock_key = "eslint"
    version = "9.18.0"
    declared_inputs = ("js_ts_sources", "package.json", "eslint.config.js")
    capabilities = ("js_ts_lint", "code_quality", "static_analysis")
    timeout_seconds = 120
    valid_exit_codes = frozenset({0, 1})
    default_tier = EvidenceTier.E1_SOURCE_CODE
    validation_method = "e01_eslint_static_lint"
    allows_empty_stdout_on_zero_exit = False
    cli_binary_names = ("eslint",)

    def supports(self, worktree_dir: Path) -> bool:
        return bool(iter_repo_files(worktree_dir, _JS_TS_EXTS))

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return ["eslint", "--format", "json", "."]

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if not isinstance(payload, list):
            raise ValueError("Expected ESLint JSON array")
        records: list[dict[str, Any]] = []
        for file_entry in payload:
            if not isinstance(file_entry, dict):
                raise ValueError("ESLint file entry must be an object")
            if "filePath" not in file_entry or not isinstance(file_entry.get("messages"), list):
                raise ValueError("ESLint file entry missing 'filePath' or 'messages' list")
            fpath = str(file_entry["filePath"])
            for msg in file_entry["messages"]:
                if not isinstance(msg, dict) or "message" not in msg:
                    raise ValueError("ESLint message item must be an object with 'message'")
                fatal = bool(msg.get("fatal"))
                rule_id = str(msg.get("ruleId") or ("parsing-error" if fatal else "eslint-rule"))
                sev_num = int(msg.get("severity") or 2)
                if fatal or sev_num >= 2:
                    sev = Severity.HIGH if fatal else Severity.MEDIUM
                    state = EvidenceState.FAIL
                else:
                    sev = Severity.LOW
                    state = EvidenceState.POTENTIAL_GAP
                line_num = max(0, int(msg.get("line") or 1))
                end_line = max(line_num, int(msg.get("endLine") or line_num))
                records.append(
                    {
                        "rule_id": f"eslint.{rule_id}",
                        "title": f"ESLint {rule_id}: {msg['message']}",
                        "description": str(msg["message"]),
                        "category": "code_quality",
                        "severity": sev,
                        "confidence": Confidence.HIGH,
                        "file_path": fpath,
                        "start_line": line_num,
                        "end_line": end_line,
                        "snippet": str(msg["message"]),
                        "evidence_state": state,
                        "metadata": {
                            "rule_id": rule_id,
                            "fatal": fatal,
                            "column": msg.get("column"),
                        },
                    }
                )
        return records


class TypeScriptCompilerAdapter(BaseEngineeringAdapter):
    """E01 adapter for TypeScript compiler (`tsc --noEmit`)."""

    engine_id = "E01"
    tool_name = "tsc"
    tools_lock_key = "typescript"
    version = "5.9.3"
    declared_inputs = ("ts_sources", "tsconfig.json", "package.json")
    capabilities = ("typescript_static_typing", "type_checking", "compile_check")
    timeout_seconds = 180
    valid_exit_codes = frozenset({0, 1, 2})
    default_tier = EvidenceTier.E1_SOURCE_CODE
    validation_method = "e01_tsc_typecheck"
    allows_empty_stdout_on_zero_exit = True
    cli_binary_names = ("tsc",)

    def supports(self, worktree_dir: Path) -> bool:
        if (worktree_dir / "tsconfig.json").is_file():
            return True
        return bool(iter_repo_files(worktree_dir, _TS_EXTS))

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return ["tsc", "--noEmit", "--pretty", "false"]

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if payload == "" and exit_code == 0:
            return []

        records: list[dict[str, Any]] = []
        if isinstance(payload, dict):
            diags = payload.get("diagnostics")
            if not isinstance(diags, list):
                raise ValueError("Expected 'diagnostics' list in tsc JSON payload")
            for item in diags:
                if not isinstance(item, dict) or not item.get("code") or not item.get("message"):
                    raise ValueError("Invalid tsc diagnostic entry")
                code_str = str(item["code"])
                line_num = max(0, int(item.get("line") or 1))
                sev_raw = str(item.get("severity") or "error").lower()
                records.append(
                    {
                        "rule_id": f"tsc.{code_str}",
                        "title": f"tsc {code_str}: {item['message']}",
                        "description": str(item["message"]),
                        "category": "static_typing",
                        "severity": Severity.HIGH if sev_raw == "error" else Severity.LOW,
                        "confidence": Confidence.HIGH,
                        "file_path": str(item.get("file") or "tsconfig.json"),
                        "start_line": line_num,
                        "end_line": line_num,
                        "snippet": str(item["message"]),
                        "evidence_state": EvidenceState.FAIL if sev_raw == "error" else EvidenceState.POTENTIAL_GAP,
                        "metadata": {"code": code_str, "column": item.get("column")},
                    }
                )
            return records

        if not isinstance(payload, str):
            raise ValueError("Unsupported tsc output type")

        lines = [ln.strip() for ln in payload.splitlines() if ln.strip()]
        if not lines:
            if exit_code == 0:
                return []
            raise ValueError("tsc exited non-zero without diagnostics")

        for ln in lines:
            m = _TSC_TEXT_RE.match(ln)
            if m:
                sev_raw = m.group("sev").lower()
                code_str = m.group("code")
                line_num = max(0, int(m.group("line")))
                records.append(
                    {
                        "rule_id": f"tsc.{code_str}",
                        "title": f"tsc {code_str}: {m.group('msg')}",
                        "description": m.group("msg"),
                        "category": "static_typing",
                        "severity": Severity.HIGH if sev_raw == "error" else Severity.LOW,
                        "confidence": Confidence.HIGH,
                        "file_path": m.group("file"),
                        "start_line": line_num,
                        "end_line": line_num,
                        "snippet": ln,
                        "evidence_state": EvidenceState.FAIL if sev_raw == "error" else EvidenceState.POTENTIAL_GAP,
                        "metadata": {"code": code_str, "column": int(m.group("col"))},
                    }
                )
                continue
            mg = _TSC_GLOBAL_RE.match(ln)
            if mg:
                sev_raw = mg.group("sev").lower()
                code_str = mg.group("code")
                # Config/CLI fatal errors like TS5058 are execution errors when no file diagnostics exist
                if code_str in {"TS5058", "TS5023", "TS5083"} and not records:
                    raise ValueError(f"tsc configuration/invocation error {code_str}: {mg.group('msg')}")
                records.append(
                    {
                        "rule_id": f"tsc.{code_str}",
                        "title": f"tsc {code_str}: {mg.group('msg')}",
                        "description": mg.group("msg"),
                        "category": "static_typing",
                        "severity": Severity.HIGH if sev_raw == "error" else Severity.LOW,
                        "confidence": Confidence.HIGH,
                        "file_path": "tsconfig.json",
                        "start_line": 1,
                        "end_line": 1,
                        "snippet": ln,
                        "evidence_state": EvidenceState.FAIL if sev_raw == "error" else EvidenceState.POTENTIAL_GAP,
                        "metadata": {"code": code_str},
                    }
                )
                continue
            # Indented continuation lines from multi-line tsc diagnostics are allowed after a match
            if records and not ln.lower().startswith(("debug failure", "error:", "traceback", "unhandled")):
                continue
            raise ValueError(f"Unrecognized tsc crash or malformed output: {ln[:120]}")

        return records
