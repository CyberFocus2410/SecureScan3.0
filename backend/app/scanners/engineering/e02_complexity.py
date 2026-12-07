"""E02: Complexity & Maintainability adapter (Radon)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.core.domain_enums import Confidence, EvidenceTier, Severity
from app.evidence.schemas import EvidenceState
from app.scanners.engineering.base import BaseEngineeringAdapter, iter_repo_files

_PYTHON_EXTS = frozenset({".py"})


class RadonAdapter(BaseEngineeringAdapter):
    """E02 adapter for Radon cyclomatic complexity and maintainability index."""

    engine_id = "E02"
    tool_name = "radon"
    tools_lock_key = "radon"
    version = "6.0.1"
    declared_inputs = ("python_sources",)
    capabilities = ("cyclomatic_complexity", "maintainability_index", "halstead_metrics")
    timeout_seconds = 120
    valid_exit_codes = frozenset({0})
    default_tier = EvidenceTier.E1_SOURCE_CODE
    validation_method = "e02_radon_complexity"
    allows_empty_stdout_on_zero_exit = False
    cli_binary_names = ("radon",)

    def supports(self, worktree_dir: Path) -> bool:
        return bool(iter_repo_files(worktree_dir, _PYTHON_EXTS))

    def build_command(self, worktree_dir: Path, context: dict[str, Any] | None = None) -> list[str]:
        return ["radon", "cc", "-j", "."]

    def _extract_records(
        self,
        payload: Any,
        *,
        exit_code: int | None = 0,
        stderr: str = "",
    ) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            raise ValueError("Expected Radon JSON object keyed by file path")

        # Support either raw `radon cc -j` dict OR combined `{"cc": {...}, "mi": {...}}`
        if "cc" in payload or "mi" in payload:
            cc_map = payload.get("cc") or {}
            mi_map = payload.get("mi") or {}
            if not isinstance(cc_map, dict) or not isinstance(mi_map, dict):
                raise ValueError("Radon combined payload requires 'cc' and 'mi' objects")
        else:
            cc_map = payload
            mi_map = {}

        records: list[dict[str, Any]] = []
        for fpath, entries in cc_map.items():
            if isinstance(entries, dict) and "error" in entries:
                raise ValueError(f"Radon reported parse/execution error for {fpath}: {entries['error']}")
            if not isinstance(entries, list):
                raise ValueError(f"Expected list of complexity blocks for {fpath}")
            for block in entries:
                if not isinstance(block, dict):
                    raise ValueError("Radon complexity block must be an object")
                if "complexity" not in block or "rank" not in block or "name" not in block:
                    raise ValueError("Radon block missing required 'complexity', 'rank', or 'name'")
                rank = str(block["rank"]).upper()
                complexity = int(block["complexity"])
                lineno = max(1, int(block.get("lineno") or 1))
                endline = max(lineno, int(block.get("endline") or lineno))
                name = str(block["name"])
                block_type = str(block.get("type") or "function")

                if rank in ("A", "B"):
                    state = EvidenceState.PASS
                    sev = Severity.INFO
                elif rank == "C":
                    state = EvidenceState.POTENTIAL_GAP
                    sev = Severity.LOW
                elif rank == "D":
                    state = EvidenceState.FAIL
                    sev = Severity.MEDIUM
                elif rank == "E":
                    state = EvidenceState.FAIL
                    sev = Severity.HIGH
                elif rank == "F":
                    state = EvidenceState.FAIL
                    sev = Severity.CRITICAL
                else:
                    raise ValueError(f"Unknown Radon rank '{rank}'")

                records.append(
                    {
                        "rule_id": f"radon.cc.{rank}",
                        "title": f"Cyclomatic complexity {complexity} (Rank {rank}) in {name}",
                        "description": f"{block_type} '{name}' has cyclomatic complexity {complexity} (Rank {rank}).",
                        "category": "complexity",
                        "severity": sev,
                        "confidence": Confidence.CONFIRMED,
                        "file_path": str(fpath),
                        "start_line": lineno,
                        "end_line": endline,
                        "symbol": name,
                        "snippet": f"{block_type} {name}: complexity={complexity}, rank={rank}",
                        "evidence_state": state,
                        "metadata": {
                            "complexity": complexity,
                            "rank": rank,
                            "block_type": block_type,
                        },
                    }
                )

        for fpath, mi_entry in mi_map.items():
            if not isinstance(mi_entry, dict) or "mi" not in mi_entry or "rank" not in mi_entry:
                raise ValueError(f"Invalid Radon MI entry for {fpath}")
            if "error" in mi_entry:
                raise ValueError(f"Radon MI error for {fpath}: {mi_entry['error']}")
            mi_score = float(mi_entry["mi"])
            rank = str(mi_entry["rank"]).upper()
            if rank == "A":
                state = EvidenceState.PASS
                sev = Severity.INFO
            elif rank == "B":
                state = EvidenceState.POTENTIAL_GAP
                sev = Severity.LOW
            elif rank == "C":
                state = EvidenceState.FAIL
                sev = Severity.HIGH
            else:
                raise ValueError(f"Unknown Radon MI rank '{rank}'")
            records.append(
                {
                    "rule_id": f"radon.mi.{rank}",
                    "title": f"Maintainability Index {mi_score:.1f} (Rank {rank}) in {fpath}",
                    "description": f"File '{fpath}' maintainability index is {mi_score:.2f} (Rank {rank}).",
                    "category": "maintainability",
                    "severity": sev,
                    "confidence": Confidence.CONFIRMED,
                    "file_path": str(fpath),
                    "start_line": 1,
                    "end_line": 1,
                    "snippet": f"mi={mi_score:.2f}, rank={rank}",
                    "evidence_state": state,
                    "metadata": {"mi": mi_score, "rank": rank},
                }
            )

        return records
