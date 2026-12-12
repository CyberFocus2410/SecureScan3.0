"""Scanner adapter base interface and data structures."""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, List, Optional
from app.schemas.enums import ScannerName, Severity, Confidence
from app.schemas.finding import FindingCreate, FindingRemediation


@dataclass
class ScannerMetadata:
    name: ScannerName
    version: str
    rules_version: str
    supported_languages: list[str]


@dataclass
class RawFinding:
    rule_id: str
    title: str
    description: str
    category: str
    severity: Severity
    confidence: Confidence
    file_path: str
    start_line: int
    end_line: int
    raw_snippet: str
    cwe_ids: list[str] = field(default_factory=list)
    owasp_refs: list[str] = field(default_factory=list)
    technical_fix: Optional[str] = None
    validation_steps: Optional[str] = None
    raw_metadata: dict[str, Any] = field(default_factory=dict)
    source_tool: Optional[str] = None
    source_version: Optional[str] = None
    native_severity: Optional[str] = None


@dataclass
class ScannerExecutionResult:
    scanner: ScannerName
    version: str
    status: str  # COMPLETED, FAILED, TIMEOUT, SKIPPED
    duration_ms: int
    raw_findings: list[RawFinding] = field(default_factory=list)
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    stdout: str = ""
    stderr: str = ""
    source_tool: Optional[str] = None
    fallback: bool = False
    external_status: Optional[str] = None
    exit_code: Optional[int] = None
    execution_ref: Optional[str] = None
    outcome: Optional[str] = None
    canonical_evidence_state: Optional[str] = None
    evidence_metadata: dict[str, Any] = field(default_factory=dict)


class BaseScannerAdapter(ABC):
    """
    Abstract contract for scanner integrations (FR-SCN).
    Enforces supports/prepare/execute/parse/normalize/metadata lifecycle.
    """
    @abstractmethod
    def metadata(self) -> ScannerMetadata:
        """Return scanner identification and version metadata."""
        pass

    @abstractmethod
    def supports(self, detected_languages: list[str], detected_frameworks: list[str]) -> bool:
        """Evaluate whether this scanner applies to the target repository."""
        pass

    @abstractmethod
    def prepare(self, worktree_dir: Path) -> dict[str, Any]:
        """Pre-scan validation and argument preparation."""
        pass

    @abstractmethod
    def execute(self, worktree_dir: Path, context: dict[str, Any]) -> ScannerExecutionResult:
        """Execute scanner within sandboxed environment."""
        pass

    @abstractmethod
    def parse(self, execution_result: ScannerExecutionResult) -> list[RawFinding]:
        """Parse scanner-native output into normalized raw findings."""
        pass

    @abstractmethod
    def normalize(self, raw_findings: list[RawFinding], audit_id: str) -> list[FindingCreate]:
        """Convert raw findings into persisted FindingCreate models with parser redaction."""
        pass

    def contract(self) -> Any:
        """Return declarative AdapterContract describing capabilities, inputs, outputs, and limits."""
        from app.scanners.capabilities import AdapterContract, resolve_engine_id

        meta = self.metadata()
        t_id = str(getattr(self, "tool_name", None) or getattr(meta.name, "value", meta.name))
        cat = str(getattr(self, "category", "sast"))
        return AdapterContract(
            tool_id=t_id,
            display_name=str(getattr(self, "display_name", t_id)),
            version=str(meta.version),
            engine_id=resolve_engine_id(t_id, cat),
            category=cat,
            mode=str(getattr(self, "mode", "static")),
            tier=str(getattr(self, "tier", "STANDARD")),
            applicable_languages=tuple(meta.supported_languages or ("any",)),
            execution_backend=str(getattr(self, "execution_backend", "docker_sandbox")),
            docker_image=getattr(self, "image", None),
            binary_name=getattr(self, "binary_name", None),
            timeout_seconds=int(getattr(self, "timeout_seconds", 120)),
            network_policy="verified_egress_proxy" if getattr(self, "allow_network", False) else "none",
            credential_requirements=tuple(getattr(self, "required_env", ()) or ()),
            acceptable_exit_codes=tuple(getattr(self, "acceptable_exit_codes", (0, 1)) or (0, 1)),
            readiness_only=bool(getattr(self, "readiness_only", False)),
        )

