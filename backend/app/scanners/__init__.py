"""Scanner adapters registry."""
from app.scanners.base import BaseScannerAdapter, ScannerMetadata, RawFinding, ScannerExecutionResult
from app.scanners.cyber_adapter import CybersecurityEngineAdapter, DEFAULT_FAILURE_SEMANTICS
from app.scanners.runner import build_sandbox_docker_cmd, execute_sandboxed_command, strip_terminal_escapes
from app.scanners.gitleaks import GitleaksAdapter
from app.scanners.semgrep import SemgrepAdapter
from app.scanners.osv import OsvScannerAdapter
from app.scanners.bandit import BanditAdapter
from app.scanners.custom import CustomRulesScanner, CustomAstAdapter
from app.scanners.trufflehog import TruffleHogAdapter
from app.scanners.iac_config import IacConfigScanner
from app.scanners.iac_adapters import CheckovAdapter, HadolintAdapter
from app.scanners.supply_chain import GrypeAdapter, SyftAdapter, TrivyAdapter
from app.scanners.dast_zap import ZapAdapter
from app.scanners.domain_transport import DomainTransportAdapter
from app.scanners.authz_bola import AuthzBolaAdapter
from app.scanners.promptfoo import PromptfooAdapter
from app.scanners.database_static import DatabaseStaticScanner
from app.scanners.database_runtime import DatabaseRuntimeScanner
from app.scanners.api_security import ApiSecurityScanner
from app.scanners.ai_security import AiSecurityScanner

__all__ = [
    "BaseScannerAdapter",
    "CybersecurityEngineAdapter",
    "DEFAULT_FAILURE_SEMANTICS",
    "ScannerMetadata",
    "RawFinding",
    "ScannerExecutionResult",
    "build_sandbox_docker_cmd",
    "execute_sandboxed_command",
    "strip_terminal_escapes",
    "GitleaksAdapter",
    "SemgrepAdapter",
    "OsvScannerAdapter",
    "BanditAdapter",
    "CustomRulesScanner",
    "CustomAstAdapter",
    "TruffleHogAdapter",
    "IacConfigScanner",
    "CheckovAdapter",
    "HadolintAdapter",
    "GrypeAdapter",
    "SyftAdapter",
    "TrivyAdapter",
    "ZapAdapter",
    "DomainTransportAdapter",
    "AuthzBolaAdapter",
    "PromptfooAdapter",
    "DatabaseStaticScanner",
    "DatabaseRuntimeScanner",
    "ApiSecurityScanner",
    "AiSecurityScanner",
]
