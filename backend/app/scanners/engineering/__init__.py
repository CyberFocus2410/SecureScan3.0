"""Engineering Assurance engines E01-E05 (WO-07)."""
from __future__ import annotations

from app.scanners.engineering.base import (
    BaseEngineeringAdapter,
    EngineeringAdapterContract,
    EngineeringExecutionResult,
    FailureSemantics,
    get_pinned_tool_spec,
    load_tools_lock,
)
from app.scanners.engineering.e01_code_quality import (
    EslintAdapter,
    MypyAdapter,
    RuffAdapter,
    TypeScriptCompilerAdapter,
)
from app.scanners.engineering.e02_complexity import RadonAdapter
from app.scanners.engineering.e03_build import (
    BuildDiagnosticsAdapter,
    BuildFailureClass,
    classify_build_diagnostic,
    diagnose_worktree_dependencies,
)
from app.scanners.engineering.e04_runtime import RuntimeLogAdapter
from app.scanners.engineering.e05_functional import (
    FunctionalFailureClass,
    PlaywrightFunctionalAdapter,
    PytestFunctionalAdapter,
    VitestFunctionalAdapter,
    classify_functional_failure,
)

ENGINEERING_ADAPTER_CLASSES: dict[str, type[BaseEngineeringAdapter]] = {
    "ruff": RuffAdapter,
    "mypy": MypyAdapter,
    "eslint": EslintAdapter,
    "tsc": TypeScriptCompilerAdapter,
    "radon": RadonAdapter,
    "build_diagnostics": BuildDiagnosticsAdapter,
    "runtime_log_analyzer": RuntimeLogAdapter,
    "pytest": PytestFunctionalAdapter,
    "vitest": VitestFunctionalAdapter,
    "playwright": PlaywrightFunctionalAdapter,
}


def get_engineering_adapter(tool_name: str) -> BaseEngineeringAdapter:
    """Instantiate an engineering assurance adapter by tool name."""
    key = tool_name.strip().lower()
    cls = ENGINEERING_ADAPTER_CLASSES.get(key)
    if cls is None:
        raise KeyError(f"Unknown engineering assurance adapter '{tool_name}'.")
    return cls()


__all__ = [
    "BaseEngineeringAdapter",
    "BuildDiagnosticsAdapter",
    "BuildFailureClass",
    "ENGINEERING_ADAPTER_CLASSES",
    "EngineeringAdapterContract",
    "EngineeringExecutionResult",
    "EslintAdapter",
    "FailureSemantics",
    "FunctionalFailureClass",
    "MypyAdapter",
    "PlaywrightFunctionalAdapter",
    "PytestFunctionalAdapter",
    "RadonAdapter",
    "RuffAdapter",
    "RuntimeLogAdapter",
    "TypeScriptCompilerAdapter",
    "VitestFunctionalAdapter",
    "classify_build_diagnostic",
    "classify_functional_failure",
    "diagnose_worktree_dependencies",
    "get_engineering_adapter",
    "get_pinned_tool_spec",
    "load_tools_lock",
]
