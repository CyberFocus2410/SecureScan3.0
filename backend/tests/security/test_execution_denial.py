"""WO-03 Security Tests: Execution capability denial (default-deny until active)."""
from __future__ import annotations

from pathlib import Path
import pytest

from fastapi import HTTPException

from app.core.assessment_execution import execution_capabilities, require_static_execution
from app.execution.engine_registry import EngineNotActiveError, EngineRegistry, EngineState
from app.execution.runner import IsolatedExecutionRunner


pytestmark = pytest.mark.execution_denial


def test_default_engine_registry_has_zero_active_engines() -> None:
    reg = EngineRegistry()
    entries = reg.list_all()
    assert len(entries) == 24
    assert all(e.state != EngineState.ACTIVE for e in entries)


@pytest.mark.parametrize("state", [EngineState.UNAVAILABLE, EngineState.FIXTURE_ONLY, EngineState.VERIFIED])
def test_non_active_engines_are_denied_by_registry_and_runner(tmp_path: Path, state: EngineState) -> None:
    reg = EngineRegistry()
    reg.set_state("E01", state)

    assert not reg.is_runnable("E01")
    with pytest.raises(EngineNotActiveError):
        reg.require_active("E01")

    src = tmp_path / "src"
    src.mkdir()
    runner = IsolatedExecutionRunner(work_root=tmp_path / "work", registry=reg)
    with pytest.raises(EngineNotActiveError):
        runner.run_isolated(
            tenant_id="org-1",
            engine_id="E01",
            source_dir=src,
            command_args=["python", "--version"],
            idempotency_key=f"deny-{state.value}",
        )


def test_unknown_engine_id_is_denied(tmp_path: Path) -> None:
    reg = EngineRegistry()
    with pytest.raises(EngineNotActiveError):
        reg.require_active("E999")


def test_assessment_execution_capabilities_default_unavailable() -> None:
    caps = execution_capabilities()
    assert caps["static"] == "UNAVAILABLE"
    assert caps["dynamic"] == "UNAVAILABLE"
    assert caps["runtime_database"] == "UNAVAILABLE"
    with pytest.raises(HTTPException) as exc_info:
        require_static_execution()
    assert exc_info.value.status_code == 503
