"""Per-engine capability registry enforcing WO-03 activation gates."""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import json
from pathlib import Path
from typing import Dict


class EngineState(StrEnum):
    UNAVAILABLE = "unavailable"
    FIXTURE_ONLY = "fixture_only"
    VERIFIED = "verified"
    ACTIVE = "active"


class EngineNotActiveError(RuntimeError):
    """Raised when an engine is invoked while not in ACTIVE state."""


@dataclass(frozen=True)
class EngineEntry:
    engine_id: str
    name: str
    state: EngineState
    category: str


_DEFAULT_REGISTRY_PATH = Path(__file__).resolve().parents[3] / "engine-registry" / "registry.json"


class EngineRegistry:
    """Authoritative capability registry; the ONLY way an engine becomes runnable."""

    def __init__(self, registry_path: Path | None = None) -> None:
        self.path = registry_path or _DEFAULT_REGISTRY_PATH
        self._entries: Dict[str, EngineEntry] = {}
        self.reload()

    def reload(self) -> None:
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        engines = raw.get("engines", {})
        self._entries = {
            eid: EngineEntry(
                engine_id=eid,
                name=str(meta["name"]),
                state=EngineState(meta["state"]),
                category=str(meta["category"]),
            )
            for eid, meta in engines.items()
        }

    def get(self, engine_id: str) -> EngineEntry:
        if engine_id not in self._entries:
            raise EngineNotActiveError(f"Unknown engine '{engine_id}' is not registered.")
        return self._entries[engine_id]

    def set_state(self, engine_id: str, state: EngineState) -> EngineEntry:
        entry = self.get(engine_id)
        updated = EngineEntry(
            engine_id=entry.engine_id,
            name=entry.name,
            state=EngineState(state),
            category=entry.category,
        )
        self._entries[engine_id] = updated
        return updated

    def is_runnable(self, engine_id: str) -> bool:
        entry = self._entries.get(engine_id)
        return entry is not None and entry.state == EngineState.ACTIVE

    def require_active(self, engine_id: str) -> EngineEntry:
        entry = self.get(engine_id)
        if entry.state != EngineState.ACTIVE:
            raise EngineNotActiveError(
                f"Engine '{engine_id}' ({entry.name}) is '{entry.state.value}', not 'active'."
            )
        return entry

    def list_all(self) -> list[EngineEntry]:
        return [self._entries[k] for k in sorted(self._entries)]
