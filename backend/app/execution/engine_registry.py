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
    adapters: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()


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
                adapters=tuple(str(a) for a in (meta.get("adapters") or [])),
                limitations=tuple(str(lim) for lim in (meta.get("limitations") or [])),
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
            adapters=entry.adapters,
            limitations=entry.limitations,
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

    def summarize_runtime_capabilities(self, catalog: dict[str, object] | None = None) -> dict[str, dict[str, object]]:
        """Derive per-engine runtime tool capability counts from the authoritative tool catalog."""
        if catalog is None:
            from app.scanners.tool_catalog import catalog_status

            catalog = catalog_status()
        tools = catalog.get("tools", []) if isinstance(catalog, dict) else []
        by_engine: dict[str, dict[str, object]] = {
            e.engine_id: {
                "registered": 0,
                "operational": 0,
                "verified": 0,
                "blocked": 0,
                "credentials_required": 0,
                "configuration_required": 0,
                "readiness_only": 0,
                "installed": 0,
                "tools": [],
            }
            for e in self.list_all()
        }
        for item in tools:
            if not isinstance(item, dict):
                continue
            eid = str(item.get("engine_id") or "")
            if eid not in by_engine:
                continue
            bucket = by_engine[eid]
            bucket["registered"] = int(bucket["registered"]) + 1
            bucket["tools"].append(str(item.get("id") or ""))
            cap = str(item.get("capability_state") or "")
            if cap == "VERIFIED":
                bucket["verified"] = int(bucket["verified"]) + 1
                bucket["operational"] = int(bucket["operational"]) + 1
            elif cap == "OPERATIONAL":
                bucket["operational"] = int(bucket["operational"]) + 1
            elif cap == "BLOCKED":
                bucket["blocked"] = int(bucket["blocked"]) + 1
            elif cap == "CREDENTIALS_REQUIRED":
                bucket["credentials_required"] = int(bucket["credentials_required"]) + 1
            elif cap == "CONFIGURATION_REQUIRED":
                bucket["configuration_required"] = int(bucket["configuration_required"]) + 1
            elif cap == "READINESS_ONLY":
                bucket["readiness_only"] = int(bucket["readiness_only"]) + 1
            elif cap == "INSTALLED":
                bucket["installed"] = int(bucket["installed"]) + 1
        return by_engine
