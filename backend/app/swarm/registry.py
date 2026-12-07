"""Agent registry loader and invariant verifier for agent-registry/agents.json (WO-06)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.authorization.permissions import Permission
from app.core.delegation import (
    AGENT_PERMISSION_CEILING,
    MAX_DELEGATION_TTL_SECONDS,
    PROHIBITED_DELEGATED_ACTIONS,
)

EXPECTED_AGENT_IDS: tuple[str, ...] = tuple(f"A{i:02d}" for i in range(1, 25))
DEFAULT_AGENT_REGISTRY_PATH = Path(__file__).resolve().parents[3] / "agent-registry" / "agents.json"


class AgentPermissionProfile(BaseModel):
    """Least-privilege permission, tool, scope, and TTL profile for a single agent."""

    model_config = ConfigDict(extra="forbid")

    required_permissions: list[Permission] = Field(..., min_length=1)
    allowed_tools: list[str] = Field(..., min_length=1)
    allowed_read_scopes: list[str] = Field(..., min_length=1)
    allowed_write_scopes: list[str] = Field(..., min_length=1)
    max_delegation_ttl_seconds: int = Field(..., ge=1, le=MAX_DELEGATION_TTL_SECONDS)
    requires_execution_broker: bool = False
    engine_dependencies: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _enforce_ceiling_and_prohibitions(self) -> "AgentPermissionProfile":
        for perm in self.required_permissions:
            if perm not in AGENT_PERMISSION_CEILING:
                raise ValueError(f"Permission '{perm.value}' exceeds AGENT_RESTRICTED ceiling.")
        for item in (*self.allowed_tools, *self.allowed_read_scopes, *self.allowed_write_scopes):
            if item in PROHIBITED_DELEGATED_ACTIONS:
                raise ValueError(f"Prohibited action '{item}' cannot appear in agent profile.")
        return self


class AgentQuotaProfile(BaseModel):
    """Per-task execution and token budget defaults for an agent."""

    model_config = ConfigDict(extra="forbid")

    max_steps: int = Field(..., ge=1, le=25)
    max_tokens: int = Field(..., ge=100, le=32000)
    max_tool_calls: int = Field(..., ge=1, le=50)
    timeout_seconds: int = Field(..., ge=5, le=600)
    max_retries: int = Field(..., ge=0, le=3)
    retrieval_budget_items: int = Field(..., ge=1, le=200)


class AgentManifest(BaseModel):
    """Canonical manifest entry for one agent in the 24-agent swarm."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., pattern=r"^A(?:0[1-9]|1[0-9]|2[0-4])$")
    name: str = Field(..., min_length=1)
    group: Literal[
        "planning",
        "engineering",
        "cybersecurity",
        "compliance_business",
        "correlation_assurance",
    ]
    responsibility: str = Field(..., min_length=1)
    version: str = Field(..., min_length=1)
    input_schema: str = Field(..., min_length=1)
    output_schema: str = Field(..., min_length=1)
    model_class: Literal["reasoning", "coding", "classifier"]
    dependencies: list[str] = Field(default_factory=list)
    permission_profile: AgentPermissionProfile
    default_quotas: AgentQuotaProfile


class AgentRegistryDocument(BaseModel):
    """Top-level schema for agent-registry/agents.json."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(..., min_length=1)
    ceiling_role: Literal["agent_restricted"]
    global_prohibited_actions: list[str] = Field(..., min_length=1)
    agents: list[AgentManifest] = Field(..., min_length=24, max_length=24)

    @model_validator(mode="after")
    def _validate_complete_24(self) -> "AgentRegistryDocument":
        ids = [a.id for a in self.agents]
        if tuple(ids) != EXPECTED_AGENT_IDS:
            raise ValueError(f"Registry must define exact ordered agents {EXPECTED_AGENT_IDS}, got {ids}")
        if not PROHIBITED_DELEGATED_ACTIONS.issubset(set(self.global_prohibited_actions)):
            missing = sorted(PROHIBITED_DELEGATED_ACTIONS - set(self.global_prohibited_actions))
            raise ValueError(f"Registry missing required global_prohibited_actions: {missing}")
        return self


class AgentRegistry:
    """In-memory validated index over agent-registry/agents.json."""

    def __init__(self, document: AgentRegistryDocument, path: Path) -> None:
        self.document = document
        self.path = path
        self._by_id: dict[str, AgentManifest] = {a.id: a for a in document.agents}

    def get(self, agent_id: str) -> AgentManifest:
        if agent_id not in self._by_id:
            raise KeyError(f"Unknown agent ID '{agent_id}'.")
        return self._by_id[agent_id]

    def list_all(self) -> list[AgentManifest]:
        return [self._by_id[aid] for aid in EXPECTED_AGENT_IDS]

    def is_registered(self, agent_id: str) -> bool:
        return agent_id in self._by_id


def load_agent_registry(registry_path: Path | None = None) -> AgentRegistry:
    """Load and strictly validate agent-registry/agents.json."""
    path = registry_path or DEFAULT_AGENT_REGISTRY_PATH
    raw = json.loads(path.read_text(encoding="utf-8"))
    doc = AgentRegistryDocument.model_validate(raw)
    return AgentRegistry(doc, path)
