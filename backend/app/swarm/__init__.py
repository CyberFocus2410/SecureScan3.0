"""SecureScan 3.0 AI Swarm package (WO-06): 24 bounded, evidence-grounded agents."""
from app.swarm.contracts import (
    AGENT_CONTRACTS,
    SchemaViolationError,
    validate_agent_input,
    validate_agent_output,
)
from app.swarm.gateway import (
    AGENT_PERMISSION_MATRIX,
    ExecutionPolicyViolationError,
    QuotaExceededSwarmError,
    SwarmKillSwitchError,
    SwarmQuotaManager,
    ToolPermissionDeniedError,
    ToolPermissionGateway,
    UntrustedInputInjectionError,
    wrap_untrusted_input,
)
from app.swarm.llm import (
    ApprovedProviderPolicy,
    MockModelBackend,
    ModelBackend,
    ModelGateway,
    ModelOutputValidationError,
    OpenAICompatibleBackend,
    UnapprovedProviderError,
)
from app.swarm.orchestrator import (
    ApprovalDecisionError,
    ApprovalRequest,
    ApprovalWorkflowStore,
    SwarmOrchestrator,
    SwarmRunResult,
    TaskGraph,
    TaskNode,
)
from app.swarm.registry import (
    AgentManifest,
    AgentRegistry,
    load_agent_registry,
)

__all__ = [
    "AGENT_CONTRACTS",
    "AGENT_PERMISSION_MATRIX",
    "AgentManifest",
    "AgentRegistry",
    "ApprovalDecisionError",
    "ApprovalRequest",
    "ApprovalWorkflowStore",
    "ApprovedProviderPolicy",
    "ExecutionPolicyViolationError",
    "MockModelBackend",
    "ModelBackend",
    "ModelGateway",
    "ModelOutputValidationError",
    "OpenAICompatibleBackend",
    "QuotaExceededSwarmError",
    "SchemaViolationError",
    "SwarmKillSwitchError",
    "SwarmOrchestrator",
    "SwarmQuotaManager",
    "SwarmRunResult",
    "TaskGraph",
    "TaskNode",
    "ToolPermissionDeniedError",
    "ToolPermissionGateway",
    "UnapprovedProviderError",
    "UntrustedInputInjectionError",
    "load_agent_registry",
    "validate_agent_input",
    "validate_agent_output",
    "wrap_untrusted_input",
]
