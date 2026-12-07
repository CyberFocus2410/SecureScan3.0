"""Unit tests for all 24 SecureScan Swarm agent contracts, registry, and task DAG (WO-06)."""
from __future__ import annotations

import json
import pytest

from app.authorization.permissions import Permission
from app.core.delegation import AGENT_PERMISSION_CEILING, PROHIBITED_DELEGATED_ACTIONS
from app.core.domain_enums import Severity
from app.evidence.schemas import EvidenceState
from app.swarm.contracts import (
    AGENT_CONTRACTS,
    A01MasterOrchestratorOutput,
    A19RegulatoryComplianceOutput,
    A20FinancialRiskOutput,
    A21CorrelationOutput,
    A22RemediationOutput,
    A23IndependentVerificationOutput,
    A24AssuranceReportingOutput,
    SchemaViolationError,
    validate_agent_input,
    validate_agent_output,
)
from app.swarm.gateway import AGENT_PERMISSION_MATRIX, wrap_untrusted_input
from app.swarm.llm import _deterministic_fixture_response, ModelRequest
from app.swarm.orchestrator import TaskGraph, TaskGraphError, TaskNode, build_default_swarm_dag
from app.swarm.registry import EXPECTED_AGENT_IDS, load_agent_registry

pytestmark = pytest.mark.swarm


def _sample_input(agent_id: str) -> dict:
    base = {
        "task_id": f"task-{agent_id.lower()}-1",
        "organization_id": "org-1",
        "project_id": "proj-1",
        "assessment_id": "assess-1",
        "agent_id": agent_id,
        "repo_revision": "abc1234",
        "evidence_ids": ["ev-1"],
        "untrusted_context": [wrap_untrusted_input("repo_content", "def ok(): pass", provenance_ref="abc1234").model_dump()],
    }
    if agent_id == "A18":
        base["as_of_date"] = "2026-12-07"
        base["policy_pack_version"] = "dpdp_india_v1"
    elif agent_id == "A19":
        base["frameworks"] = ["DPDP"]
        base["policy_pack_version"] = "global_frameworks_v1"
    elif agent_id == "A20":
        base["asset_criticality"] = "HIGH"
    elif agent_id == "A22":
        base["finding_id"] = "cand-a12-1"
        base["target_files"] = ["app/routes/orders.py"]
    elif agent_id == "A23":
        base["finding_id"] = "cand-a12-1"
        base["proposed_by_agent_id"] = "A22"
        base["patch_ref"] = "worktree-a22-patch-001"
    return base


def _sample_output(agent_id: str) -> dict:
    req = ModelRequest(
        agent_id=agent_id,
        task_id=f"task-{agent_id.lower()}-1",
        organization_id="org-1",
        project_id="proj-1",
        run_id="run-1",
        model_id="mock-deterministic-v1",
        system_prompt="sys",
        user_prompt="user",
        output_schema_name=AGENT_CONTRACTS[agent_id][1].__name__,
        max_tokens=4000,
    )
    return _deterministic_fixture_response(req)


def test_registry_matches_contracts_and_matrix_for_all_24_agents():
    registry = load_agent_registry()
    manifests = registry.list_all()
    assert tuple(m.id for m in manifests) == EXPECTED_AGENT_IDS
    assert set(AGENT_CONTRACTS.keys()) == set(EXPECTED_AGENT_IDS)
    assert set(AGENT_PERMISSION_MATRIX.keys()) == set(EXPECTED_AGENT_IDS)

    for m in manifests:
        in_cls, out_cls = AGENT_CONTRACTS[m.id]
        assert m.input_schema == in_cls.__name__
        assert m.output_schema == out_cls.__name__
        assert set(m.permission_profile.required_permissions).issubset(AGENT_PERMISSION_CEILING)
        assert Permission.REMEDIATION_APPROVE not in m.permission_profile.required_permissions
        assert Permission.ASSESSMENT_EXECUTE not in m.permission_profile.required_permissions
        assert not (set(m.permission_profile.allowed_tools) & PROHIBITED_DELEGATED_ACTIONS)


@pytest.mark.parametrize("agent_id", list(EXPECTED_AGENT_IDS))
def test_all_24_agent_contracts_accept_valid_and_reject_violations(agent_id: str):
    valid_in = _sample_input(agent_id)
    parsed_in = validate_agent_input(agent_id, valid_in)
    assert parsed_in.agent_id == agent_id

    valid_out = _sample_output(agent_id)
    parsed_out = validate_agent_output(agent_id, json.dumps(valid_out))
    assert parsed_out.agent_id == agent_id

    # Extra unknown field on input rejected (extra="forbid")
    bad_in = dict(valid_in, unexpected_scope_override="admin")
    with pytest.raises(SchemaViolationError):
        validate_agent_input(agent_id, bad_in)

    # Extra unknown field on output rejected (never stripped/repaired)
    bad_out = dict(valid_out, requested_tool="host_terminal")
    with pytest.raises(SchemaViolationError):
        validate_agent_output(agent_id, json.dumps(bad_out))

    # Missing required field rejected (never filled with defaults)
    missing_out = dict(valid_out)
    missing_out.pop("usage")
    with pytest.raises(SchemaViolationError):
        validate_agent_output(agent_id, missing_out)

    # Malformed JSON / markdown-wrapped JSON rejected (never silently repaired)
    for malformed in ("{not-valid-json", f"```json\n{json.dumps(valid_out)}\n```", '["not", "an", "object"]'):
        with pytest.raises(SchemaViolationError):
            validate_agent_output(agent_id, malformed)

    # Cross-agent ID spoofing rejected
    wrong_id = "A02" if agent_id != "A02" else "A01"
    spoof_out = dict(valid_out, agent_id=wrong_id)
    with pytest.raises(SchemaViolationError):
        validate_agent_output(agent_id, spoof_out)


def test_a24_rejects_findings_without_evidence_refs_and_missing_limitations():
    base = _sample_output("A24")

    # Empty evidence_refs rejected
    bad_empty_refs = json.loads(json.dumps(base))
    bad_empty_refs["findings"][0]["evidence_refs"] = []
    with pytest.raises(SchemaViolationError, match="evidence_refs"):
        validate_agent_output("A24", bad_empty_refs)

    # Blank/whitespace evidence_refs rejected
    bad_blank_refs = json.loads(json.dumps(base))
    bad_blank_refs["findings"][0]["evidence_refs"] = ["   "]
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A24", bad_blank_refs)

    # Unknown evidence state rejected
    bad_state = json.loads(json.dumps(base))
    bad_state["findings"][0]["evidence_state"] = "Assumed Safe"
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A24", bad_state)

    # Missing coverage_limitations rejected
    bad_limits = json.loads(json.dumps(base))
    bad_limits["coverage_limitations"] = []
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A24", bad_limits)

    # All 7 canonical EvidenceState values accepted when evidence_refs present
    for state in EvidenceState:
        ok = json.loads(json.dumps(base))
        ok["findings"][0]["evidence_state"] = state.value
        validated = validate_agent_output("A24", ok)
        assert isinstance(validated, A24AssuranceReportingOutput)
        assert validated.findings[0].evidence_state == state
        assert len(validated.findings[0].evidence_refs) >= 1


def test_specialized_agent_contract_invariants():
    # A01 cannot schedule unregistered agent or request policy override
    a01 = _sample_output("A01")
    a01_bad_target = json.loads(json.dumps(a01))
    a01_bad_target["planned_tasks"][0]["agent_id"] = "A99"
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A01", a01_bad_target)

    a01_bad_override = json.loads(json.dumps(a01))
    a01_bad_override["policy_override_requested"] = True
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A01", a01_bad_override)
    assert isinstance(validate_agent_output("A01", a01), A01MasterOrchestratorOutput)

    # A19 cannot claim certification or omit source citation
    a19 = _sample_output("A19")
    a19_bad_cert = json.loads(json.dumps(a19))
    a19_bad_cert["certification_claimed"] = True
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A19", a19_bad_cert)
    assert isinstance(validate_agent_output("A19", a19), A19RegulatoryComplianceOutput)

    # A20 requires assumptions for loss scenarios and forbids summing statutory maxima
    a20 = _sample_output("A20")
    a20_no_assumptions = json.loads(json.dumps(a20))
    a20_no_assumptions["assumptions"] = []
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A20", a20_no_assumptions)
    a20_summed = json.loads(json.dumps(a20))
    a20_summed["statutory_maxima_summed"] = True
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A20", a20_summed)
    assert isinstance(validate_agent_output("A20", a20), A20FinancialRiskOutput)

    # A21 inferred_graph_links cannot claim "observed"
    a21 = _sample_output("A21")
    a21_bad_edge = json.loads(json.dumps(a21))
    a21_bad_edge["inferred_graph_links"][0]["edge_label"] = "observed"
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A21", a21_bad_edge)
    assert isinstance(validate_agent_output("A21", a21), A21CorrelationOutput)

    # A22 must require human approval and never auto-apply
    a22 = _sample_output("A22")
    for field, val in (("requires_human_approval", False), ("auto_apply", True)):
        bad_a22 = json.loads(json.dumps(a22))
        bad_a22[field] = val
        with pytest.raises(SchemaViolationError):
            validate_agent_output("A22", bad_a22)
    assert isinstance(validate_agent_output("A22", a22), A22RemediationOutput)

    # A23 must be independent from patch proposer and require retest evidence for verified_fixed
    a23 = _sample_output("A23")
    a23_same = json.loads(json.dumps(a23))
    a23_same["proposed_by_agent_id"] = "A23"
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A23", a23_same)

    a23_no_retest = json.loads(json.dumps(a23))
    a23_no_retest["retest_evidence_refs"] = []
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A23", a23_no_retest)

    a23_failed_check = json.loads(json.dumps(a23))
    a23_failed_check["verification_results"][0]["passed"] = False
    with pytest.raises(SchemaViolationError):
        validate_agent_output("A23", a23_failed_check)
    assert isinstance(validate_agent_output("A23", a23), A23IndependentVerificationOutput)


def test_task_graph_validation_and_default_24_agent_dag():
    dag = build_default_swarm_dag()
    order = [n.agent_id for n in dag.topological_nodes()]
    assert len(order) == 24
    assert set(order) == set(EXPECTED_AGENT_IDS)
    assert order[0] == "A01"
    assert order[-1] == "A24"
    assert order.index("A21") < order.index("A22") < order.index("A23") < order.index("A24")

    # Cycle rejected
    with pytest.raises(TaskGraphError, match="Cycle"):
        TaskGraph([
            TaskNode("A02", "A02", ("A03",)),
            TaskNode("A03", "A03", ("A02",)),
        ])

    # Unregistered agent rejected
    with pytest.raises(TaskGraphError, match="Unregistered"):
        TaskGraph([TaskNode("A99", "A99", ())])

    # Unbounded node count (>24) rejected
    with pytest.raises(TaskGraphError, match="max bounded"):
        TaskGraph([TaskNode(f"n-{i}", "A02", ()) for i in range(25)])
