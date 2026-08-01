from __future__ import annotations

from pathlib import Path

from src.compromise_inference import CalibrationStatus, ControlState, SensorProfile
from src.graph_engine import ContainmentGraph
from src.triage import InMemoryCaseStore, TriageAgent, TriagePolicy, incident_from_graph
from src.triage_integrations import FixtureSignalSource


ROOT = Path(__file__).parents[1]
IDENTITY_SCENARIO = ROOT / "data" / "scenarios" / "identity_session_hijack.json"


def identity_agent() -> tuple[ContainmentGraph, TriageAgent, str]:
    graph = ContainmentGraph.from_json(IDENTITY_SCENARIO)
    incident = incident_from_graph(graph, incident_id="identity-acceptance")
    store = InMemoryCaseStore()
    store.add(incident)
    agent = TriageAgent(store)
    observations = FixtureSignalSource(
        incident.id,
        graph.metadata["triage"]["observations"],
    ).fetch()
    agent.ingest(incident.id, observations)
    return graph, agent, incident.id


def test_abused_session_does_not_attribute_attack_to_account_owner() -> None:
    graph, agent, incident_id = identity_agent()

    assessment = agent.assess(incident_id)
    employee = assessment.entity_control_beliefs["employee-alex"]
    session = assessment.entity_control_beliefs["payroll-session"]

    assert employee.control_state is ControlState.UNLIKELY
    assert employee.upper_90 is not None and employee.upper_90 < 0.20
    assert session.control_state is ControlState.LIKELY_COMPROMISED
    assert not any(
        "employee-alex" in hypothesis.target_entities
        for hypothesis in assessment.incident_hypotheses
        if hypothesis.id != "hyp-benign"
    )
    session_hypothesis = next(
        item
        for item in assessment.incident_hypotheses
        if item.target_entities == ("payroll-session",)
    )
    assert "account-owner attribution unknown" in session_hypothesis.label
    assert session_hypothesis.attribution == "unknown"
    assert graph.attack_graph().has_edge("payroll-session", "payroll-api")
    assert not graph.attack_graph().has_edge("employee-alex", "payroll-account")


def test_two_simultaneous_footholds_remain_separate_hypotheses() -> None:
    _graph, agent, incident_id = identity_agent()
    incident = agent.store.get(incident_id)
    incident.initial_alert_entities = ("payroll-session", "browser-process")
    incident.candidate_entry_entities = ("payroll-session", "browser-process")
    strong = (
        SensorProfile(
            "identity-provider",
            "session_use",
            980,
            2,
            4998,
            20,
            CalibrationStatus.SYNTHETIC_CALIBRATED,
        ),
        SensorProfile(
            "edr",
            "process_execution",
            980,
            2,
            4998,
            20,
            CalibrationStatus.SYNTHETIC_CALIBRATED,
        ),
        *tuple(
            profile
            for profile in incident.sensor_profiles
            if profile.source == "device-trust"
        ),
    )
    incident.sensor_profiles = strong

    assessment = agent.assess(incident_id)

    hypothesis_targets = {
        hypothesis.target_entities
        for hypothesis in assessment.incident_hypotheses
        if hypothesis.id.startswith("hyp-control-")
    }
    assert ("payroll-session",) in hypothesis_targets
    assert ("browser-process",) in hypothesis_targets
    assert assessment.entity_control_beliefs["payroll-session"].posterior_mean >= 0.70
    assert assessment.entity_control_beliefs["browser-process"].posterior_mean >= 0.70


def test_uncalibrated_wide_belief_prefers_information_over_disruption() -> None:
    _graph, agent, incident_id = identity_agent()
    incident = agent.store.get(incident_id)
    incident.sensor_profiles = ()

    assessment = agent.assess(incident_id)
    proposals = agent.propose(incident_id, TriagePolicy(max_actions=20))

    assert assessment.expected_loss is None
    assert assessment.entity_control_beliefs["payroll-session"].posterior_mean is None
    assert any(
        item.action_type == "step_up_authentication"
        and item.target == "payroll-session"
        for item in proposals
    )
    assert not any(item.disruptive for item in proposals)
    assert incident.simulation_only


def test_scoped_session_action_is_available_without_critical_service_shutdown() -> None:
    graph, agent, incident_id = identity_agent()
    agent.assess(incident_id)
    proposals = agent.propose(incident_id, TriagePolicy(max_actions=20))

    revocation = next(
        item
        for item in proposals
        if item.action_type == "revoke_session" and item.target == "payroll-session"
    )
    assert revocation.lower_control_bound is not None
    assert revocation.lower_control_bound >= 0.50
    assert revocation.operational_impact <= 0.20
    assert revocation.rollback and revocation.verification_query
    assert revocation.supporting_evidence
    assert all(item.required_approval == "authenticated_incident_responder" for item in proposals)

    protected = {
        node.id
        for node in graph.assets.values()
        if node.kind in {"identity_service", "database", "security_control", "logging"}
        or node.metadata.get("shared_critical_service")
    }
    assert not any(
        item.action_type == "shutdown_service" and item.target in protected
        for item in proposals
    )
    assert 1 <= len(agent.store.get(incident_id).recommended_bundle) <= 3


def test_disruptive_recommendations_require_action_linked_evidence() -> None:
    _graph, agent, incident_id = identity_agent()
    agent.assess(incident_id)
    proposals = agent.propose(incident_id, TriagePolicy(max_actions=20))

    disruptive = [item for item in proposals if item.disruptive and item.reversible]
    assert disruptive
    assert all(
        item.evidence_ids or item.supporting_evidence
        for item in disruptive
    )
