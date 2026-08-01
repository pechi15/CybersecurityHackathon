from __future__ import annotations

from dataclasses import replace

import pytest

from graph_agent.containment_game import HiddenIntrusionState
from src import ContainmentGraph, ContainmentPlanner, IncidentBelief
from src import containment_planner as planner_module


def _node(node_id: str, *, importance: float = 1, crown_jewel: bool = False) -> dict:
    return {
        "id": node_id,
        "name": node_id,
        "kind": "database" if crown_jewel else "device",
        "business_function": "test",
        "business_criticality": importance,
        "data_sensitivity": importance,
        "availability_requirement": importance,
        "irreplaceability": importance,
        "privilege_level": importance,
        "crown_jewel": crown_jewel,
    }


def _edge(
    source: str,
    target: str,
    *,
    relationship: str = "can_connect_to",
    probability: float = 1.0,
) -> dict:
    return {
        "source": source,
        "target": target,
        "relationship": relationship,
        "attack_probability": probability,
        "blockable": True,
        "disruption_cost": 1,
    }


def _persistent_foothold_fixture() -> tuple[
    ContainmentGraph,
    IncidentBelief,
]:
    graph = ContainmentGraph.from_dict(
        {
            "nodes": [
                _node("A"),
                _node("D"),
                _node("B", importance=5, crown_jewel=True),
            ],
            "edges": [_edge("A", "D"), _edge("A", "B")],
        }
    )
    state = HiddenIntrusionState(
        entry_node="A",
        entry_time=-1,
        current_node="D",
        compromised_nodes=frozenset({"A", "D"}),
    )
    belief = IncidentBelief(
        detected_node="D",
        posterior={state: 1.0},
        entry_probability={"A": 1.0, "D": 0.0, "B": 0.0},
        location_probability={"A": 0.0, "D": 1.0, "B": 0.0},
        compromise_probability={"A": 1.0, "D": 1.0, "B": 0.0},
    )
    return graph, belief


def test_persistent_foothold_contributes_future_risk_after_attacker_moves() -> None:
    graph, belief = _persistent_foothold_fixture()
    planner = ContainmentPlanner(graph)

    sunk_loss = planner.expected_attacker_value(belief, horizon=0)
    future_loss = planner.expected_attacker_value(belief, horizon=1)
    current_only_quarantine = planner.expected_attacker_value(
        belief,
        quarantined_nodes=frozenset({"D"}),
        horizon=1,
    )

    assert future_loss > sunk_loss
    assert current_only_quarantine > sunk_loss
    assert planner._containment_coverage(belief, frozenset(), frozenset()) == 0
    assert planner._containment_coverage(
        belief,
        frozenset({"D"}),
        frozenset(),
    ) == 0
    assert planner._containment_coverage(
        belief,
        frozenset(),
        frozenset({("A", "B")}),
    ) == pytest.approx(1.0)
    assert planner.expected_attacker_value(
        belief,
        cut_edges=frozenset({("A", "B")}),
        horizon=4,
    ) == pytest.approx(sunk_loss)


def test_external_belief_weights_are_validated_and_normalized() -> None:
    graph, belief = _persistent_foothold_fixture()
    planner = ContainmentPlanner(graph)
    state = next(iter(belief.posterior))
    scaled = replace(belief, posterior={state: 7.5})

    assert scaled.normalized_posterior() == {state: 1.0}
    assert scaled.scenario_rows()[0]["probability"] == 1.0
    assert planner.expected_attacker_value(scaled, horizon=2) == pytest.approx(
        planner.expected_attacker_value(belief, horizon=2)
    )
    assert planner._containment_coverage(
        scaled,
        frozenset(),
        frozenset({("A", "B")}),
    ) == pytest.approx(1.0)

    for invalid in ({state: 0.0}, {state: -0.1}, {state: float("nan")}):
        with pytest.raises(ValueError, match="posterior"):
            replace(belief, posterior=invalid).normalized_posterior()


def test_opaque_destinations_do_not_leak_true_target_importance() -> None:
    graph = ContainmentGraph.from_dict(
        {
            "nodes": [
                _node("A"),
                _node("low", importance=1),
                _node("high", importance=5, crown_jewel=True),
            ],
            "edges": [_edge("A", "low"), _edge("A", "high")],
        }
    )
    planner = ContainmentPlanner(graph)

    hidden_policy = planner.attacker_choices("A", frozenset({"A"}))
    full_information = planner.full_information_transitions()

    assert hidden_policy == {"high": pytest.approx(0.5), "low": pytest.approx(0.5)}
    assert (
        full_information[("A", "high")].choice_probability
        > full_information[("A", "low")].choice_probability
    )


def test_persistent_foothold_edges_are_containment_candidates() -> None:
    graph, belief = _persistent_foothold_fixture()
    planner = ContainmentPlanner(graph)

    candidates = planner._candidate_actions(
        belief,
        horizon=1,
        temperature=0.25,
        max_candidates=5,
        allow_node_quarantine=False,
    )

    assert "edge:A->B" in {candidate.key for candidate in candidates}


def test_planner_snapshots_expensive_graph_derivations(monkeypatch: pytest.MonkeyPatch) -> None:
    graph, belief = _persistent_foothold_fixture()
    calls = {"attack_graph": 0, "importance_scores": 0}
    original_attack_graph = graph.attack_graph
    original_importance_scores = graph.importance_scores

    def counted_attack_graph(*args, **kwargs):
        calls["attack_graph"] += 1
        return original_attack_graph(*args, **kwargs)

    def counted_importance_scores(*args, **kwargs):
        calls["importance_scores"] += 1
        return original_importance_scores(*args, **kwargs)

    monkeypatch.setattr(graph, "attack_graph", counted_attack_graph)
    monkeypatch.setattr(graph, "importance_scores", counted_importance_scores)
    planner = ContainmentPlanner(graph)

    planner.full_information_transitions()
    planner.full_information_transitions()
    planner.attacker_choices("A", frozenset({"A", "D"}))
    planner.expected_attacker_value(belief, horizon=2)
    planner.plan(
        belief,
        horizon=2,
        max_actions=1,
        max_candidates=3,
    )

    assert calls == {"attack_graph": 1, "importance_scores": 1}


def test_transition_identity_excludes_parallel_operational_relationship() -> None:
    graph = ContainmentGraph.from_dict(
        {
            "nodes": [_node("A"), _node("B", importance=5)],
            "edges": [
                _edge("A", "B", relationship="can_connect_to", probability=0.8),
                _edge("A", "B", relationship="depends_on", probability=0.0),
            ],
        }
    )
    planner = ContainmentPlanner(graph)
    attack_relationship, operational_relationship = graph.relationships

    transition = planner.transition_for_relationship(attack_relationship)

    assert transition is not None
    assert transition.relationship == "can_connect_to"
    assert planner.transition_for_relationship(operational_relationship) is None


def test_incident_prefix_generation_obeys_global_scenario_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph = ContainmentGraph.from_dict(
        {
            "nodes": [_node("D"), *[_node(f"E{index}") for index in range(10)]],
            "edges": [_edge(f"E{index}", "D") for index in range(10)],
        }
    )
    original = planner_module.nx.all_simple_paths
    yielded = 0

    def counted_paths(*args, **kwargs):
        nonlocal yielded
        for path in original(*args, **kwargs):
            yielded += 1
            yield path

    monkeypatch.setattr(planner_module.nx, "all_simple_paths", counted_paths)

    belief = ContainmentPlanner(graph).infer_incident(
        "D",
        max_history=1,
        max_detection_delay=0,
        max_scenarios=3,
    )

    assert yielded == 2
    assert len(belief.posterior) <= 3
