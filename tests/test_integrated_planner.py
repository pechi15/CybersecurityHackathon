from pathlib import Path

import pytest

from src import ContainmentGraph, ContainmentPlanner


ROOT = Path(__file__).parents[1]


@pytest.fixture(scope="module")
def planner() -> ContainmentPlanner:
    graph = ContainmentGraph.from_json(ROOT / "data" / "sample_topology.json")
    return ContainmentPlanner(graph)


def test_choice_success_and_transition_probabilities_stay_separate(
    planner: ContainmentPlanner,
) -> None:
    transitions = planner.full_information_transitions()
    choice_totals: dict[str, float] = {}
    transition_totals: dict[str, float] = {}
    for transition in transitions.values():
        choice_totals[transition.source] = (
            choice_totals.get(transition.source, 0.0) + transition.choice_probability
        )
        transition_totals[transition.source] = (
            transition_totals.get(transition.source, 0.0)
            + transition.transition_probability
        )
        assert transition.transition_probability == pytest.approx(
            transition.choice_probability * transition.success_probability
        )
    assert all(total == pytest.approx(1.0) for total in choice_totals.values())
    assert all(0 <= total <= 1 for total in transition_totals.values())
    assert transitions[("dev-workstation", "source-control")].success_probability == 0.72


def test_cut_edges_are_removed_before_attacker_softmax(
    planner: ContainmentPlanner,
) -> None:
    visited = frozenset({"dev-workstation"})
    before = planner.attacker_choices("dev-workstation", visited)
    after = planner.attacker_choices(
        "dev-workstation",
        visited,
        cut_edges=frozenset({("dev-workstation", "source-control")}),
    )
    assert before == {
        "source-control": pytest.approx(0.5),
        "vpn-gateway": pytest.approx(0.5),
    }
    assert after == {"vpn-gateway": 1.0}


def test_alert_can_have_earlier_entry_and_delayed_current_location(
    planner: ContainmentPlanner,
) -> None:
    belief = planner.infer_incident(
        "source-control",
        max_history=4,
        max_detection_delay=1,
    )
    assert belief.entry_probability["dev-workstation"] > 0
    assert belief.entry_probability["source-control"] > 0
    assert belief.location_probability["ci-runner"] > 0
    assert belief.compromise_probability["dev-workstation"] > 0
    assert sum(belief.posterior.values()) == pytest.approx(1.0)


def test_planner_selects_a_joint_plan_that_reduces_expected_loss(
    planner: ContainmentPlanner,
) -> None:
    belief = planner.infer_incident("source-control")
    plan = planner.plan(
        belief,
        operational_weight=0.5,
        max_actions=3,
        max_candidates=10,
    )
    assert plan.actions
    assert plan.expected_loss_after < plan.expected_loss_before
    assert plan.risk_reduction > 0
    assert plan.candidates_evaluated > 1
    assert "exact among plans" in plan.optimality_scope
    for source, target in plan.cut_edges:
        relationship = planner.engine.attack_graph()[source][target]["relationship"]
        assert relationship.blockable


def test_high_operational_weight_can_prefer_no_action(
    planner: ContainmentPlanner,
) -> None:
    belief = planner.infer_incident("source-control")
    plan = planner.plan(
        belief,
        operational_weight=100,
        max_actions=3,
        max_candidates=10,
    )
    assert plan.actions == ()
    assert plan.operational_impact == 0


def test_float_importance_scores_flow_through_shared_softmax(
    planner: ContainmentPlanner,
) -> None:
    transitions = planner.full_information_transitions(temperature=0.4)
    assert transitions
    assert all(0 <= value.choice_probability <= 1 for value in transitions.values())

