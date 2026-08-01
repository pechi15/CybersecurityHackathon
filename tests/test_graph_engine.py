import json
from pathlib import Path

import pytest

from src import ContainmentGraph


ROOT = Path(__file__).parents[1]


@pytest.fixture(scope="module")
def engine() -> ContainmentGraph:
    return ContainmentGraph.from_json(
        ROOT / "data" / "scenarios" / "supply_chain_compromise.json"
    )


def test_scores_are_normalized(engine: ContainmentGraph) -> None:
    assert all(0 <= value <= 100 for value in engine.importance_scores().values())
    assert all(0 <= value <= 1 for value in engine.likelihood_scores().values())
    assert all(0 <= value <= 100 for value in engine.risk_scores().values())


def test_supply_chain_scenario_reaches_crown_jewels(engine: ContainmentGraph) -> None:
    paths = engine.incident_paths("oss-package")
    assert paths
    assert all(engine.assets[path[-1]].crown_jewel for path in paths)
    assert any(path[-1] == "customer-db" for path in paths)


def test_recommendations_only_use_blockable_edges(engine: ContainmentGraph) -> None:
    actions = engine.containment_actions("oss-package")
    assert actions
    attack_graph = engine.attack_graph()
    for action in actions:
        relationship = attack_graph[action["source"]][action["target"]]["relationship"]
        assert relationship.blockable
        assert action["coverage_percent"] > 0


def test_zero_containment_limit_returns_without_planning(
    engine: ContainmentGraph,
) -> None:
    assert engine.containment_actions("oss-package", limit=0) == []


def test_unknown_edge_endpoint_is_rejected() -> None:
    payload = json.loads(
        (
            ROOT / "data" / "scenarios" / "supply_chain_compromise.json"
        ).read_text(encoding="utf-8")
    )
    payload["edges"].append({"source": "missing", "target": "internet", "relationship": "trusts"})
    with pytest.raises(ValueError, match="Unknown endpoint"):
        ContainmentGraph.from_dict(payload)


def test_duplicate_node_ids_are_rejected_instead_of_silently_overwritten() -> None:
    payload = json.loads(
        (ROOT / "data" / "scenarios" / "supply_chain_compromise.json").read_text(
            encoding="utf-8"
        )
    )
    payload["nodes"].append(dict(payload["nodes"][0]))

    with pytest.raises(ValueError, match="Duplicate node ID"):
        ContainmentGraph.from_dict(payload)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("attack_probability", float("nan"), "attack_probability"),
        ("disruption_cost", float("inf"), "disruption_cost"),
        ("blockable", "false", "blockable"),
    ],
)
def test_invalid_relationship_values_are_rejected_before_planning(
    field: str,
    value: object,
    message: str,
) -> None:
    payload = json.loads(
        (ROOT / "data" / "scenarios" / "supply_chain_compromise.json").read_text(
            encoding="utf-8"
        )
    )
    payload["edges"][0][field] = value

    with pytest.raises(ValueError, match=message):
        ContainmentGraph.from_dict(payload)
