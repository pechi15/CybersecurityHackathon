from pathlib import Path

from src import ContainmentGraph
from src.datasets import discover_datasets


ROOT = Path(__file__).parents[1]


def test_all_datasets_are_discoverable_and_unique() -> None:
    datasets = discover_datasets(ROOT / "data")
    assert len(datasets) >= 4
    ids = [ContainmentGraph.from_json(path).metadata["id"] for path in datasets.values()]
    assert len(ids) == len(set(ids))


def test_default_incidents_meet_expected_path_counts() -> None:
    for path in discover_datasets(ROOT / "data").values():
        graph = ContainmentGraph.from_json(path)
        origin = graph.metadata["default_compromised"]
        expected = graph.metadata["expected_min_paths"]
        assert len(graph.incident_paths(origin)) >= expected, graph.metadata["id"]
        assert graph.containment_actions(origin), graph.metadata["id"]


def test_dataset_round_trip_preserves_graph() -> None:
    graph = ContainmentGraph.from_json(ROOT / "data" / "sample_topology.json")
    restored = ContainmentGraph.from_dict(graph.to_dict())
    assert restored.metadata == graph.metadata
    assert restored.assets == graph.assets
    assert restored.relationships == graph.relationships
