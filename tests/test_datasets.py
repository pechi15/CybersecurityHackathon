from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from src import ContainmentGraph, ContainmentPlanner
from src.datasets import discover_datasets


ROOT = Path(__file__).parents[1]


def test_bundled_datasets_have_valid_metadata_and_round_trip() -> None:
    datasets = discover_datasets(ROOT / "data")

    assert len(datasets) >= 4
    scenario_ids: set[str] = set()
    for name, path in datasets.items():
        graph = ContainmentGraph.from_json(path)
        metadata = graph.metadata

        assert metadata["name"] == name
        assert metadata["id"]
        assert metadata["description"]
        assert metadata["default_compromised"] in graph.assets
        assert metadata["id"] not in scenario_ids
        scenario_ids.add(metadata["id"])

        serialized = graph.to_dict()
        json.dumps(serialized)
        restored = ContainmentGraph.from_dict(serialized)
        assert restored.metadata == graph.metadata
        assert restored.assets == graph.assets
        assert restored.relationships == graph.relationships


def test_every_bundled_dataset_runs_the_integrated_planner() -> None:
    for path in discover_datasets(ROOT / "data").values():
        graph = ContainmentGraph.from_json(path)
        detected = graph.metadata["default_compromised"]
        expected_paths = int(graph.metadata.get("expected_min_paths", 0))

        assert len(
            graph.incident_paths(
                detected,
                max_paths=max(expected_paths, 1),
            )
        ) >= expected_paths

        belief, plan = ContainmentPlanner(graph).analyze(
            detected,
            max_history=3,
            max_detection_delay=1,
            max_scenarios=64,
            horizon=2,
            max_actions=1,
            max_candidates=5,
        )

        assert belief.detected_node == detected
        assert sum(belief.posterior.values()) == pytest.approx(1.0)
        assert sum(belief.entry_probability.values()) == pytest.approx(1.0)
        assert sum(belief.location_probability.values()) == pytest.approx(1.0)
        assert plan.detected_node == detected
        assert plan.candidates_evaluated >= 1
        assert math.isfinite(plan.objective)
        assert 0 <= plan.containment_coverage <= 1


def test_flagship_dataset_exercises_a_complex_enterprise_topology() -> None:
    graph = ContainmentGraph.from_json(ROOT / "data" / "sample_topology.json")

    assert graph.metadata["showcase"] is True
    assert graph.metadata["name"] == "Flagship enterprise compromise"
    assert graph.metadata["default_compromised"] == "ci-orchestrator"
    assert len(graph.assets) >= 35
    assert len(graph.relationships) >= 70
    assert sum(node.crown_jewel for node in graph.assets.values()) >= 6
    assert len({node.kind for node in graph.assets.values()}) >= 12
    assert len({node.provider for node in graph.assets.values()}) >= 12
    assert len(graph.incident_paths("ci-orchestrator", max_paths=20)) >= 12


def test_ransomware_session_knowledge_targets_a_session_entity() -> None:
    graph = ContainmentGraph.from_json(
        ROOT / "data" / "scenarios" / "ransomware_branch_office.json"
    )
    session_item = next(
        item
        for item in graph.metadata["triage"]["knowledge_items"]
        if item["kind"] == "session"
    )

    assert session_item["subject"] == "finance-vpn-session"
    assert graph.assets[session_item["subject"]].resolved_entity_type == "session"


@pytest.mark.parametrize(
    ("duplicate_id", "duplicate_name", "message"),
    [
        ("shared-id", "Second scenario", "Duplicate scenario id"),
        ("second-id", "Shared scenario", "Duplicate scenario name"),
    ],
)
def test_dataset_discovery_rejects_duplicate_ids_and_names(
    tmp_path: Path,
    duplicate_id: str,
    duplicate_name: str,
    message: str,
) -> None:
    data_root = tmp_path / "data"
    scenarios = data_root / "scenarios"
    scenarios.mkdir(parents=True)

    first_id = "shared-id"
    first_name = "Shared scenario"
    _write_dataset(
        data_root / "sample_topology.json",
        scenario_id=first_id,
        name=first_name,
    )
    _write_dataset(
        scenarios / "duplicate.json",
        scenario_id=duplicate_id,
        name=duplicate_name,
    )

    with pytest.raises(ValueError, match=message):
        discover_datasets(data_root)


def _write_dataset(path: Path, *, scenario_id: str, name: str) -> None:
    payload = {
        "scenario": {
            "id": scenario_id,
            "name": name,
            "description": "Dataset discovery fixture",
            "default_compromised": "a",
        },
        "nodes": [
            {
                "id": "a",
                "name": "A",
                "kind": "device",
                "business_function": "Test",
                "business_criticality": 1,
                "data_sensitivity": 1,
                "availability_requirement": 1,
                "irreplaceability": 1,
                "privilege_level": 1,
            }
        ],
        "edges": [],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
