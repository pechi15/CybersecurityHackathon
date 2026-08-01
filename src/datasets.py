"""Discovery and validation helpers for local incident datasets."""

from __future__ import annotations

from pathlib import Path

from .graph_engine import ContainmentGraph


def discover_datasets(data_root: str | Path) -> dict[str, Path]:
    root = Path(data_root)
    paths = [root / "sample_topology.json", *sorted((root / "scenarios").glob("*.json"))]
    datasets: dict[str, Path] = {}
    scenario_ids: set[str] = set()
    for path in paths:
        if not path.exists():
            continue
        graph = ContainmentGraph.from_json(path)
        scenario_id = graph.metadata.get("id")
        name = graph.metadata.get("name")
        default_compromised = graph.metadata.get("default_compromised")
        if not scenario_id or not name or not default_compromised:
            raise ValueError(f"{path} requires scenario id, name, and default_compromised")
        if scenario_id in scenario_ids:
            raise ValueError(f"Duplicate scenario id: {scenario_id}")
        if default_compromised not in graph.assets:
            raise ValueError(f"{path} default_compromised is not a graph node")
        scenario_ids.add(scenario_id)
        datasets[name] = path
    return datasets
