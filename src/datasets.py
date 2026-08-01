"""Discovery and validation helpers for local incident datasets."""

from __future__ import annotations

from pathlib import Path

from .graph_engine import ContainmentGraph


def discover_datasets(data_root: str | Path) -> dict[str, Path]:
    """Return validated local scenarios keyed by their human-readable name.

    Both scenario IDs and names must be unique: the dashboard selects by name,
    while persistence and automation identify a scenario by ID.
    """
    root = Path(data_root)
    scenario_directory = root / "scenarios"
    scenario_paths = (
        sorted(scenario_directory.glob("*.json"))
        if scenario_directory.exists()
        else []
    )
    paths = [root / "sample_topology.json", *scenario_paths]
    datasets: dict[str, Path] = {}
    scenario_ids: set[str] = set()

    for path in paths:
        if not path.exists():
            continue
        graph = ContainmentGraph.from_json(path)
        scenario_id = str(graph.metadata.get("id", "")).strip()
        name = str(graph.metadata.get("name", "")).strip()
        default_detected = str(
            graph.metadata.get("default_detected")
            or graph.metadata.get("default_compromised", "")
        ).strip()
        if not scenario_id or not name or not default_detected:
            raise ValueError(f"{path} requires scenario id, name, and default_compromised")
        if scenario_id in scenario_ids:
            raise ValueError(f"Duplicate scenario id: {scenario_id}")
        if name in datasets:
            raise ValueError(f"Duplicate scenario name: {name}")
        if default_detected not in graph.assets:
            raise ValueError(f"{path} default_compromised is not a graph node")
        scenario_ids.add(scenario_id)
        datasets[name] = path

    return datasets
