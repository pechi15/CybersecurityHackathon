from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from .core import GraphProbabilityAgent


def _parse_nodes(raw_nodes: Any) -> dict[str, float]:
    if isinstance(raw_nodes, dict):
        nodes = raw_nodes
    elif isinstance(raw_nodes, list):
        try:
            nodes = {str(node["id"]): node["importance"] for node in raw_nodes}
        except (KeyError, TypeError) as exc:
            raise ValueError("each node must contain 'id' and 'importance'") from exc
        if len(nodes) != len(raw_nodes):
            raise ValueError("node IDs must be unique")
    else:
        raise ValueError("'nodes' must be an object or a list of node objects")
    return {str(node_id): importance for node_id, importance in nodes.items()}


def transform_graph(data: Mapping[str, Any], *, temperature: float | None = None) -> dict[str, Any]:
    """Transform a JSON-friendly directed graph into probabilistic transitions."""
    if data.get("directed", True) is not True:
        raise ValueError("only directed graphs are supported; 'directed' must be true")

    nodes = _parse_nodes(data.get("nodes"))
    raw_edges = data.get("edges")
    if not isinstance(raw_edges, list):
        raise ValueError("'edges' must be a list of [source, target] pairs")
    edges: list[tuple[str, str]] = []
    for index, edge in enumerate(raw_edges):
        if not isinstance(edge, (list, tuple)) or len(edge) != 2:
            raise ValueError(f"edge {index} must be a [source, target] pair")
        edges.append((str(edge[0]), str(edge[1])))

    chosen_temperature = data.get("temperature", 1.0) if temperature is None else temperature
    transitions = GraphProbabilityAgent(
        nodes,
        edges,
        temperature=chosen_temperature,
    ).run()
    return {
        "directed": True,
        "temperature": chosen_temperature,
        "nodes": nodes,
        "transitions": [
            {
                "source": edge.source,
                "target": edge.target,
                "probability": edge.probability,
            }
            for edge in transitions
        ],
    }


def transform_graph_file(input_path: Path, output_path: Path, *, temperature: float | None = None) -> dict[str, Any]:
    try:
        data = json.loads(input_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {input_path}: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise ValueError("the graph input must be a JSON object")

    result = transform_graph(data, temperature=temperature)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result
