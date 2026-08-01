from __future__ import annotations

import math
from dataclasses import dataclass
from numbers import Real
from typing import Hashable, Iterable, Mapping, Sequence


@dataclass(frozen=True)
class ProbabilisticEdge:
    """A directed transition whose probability is normalized at its source."""

    source: Hashable
    target: Hashable
    probability: float


def softmax_edge_probabilities(
    nodes: Mapping[Hashable, float],
    edges: Iterable[Sequence[Hashable]],
    *,
    temperature: float = 1.0,
) -> list[ProbabilisticEdge]:
    """Apply softmax to each node's outgoing connections.

    The score for ``source -> target`` is the target node's importance. Edges
    remain strictly directional and only explicitly declared edges participate.
    """
    if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
        raise ValueError("temperature must be a positive finite number")
    if not math.isfinite(temperature) or temperature <= 0:
        raise ValueError("temperature must be a positive finite number")

    for node_id, importance in nodes.items():
        if (
            isinstance(importance, bool)
            or not isinstance(importance, Real)
            or not math.isfinite(float(importance))
        ):
            raise ValueError(f"importance for node {node_id!r} must be a finite number")

    adjacency: dict[Hashable, list[Hashable]] = {node_id: [] for node_id in nodes}
    for index, edge in enumerate(edges):
        if len(edge) != 2:
            raise ValueError(f"edge {index} must contain exactly two node IDs")
        source, target = edge
        if source not in nodes:
            raise ValueError(f"edge {index} references unknown node {source!r}")
        if target not in nodes:
            raise ValueError(f"edge {index} references unknown node {target!r}")
        adjacency[source].append(target)

    result: list[ProbabilisticEdge] = []
    for source, targets in adjacency.items():
        if not targets:
            continue
        logits = [float(nodes[target]) / temperature for target in targets]
        maximum = max(logits)
        weights = [math.exp(logit - maximum) for logit in logits]
        total = math.fsum(weights)
        result.extend(
            ProbabilisticEdge(source, target, weight / total)
            for target, weight in zip(targets, weights)
        )
    return result


class GraphProbabilityAgent:
    """Reusable agent for transforming a directed importance graph."""

    def __init__(
        self,
        nodes: Mapping[Hashable, float],
        edges: Iterable[Sequence[Hashable]],
        *,
        temperature: float = 1.0,
    ) -> None:
        self.nodes = dict(nodes)
        self.edges = [tuple(edge) for edge in edges]
        self.temperature = temperature

    def run(self) -> list[ProbabilisticEdge]:
        return softmax_edge_probabilities(
            self.nodes,
            self.edges,
            temperature=self.temperature,
        )
