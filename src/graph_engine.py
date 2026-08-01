"""Graph loading, importance scoring, attack paths, and containment ranking."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Iterable

import networkx as nx

from .models import AssetNode, Relationship


IMPORTANCE_WEIGHTS = {
    "business_criticality": 0.30,
    "data_sensitivity": 0.20,
    "availability_requirement": 0.15,
    "dependency_influence": 0.15,
    "irreplaceability": 0.10,
    "privilege_level": 0.10,
}

ATTACK_RELATIONSHIPS = {
    "administers",
    "authenticates_to",
    "can_connect_to",
    "controls",
    "replicates_to",
    "supplies_code_to",
    "triggers",
    "trusts",
}


class ContainmentGraph:
    """A typed infrastructure graph with explainable scoring."""

    def __init__(
        self,
        nodes: Iterable[AssetNode],
        edges: Iterable[Relationship],
        metadata: dict[str, Any] | None = None,
    ):
        self.assets = {node.id: node for node in nodes}
        self.relationships = list(edges)
        self.metadata = dict(metadata or {})
        # The same pair can have several meanings (for example, both a
        # database connection and an operational dependency).
        self.graph = nx.MultiDiGraph()

        for node in self.assets.values():
            self.graph.add_node(node.id, asset=node)
        for edge in self.relationships:
            if edge.source not in self.assets or edge.target not in self.assets:
                raise ValueError(f"Unknown endpoint in edge {edge.source} -> {edge.target}")
            self.graph.add_edge(edge.source, edge.target, relationship=edge)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ContainmentGraph":
        return cls(
            (AssetNode.from_dict(item) for item in payload["nodes"]),
            (Relationship.from_dict(item) for item in payload["edges"]),
            metadata=payload.get("scenario"),
        )

    @classmethod
    def from_json(cls, path: str | Path) -> "ContainmentGraph":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.metadata,
            "nodes": [asdict(node) for node in self.assets.values()],
            "edges": [asdict(edge) for edge in self.relationships],
        }

    def dependency_influence(self) -> dict[str, float]:
        """Return a 0-5 structural influence score.

        Edges such as service -> database mean the service depends on the database.
        PageRank therefore rewards shared downstream dependencies, while betweenness
        captures nodes that join otherwise separate business functions.
        """
        if not self.assets:
            return {}
        structural_graph = nx.DiGraph(self.graph)
        pagerank = self._pagerank(structural_graph)
        betweenness = nx.betweenness_centrality(structural_graph)

        def normalize(values: dict[str, float]) -> dict[str, float]:
            largest = max(values.values(), default=0)
            if largest == 0:
                return {key: 0.0 for key in values}
            return {key: value / largest for key, value in values.items()}

        normalized_page = normalize(pagerank)
        normalized_between = normalize(betweenness)
        return {
            node_id: 5 * (0.6 * normalized_page[node_id] + 0.4 * normalized_between[node_id])
            for node_id in self.assets
        }

    @staticmethod
    def _pagerank(graph: nx.DiGraph, alpha: float = 0.85) -> dict[str, float]:
        """Small dependency-free PageRank implementation for the hackathon MVP."""
        node_ids = list(graph.nodes)
        if not node_ids:
            return {}
        count = len(node_ids)
        scores = {node_id: 1 / count for node_id in node_ids}
        out_degree = dict(graph.out_degree())

        for _ in range(100):
            dangling_share = alpha * sum(
                scores[node_id] for node_id in node_ids if out_degree[node_id] == 0
            ) / count
            updated = {
                node_id: (1 - alpha) / count + dangling_share for node_id in node_ids
            }
            for source, target in graph.edges:
                updated[target] += alpha * scores[source] / out_degree[source]
            error = sum(abs(updated[node_id] - scores[node_id]) for node_id in node_ids)
            scores = updated
            if error < count * 1e-8:
                break
        return scores

    def importance_scores(self) -> dict[str, float]:
        influence = self.dependency_influence()
        result: dict[str, float] = {}
        for node_id, node in self.assets.items():
            factors = {
                "business_criticality": node.business_criticality,
                "data_sensitivity": node.data_sensitivity,
                "availability_requirement": node.availability_requirement,
                "dependency_influence": influence[node_id],
                "irreplaceability": node.irreplaceability,
                "privilege_level": node.privilege_level,
            }
            weighted_zero_to_five = sum(
                factors[name] * weight for name, weight in IMPORTANCE_WEIGHTS.items()
            )
            result[node_id] = round(weighted_zero_to_five * 20, 1)
        return result

    def attack_graph(self, minimum_probability: float = 0.05) -> nx.DiGraph:
        graph = nx.DiGraph()
        graph.add_nodes_from(self.graph.nodes)
        for edge in self.relationships:
            if (
                edge.relationship in ATTACK_RELATIONSHIPS
                and edge.attack_probability >= minimum_probability
            ):
                existing = graph.get_edge_data(edge.source, edge.target)
                if (
                    existing is None
                    or edge.attack_probability > existing["relationship"].attack_probability
                ):
                    graph.add_edge(edge.source, edge.target, relationship=edge)
        return graph

    def reachable_from_external(self) -> set[str]:
        graph = self.attack_graph()
        external = [node.id for node in self.assets.values() if node.kind == "external"]
        reachable = set(external)
        for source in external:
            reachable.update(nx.descendants(graph, source))
        return reachable

    def likelihood_scores(self) -> dict[str, float]:
        externally_reachable = self.reachable_from_external()
        return {
            node_id: round(
                min(
                    1.0,
                    0.40 * (node.vulnerability_score / 10)
                    + 0.25 * (node.exposure / 5)
                    + 0.25 * node.compromise_confidence
                    + 0.10 * (node_id in externally_reachable),
                ),
                3,
            )
            for node_id, node in self.assets.items()
        }

    def risk_scores(self) -> dict[str, float]:
        importance = self.importance_scores()
        likelihood = self.likelihood_scores()
        return {
            node_id: round(importance[node_id] * likelihood[node_id], 1)
            for node_id in self.assets
        }

    def incident_paths(self, compromised_id: str, cutoff: int = 8) -> list[list[str]]:
        if compromised_id not in self.assets:
            raise KeyError(f"Unknown compromised node: {compromised_id}")
        graph = self.attack_graph()
        paths: list[list[str]] = []
        for target in (node.id for node in self.assets.values() if node.crown_jewel):
            if target == compromised_id:
                paths.append([target])
                continue
            paths.extend(nx.all_simple_paths(graph, compromised_id, target, cutoff=cutoff))
        return sorted(paths, key=lambda path: (len(path), path))

    def cyber_blast_radius(self, compromised_id: str) -> dict[str, Any]:
        graph = self.attack_graph()
        reachable = nx.descendants(graph, compromised_id)
        importance = self.importance_scores()
        return {
            "reachable_nodes": sorted(reachable),
            "reachable_crown_jewels": sorted(
                node_id for node_id in reachable if self.assets[node_id].crown_jewel
            ),
            "importance_at_risk": round(sum(importance[node_id] for node_id in reachable), 1),
        }

    def containment_actions(self, compromised_id: str, limit: int = 5) -> list[dict[str, Any]]:
        """Rank blockable edges by dangerous-path coverage per disruption cost."""
        paths = self.incident_paths(compromised_id)
        if not paths:
            return []

        edge_usage: dict[tuple[str, str], set[int]] = {}
        for index, path in enumerate(paths):
            for source, target in zip(path, path[1:]):
                edge_usage.setdefault((source, target), set()).add(index)

        importance = self.importance_scores()
        attack_graph = self.attack_graph()
        actions: list[dict[str, Any]] = []
        for (source, target), path_indexes in edge_usage.items():
            relationship: Relationship = attack_graph[source][target]["relationship"]
            if not relationship.blockable:
                continue
            protected_targets = {
                path[-1] for index, path in enumerate(paths) if index in path_indexes
            }
            protected_importance = sum(importance[node_id] for node_id in protected_targets)
            coverage = len(path_indexes) / len(paths)
            value = (coverage * protected_importance) / relationship.disruption_cost
            actions.append(
                {
                    "action": f"Block {source} -> {target}",
                    "source": source,
                    "target": target,
                    "relationship": relationship.relationship,
                    "protocol": relationship.protocol,
                    "paths_blocked": len(path_indexes),
                    "total_paths": len(paths),
                    "coverage_percent": round(coverage * 100, 1),
                    "disruption_cost": relationship.disruption_cost,
                    "score": round(value, 2),
                    "reason": relationship.description or "Interrupts a modeled attack path",
                }
            )
        return sorted(actions, key=lambda item: (-item["score"], item["disruption_cost"]))[:limit]

    def node_rows(self) -> list[dict[str, Any]]:
        importance = self.importance_scores()
        likelihood = self.likelihood_scores()
        risk = self.risk_scores()
        return [
            {
                "id": node.id,
                "name": node.name,
                "type": node.kind,
                "business_function": node.business_function,
                "provider": node.provider,
                "status": node.status,
                "importance": importance[node.id],
                "likelihood": likelihood[node.id],
                "risk": risk[node.id],
                "crown_jewel": node.crown_jewel,
            }
            for node in self.assets.values()
        ]
