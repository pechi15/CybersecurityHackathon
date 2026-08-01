"""Graph loading, importance scoring, attack paths, and containment ranking."""

from __future__ import annotations

import json
from dataclasses import asdict
from itertools import islice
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
        node_list = list(nodes)
        seen_ids: set[str] = set()
        duplicate_ids: set[str] = set()
        for node in node_list:
            if node.id in seen_ids:
                duplicate_ids.add(node.id)
            seen_ids.add(node.id)
        if duplicate_ids:
            duplicates = ", ".join(sorted(duplicate_ids))
            raise ValueError(f"Duplicate node ID: {duplicates}")

        self.assets = {node.id: node for node in node_list}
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
        metadata = dict(payload.get("scenario") or {})
        if "default_detected" not in metadata and metadata.get("default_compromised"):
            # Incoming MVP datasets used this older name. The value denotes the
            # alert location, not a claim that the attacker entered there.
            metadata["default_detected"] = metadata["default_compromised"]
        return cls(
            (AssetNode.from_dict(item) for item in payload["nodes"]),
            (Relationship.from_dict(item) for item in payload["edges"]),
            metadata=metadata,
        )

    @classmethod
    def from_json(cls, path: str | Path) -> "ContainmentGraph":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable scenario without derived graph state."""
        return {
            "scenario": dict(self.metadata),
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

    def incident_paths(
        self,
        compromised_id: str,
        cutoff: int = 8,
        max_paths: int = 100,
    ) -> list[list[str]]:
        """Return a bounded set of simple paths to crown jewels."""
        if compromised_id not in self.assets:
            raise KeyError(f"Unknown compromised node: {compromised_id}")
        if cutoff < 0 or max_paths <= 0:
            raise ValueError("cutoff and max_paths must be positive")
        graph = self.attack_graph()
        paths: list[list[str]] = []
        for target in (node.id for node in self.assets.values() if node.crown_jewel):
            if target == compromised_id:
                paths.append([target])
                continue
            remaining = max_paths - len(paths)
            if remaining <= 0:
                break
            paths.extend(
                islice(
                    nx.all_simple_paths(graph, compromised_id, target, cutoff=cutoff),
                    remaining,
                )
            )
        return sorted(paths, key=lambda path: (len(path), path))

    def cyber_blast_radius(self, compromised_id: str) -> dict[str, Any]:
        if compromised_id not in self.assets:
            raise KeyError(f"Unknown compromised node: {compromised_id}")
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
        """Compatibility wrapper around the unified joint containment planner."""
        from .containment_planner import ContainmentPlanner

        if limit < 0:
            raise ValueError("limit must be non-negative")
        if limit == 0:
            return []
        planner = ContainmentPlanner(self)
        belief = planner.infer_incident(compromised_id)
        plan = planner.plan(
            belief,
            operational_weight=0.15,
            max_actions=min(3, max(1, limit)),
            max_candidates=min(12, max(6, limit * 2)),
            allow_node_quarantine=False,
        )
        rows = plan.action_rows()
        for row in rows:
            row["coverage_percent"] = round(plan.containment_coverage * 100, 1)
            row["risk_reduction_percent"] = round(plan.risk_reduction_percent, 1)
            row["score"] = round(plan.risk_reduction / max(plan.operational_impact, 1e-9), 2)
            row["disruption_cost"] = row.pop("operational_impact")
        return rows[:limit]

    def incident_analysis(self, detected_id: str, **options: Any) -> tuple[Any, Any]:
        """Infer the hidden intrusion and choose a bounded optimal response."""
        from .containment_planner import ContainmentPlanner

        return ContainmentPlanner(self).analyze(detected_id, **options)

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
