"""Graph loading, importance scoring, attack paths, and containment ranking."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from dataclasses import asdict
from itertools import combinations, islice
from pathlib import Path
from typing import Any, Iterable, Mapping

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
    "creates",
    "used_from",
    "accesses",
    "executes_on",
    "issued_to",
    "uses_credential",
    "derived_from",
    "replicates_to",
    "supplies_code_to",
    "triggers",
    "trusts",
}

# Operational dependencies are intentionally kept out of the attack graph.
# Every edge follows the convention consumer -> provider.  Consequently, the
# services affected by a provider outage are its ancestors, not descendants.
OPERATIONAL_DEPENDENCY_RELATIONSHIPS = {
    "depends_on",
    "hosted_on",
    "reports_to",
    "routes_through",
    "runs_on",
    "stores_in",
    "uses",
}

CRITICAL_SERVICE_KINDS = {
    "control_plane",
    "database",
    "dns",
    "identity_service",
    "logging",
    "orchestrator",
}


class StaleGraphSnapshotError(RuntimeError):
    """Raised when a decision requires a fresher infrastructure snapshot."""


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

        # Keep purpose-built views so attack traversal can never accidentally
        # treat an availability dependency as evidence of attacker movement (or
        # vice versa).  ``self.graph`` remains the compatibility view containing
        # every typed relationship.
        self._dependency_graph = nx.DiGraph()
        self._dependency_graph.add_nodes_from(self.assets)
        self._attack_graph = nx.DiGraph()
        self._attack_graph.add_nodes_from(self.assets)
        for edge in self.relationships:
            if edge.relationship in OPERATIONAL_DEPENDENCY_RELATIONSHIPS:
                self._dependency_graph.add_edge(
                    edge.source, edge.target, relationship=edge
                )
            if edge.relationship in ATTACK_RELATIONSHIPS:
                existing = self._attack_graph.get_edge_data(edge.source, edge.target)
                if (
                    existing is None
                    or edge.success_probability
                    > existing["relationship"].success_probability
                ):
                    self._attack_graph.add_edge(
                        edge.source, edge.target, relationship=edge
                    )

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

    def dependency_graph(self) -> nx.DiGraph:
        """Return the operational graph using consumer -> provider semantics.

        The returned graph is a copy so callers cannot mutate the model's
        internal dependency view.
        """

        return self._dependency_graph.copy()

    # A descriptive alias for callers which want to make the distinction from
    # the attack graph explicit.
    operational_dependency_graph = dependency_graph

    def operational_dependents(
        self, provider_id: str, *, include_provider: bool = False
    ) -> set[str]:
        """Return consumers affected by an outage of ``provider_id``.

        Because dependencies point from consumer to provider, reverse impact is
        represented by ancestors in the dependency graph.
        """

        if provider_id not in self.assets:
            raise KeyError(f"Unknown provider node: {provider_id}")
        affected = set(nx.ancestors(self._dependency_graph, provider_id))
        if include_provider:
            affected.add(provider_id)
        return affected

    def outage_impact(
        self,
        provider_id: str,
        impacts: Mapping[str, float] | None = None,
        *,
        include_provider: bool = True,
    ) -> dict[str, Any]:
        """Calculate provider outage impact once for each affected entity."""

        impact_by_entity = (
            self.business_impact_scores() if impacts is None else impacts
        )
        affected = self.operational_dependents(
            provider_id, include_provider=include_provider
        )
        return {
            "provider": provider_id,
            "affected_entities": sorted(affected),
            "total_impact": round(
                sum(float(impact_by_entity.get(node_id, 0.0)) for node_id in affected),
                4,
            ),
        }

    def dependency_influence(self) -> dict[str, float]:
        """Return a 0-5 structural influence score.

        Edges such as service -> database mean the service depends on the database.
        PageRank therefore rewards shared downstream dependencies, while betweenness
        captures nodes that join otherwise separate business functions.
        """
        if not self.assets:
            return {}
        structural_graph = self._dependency_graph
        if structural_graph.number_of_edges() == 0:
            return {node_id: 0.0 for node_id in self.assets}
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
        """Return the legacy 0-100 business-impact score.

        The unified planner consumes this as potential defender loss. New UI and
        prioritisation code should use ``attack_importance_scores`` for the
        product meaning of "importance": how likely/attractive the area is to
        attack. Neither score is evidence that the entity is compromised.
        """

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

    def business_impact_scores(self) -> dict[str, float]:
        """Return 0-100 outage/loss impact, separate from attack likelihood."""

        return self.importance_scores()

    @staticmethod
    def _explicit_attack_likelihood(node: AssetNode) -> float | None:
        """Read a first-class or metadata likelihood without requiring it."""

        value = getattr(node, "attack_likelihood", None)
        if value is None:
            value = node.metadata.get("attack_likelihood")
        if value is None:
            return None
        numeric = float(value)
        if not 0 <= numeric <= 1:
            raise ValueError(f"{node.id}.attack_likelihood must be between 0 and 1")
        return numeric

    def attack_likelihood_scores(self) -> dict[str, float]:
        """Return an uncalibrated 0-1 attack-attractiveness/exposure score.

        Direct compromise evidence and business impact are intentionally absent.
        A first-class or metadata ``attack_likelihood`` overrides the transparent
        fallback heuristic.
        """

        externally_reachable = self.reachable_from_external()
        result: dict[str, float] = {}
        for node_id, node in self.assets.items():
            explicit = self._explicit_attack_likelihood(node)
            if explicit is not None:
                result[node_id] = round(explicit, 3)
                continue
            attractiveness = getattr(node, "attack_attractiveness", None)
            if attractiveness is None:
                attractiveness = node.metadata.get(
                    "attack_attractiveness", node.privilege_level
                )
            attractiveness = min(5.0, max(0.0, float(attractiveness))) / 5
            result[node_id] = round(
                min(
                    1.0,
                    0.35 * (node.vulnerability_score / 10)
                    + 0.35 * (node.exposure / 5)
                    + 0.20 * attractiveness
                    + 0.10 * (node_id in externally_reachable),
                ),
                3,
            )
        return result

    def attack_importance_scores(self) -> dict[str, float]:
        """Return attack likelihood/attractiveness on a 0-100 display scale."""

        return {
            node_id: round(score * 100, 1)
            for node_id, score in self.attack_likelihood_scores().items()
        }

    def compromise_evidence_scores(self) -> dict[str, float]:
        """Expose legacy direct evidence separately from attack attractiveness."""

        return {
            node_id: round(float(node.compromise_confidence), 3)
            for node_id, node in self.assets.items()
        }

    def attack_graph(self, minimum_probability: float = 0.05) -> nx.DiGraph:
        graph = nx.DiGraph()
        graph.add_nodes_from(self._attack_graph.nodes)
        for source, target, data in self._attack_graph.edges(data=True):
            edge: Relationship = data["relationship"]
            if edge.success_probability >= minimum_probability:
                graph.add_edge(source, target, relationship=edge)
        return graph

    def reachable_from_external(self) -> set[str]:
        graph = self.attack_graph()
        external = [node.id for node in self.assets.values() if node.kind == "external"]
        reachable = set(external)
        for source in external:
            reachable.update(nx.descendants(graph, source))
        return reachable

    def likelihood_scores(self) -> dict[str, float]:
        """Compatibility alias for attack likelihood, never compromise evidence."""

        return self.attack_likelihood_scores()

    def risk_scores(self) -> dict[str, float]:
        importance = self.importance_scores()
        likelihood = self.likelihood_scores()
        return {
            node_id: round(importance[node_id] * likelihood[node_id], 1)
            for node_id in self.assets
        }

    @staticmethod
    def _control_probability(value: Any) -> float | None:
        """Extract a calibrated entity posterior without falling back to raw score."""

        if value is None:
            return None
        if isinstance(value, (int, float)):
            probability = float(value)
        elif isinstance(value, Mapping):
            probability = value.get("posterior_mean")
            if probability is None:
                probability = value.get(
                    "control_probability", value.get("probability")
                )
            state = str(value.get("control_state", "")).lower()
            if probability is None and state in {
                "confirmed_compromised",
                "controlstate.confirmed_compromised",
            }:
                probability = 1.0
        else:
            probability = getattr(value, "posterior_mean", None)
            if probability is None:
                probability = getattr(value, "control_probability", None)
            state = str(getattr(value, "control_state", "")).lower()
            if probability is None and state in {
                "confirmed_compromised",
                "controlstate.confirmed_compromised",
            }:
                probability = 1.0
        if probability is None:
            return None
        probability = float(probability)
        if not 0 <= probability <= 1:
            raise ValueError("control belief probability must be between 0 and 1")
        return probability

    def expected_asset_loss(
        self,
        control_beliefs: Mapping[str, Any],
        impacts: Mapping[str, float] | None = None,
    ) -> float:
        """Return ``sum(P(entity controlled) * impact(entity))`` once per entity.

        Mapping keys prevent overlapping paths from counting an entity twice.
        Unvalidated raw belief scores are omitted instead of being presented as
        calibrated probabilities. Knowledge and data-exposure loss remain
        separate components for callers to report independently.
        """

        impact_by_entity = (
            self.business_impact_scores() if impacts is None else impacts
        )
        total = 0.0
        for node_id, belief in control_beliefs.items():
            if node_id not in self.assets:
                raise KeyError(f"Unknown controlled entity: {node_id}")
            probability = self._control_probability(belief)
            if probability is not None:
                total += probability * float(impact_by_entity.get(node_id, 0.0))
        return round(total, 4)

    def snapshot_timestamp(
        self, snapshot_at: datetime | str | None = None
    ) -> datetime | None:
        """Resolve a timezone-aware graph snapshot timestamp when available."""

        value: datetime | str | None = snapshot_at
        if value is None:
            for key in (
                "graph_snapshot_at",
                "snapshot_at",
                "captured_at",
                "updated_at",
            ):
                if self.metadata.get(key) is not None:
                    value = self.metadata[key]
                    break
        if value is None:
            return None
        if isinstance(value, str):
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("graph snapshot timestamp must be timezone-aware")
        return value.astimezone(timezone.utc)

    def snapshot_age_seconds(
        self,
        *,
        now: datetime | None = None,
        snapshot_at: datetime | str | None = None,
    ) -> float | None:
        """Return snapshot age, or ``None`` when provenance is unavailable."""

        timestamp = self.snapshot_timestamp(snapshot_at)
        if timestamp is None:
            return None
        reference = now or datetime.now(timezone.utc)
        if reference.tzinfo is None or reference.utcoffset() is None:
            raise ValueError("current timestamp must be timezone-aware")
        return max(
            0.0,
            (reference.astimezone(timezone.utc) - timestamp).total_seconds(),
        )

    def is_snapshot_stale(
        self,
        max_age_seconds: float = 3600,
        *,
        now: datetime | None = None,
        snapshot_at: datetime | str | None = None,
    ) -> bool:
        """Fail closed: missing provenance is stale for high-confidence use."""

        if max_age_seconds < 0:
            raise ValueError("max_age_seconds must be non-negative")
        age = self.snapshot_age_seconds(now=now, snapshot_at=snapshot_at)
        return age is None or age > max_age_seconds

    def require_fresh_snapshot(
        self,
        max_age_seconds: float = 3600,
        *,
        now: datetime | None = None,
        snapshot_at: datetime | str | None = None,
    ) -> None:
        """Refuse high-confidence decisions made from stale topology."""

        age = self.snapshot_age_seconds(now=now, snapshot_at=snapshot_at)
        if age is None:
            raise StaleGraphSnapshotError(
                "infrastructure graph snapshot time is missing; refresh before a "
                "high-confidence decision"
            )
        if age > max_age_seconds:
            raise StaleGraphSnapshotError(
                f"infrastructure graph snapshot is stale ({age:.0f}s old; "
                f"maximum {max_age_seconds:.0f}s)"
            )

    # More natural spelling for policy code.
    assert_fresh_snapshot = require_fresh_snapshot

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

    @staticmethod
    def _normalise_kind(kind: str) -> str:
        return kind.strip().lower().replace("-", "_").replace(" ", "_")

    def _is_critical_service(self, node_id: str) -> bool:
        node = self.assets[node_id]
        kind = self._normalise_kind(node.kind)
        name_and_id = f"{node.id} {node.name}".lower().replace("-", "_")
        explicit = node.metadata.get("critical_shared_service")
        if explicit is not None:
            return bool(explicit)
        return (
            kind in CRITICAL_SERVICE_KINDS
            or "control_plane" in kind
            or "control_plane" in name_and_id
            or "identity_provider" in name_and_id
            or "dns" in name_and_id
            or "logging" in name_and_id
        )

    @staticmethod
    def _action_type(relationship: Relationship) -> str:
        description = relationship.description.lower()
        if "session" in description:
            return "revoke_session"
        if "token" in description:
            return "revoke_token"
        if any(word in description for word in ("credential", "role", "service account")):
            return "restrict_credential"
        if "pause" in description:
            return "pause_integration"
        return "block_connection"

    def _containment_candidates(
        self, paths: list[list[str]]
    ) -> list[dict[str, Any]]:
        """Build edge-scoped actions with their exact path-coverage sets."""
        edge_usage: dict[tuple[str, str], set[int]] = {}
        for index, path in enumerate(paths):
            for source, target in zip(path, path[1:]):
                edge_usage.setdefault((source, target), set()).add(index)
        impacts = self.business_impact_scores()
        attack_graph = self.attack_graph()
        actions: list[dict[str, Any]] = []
        for (source, target), path_indexes in edge_usage.items():
            relationship: Relationship = attack_graph[source][target]["relationship"]
            if not relationship.blockable:
                continue
            protected_targets = {
                paths[index][-1] for index in path_indexes
            }
            protected_impact = sum(impacts[node_id] for node_id in protected_targets)
            coverage = len(path_indexes) / len(paths)
            action_type = self._action_type(relationship)
            target_is_critical = self._is_critical_service(target)
            # Edge-scoped token/session/credential controls remain eligible even
            # when their provider is critical.  A global node shutdown/isolation
            # is never generated by this engine and is explicitly denied here if
            # a future candidate introduces it.
            scoped_identity_control = action_type in {
                "restrict_credential",
                "revoke_session",
                "revoke_token",
            }
            automatic_allowed = not (
                target_is_critical and not scoped_identity_control
            )
            value = (coverage * protected_impact) / relationship.disruption_cost
            actions.append(
                {
                    "action": f"Block {source} -> {target}",
                    "action_type": action_type,
                    "scope": "edge",
                    "source": source,
                    "target": target,
                    "relationship": relationship.relationship,
                    "protocol": relationship.protocol,
                    "paths_blocked": len(path_indexes),
                    "total_paths": len(paths),
                    "coverage_percent": round(coverage * 100, 1),
                    "disruption_cost": relationship.disruption_cost,
                    "score": round(value, 2),
                    "reason": relationship.description
                    or "Interrupts a modeled attack path",
                    "target_is_critical_service": target_is_critical,
                    "automatic_allowed": automatic_allowed,
                    "requires_human_approval": True,
                    "_path_indexes": path_indexes,
                }
            )
        return actions

    @staticmethod
    def _public_action(action: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in action.items() if not key.startswith("_")}

    def path_coverage_actions(
        self,
        compromised_id: str,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Select nonredundant, edge-scoped actions by marginal path coverage.

        This compatibility API still returns individual actions.  Unlike an
        independent edge ranking, each selected action must block at least one
        path not already covered by an earlier action.
        """

        if limit <= 0:
            return []
        paths = self.incident_paths(compromised_id)
        if not paths:
            return []
        remaining = self._containment_candidates(paths)
        uncovered = set(range(len(paths)))
        selected: list[dict[str, Any]] = []
        while remaining and uncovered and len(selected) < limit:
            ranked: list[tuple[float, float, str, dict[str, Any], set[int]]] = []
            for action in remaining:
                marginal = set(action["_path_indexes"]) & uncovered
                if not marginal:
                    continue
                marginal_score = len(marginal) / float(action["disruption_cost"])
                ranked.append(
                    (
                        marginal_score,
                        float(action["score"]),
                        str(action["action"]),
                        action,
                        marginal,
                    )
                )
            if not ranked:
                break
            _, _, _, choice, marginal = max(
                ranked, key=lambda item: (item[0], item[1], item[2])
            )
            public = self._public_action(choice)
            public["marginal_paths_blocked"] = len(marginal)
            selected.append(public)
            uncovered -= marginal
            remaining.remove(choice)
        return selected

    def path_coverage_action_bundle(
        self,
        compromised_ids: str | Iterable[str],
        *,
        max_actions: int = 3,
        operational_budget: float = 1.5,
        allow_critical_service_actions: bool = False,
        require_fresh_snapshot: bool = False,
        snapshot_max_age_seconds: float = 3600,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Return the best nonredundant edge-action bundle within constraints.

        Coverage is unioned before scoring, so overlapping paths and duplicate
        protected assets are not counted twice.  At most three actions are
        permitted.  Global critical-service actions are excluded; the only
        critical-target actions eligible by default are scoped credential,
        token, or session controls.
        """

        if require_fresh_snapshot:
            self.require_fresh_snapshot(snapshot_max_age_seconds, now=now)
        if max_actions < 1:
            return []
        if operational_budget < 0:
            raise ValueError("operational_budget must be non-negative")
        max_actions = min(max_actions, 3)
        origins = (
            [compromised_ids]
            if isinstance(compromised_ids, str)
            else list(compromised_ids)
        )
        paths: list[list[str]] = []
        seen_paths: set[tuple[str, ...]] = set()
        for origin in origins:
            for path in self.incident_paths(origin):
                key = tuple(path)
                if key not in seen_paths:
                    seen_paths.add(key)
                    paths.append(path)
        if not paths:
            return []

        candidates = self._containment_candidates(paths)
        if not allow_critical_service_actions:
            candidates = [
                action for action in candidates if action["automatic_allowed"]
            ]
        if not candidates:
            return []

        impacts = self.business_impact_scores()
        best: tuple[
            tuple[float, int, float, int, tuple[str, ...]],
            tuple[dict[str, Any], ...],
        ] | None = None
        for size in range(1, min(max_actions, len(candidates)) + 1):
            for bundle in combinations(candidates, size):
                cost = sum(float(action["disruption_cost"]) for action in bundle)
                if cost > operational_budget:
                    continue
                # Every action must uniquely cover something; serial cuts of the
                # exact same paths are operationally redundant.
                if size > 1 and any(
                    not (
                        set(action["_path_indexes"])
                        - set().union(
                            *(
                                set(other["_path_indexes"])
                                for other in bundle
                                if other is not action
                            )
                        )
                    )
                    for action in bundle
                ):
                    continue
                covered = set().union(
                    *(set(action["_path_indexes"]) for action in bundle)
                )
                protected_targets = {paths[index][-1] for index in covered}
                protected = sum(impacts[target] for target in protected_targets)
                names = tuple(sorted(str(action["action"]) for action in bundle))
                rank = (protected, len(covered), -cost, -size, names)
                if best is None or rank > best[0]:
                    best = (rank, bundle)

        if best is None:
            return []
        chosen = sorted(
            best[1], key=lambda action: (-float(action["score"]), action["action"])
        )
        return [self._public_action(action) for action in chosen]

    path_coverage_bundle = path_coverage_action_bundle

    def containment_actions(
        self,
        compromised_id: str,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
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
            row["score"] = round(
                plan.risk_reduction / max(plan.operational_impact, 1e-9),
                2,
            )
            row["disruption_cost"] = row.pop("operational_impact")
        return rows[:limit]

    def _automatic_action_allowed(self, action: Any) -> bool:
        """Deny global critical-service isolation while allowing scoped cuts."""

        if action.kind == "node" and action.node is not None:
            return not self._is_critical_service(action.node)
        if action.kind != "edge" or action.target is None:
            return True
        if not self._is_critical_service(action.target):
            return True
        description = action.description.lower()
        scoped_terms = {
            "credential",
            "role",
            "session",
            "service account",
            "token",
        }
        global_terms = {"disable", "global", "isolate", "quarantine", "shutdown"}
        has_scoped_control = any(term in description for term in scoped_terms)
        has_global_disruption = any(term in description for term in global_terms)
        return has_scoped_control or not has_global_disruption

    def containment_action_bundle(
        self,
        detected_ids: str | Iterable[str],
        *,
        max_actions: int = 3,
        max_candidates: int = 12,
        operational_budget: float = 1.5,
        operational_weight: float = 1.0,
        horizon: int = 4,
        temperature: float = 0.25,
        allow_critical_service_actions: bool = False,
        require_fresh_snapshot: bool = False,
        snapshot_max_age_seconds: float = 3600,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Choose a nonredundant safe bundle from the unified planner's actions.

        The search is exact over the bounded candidate set, accepts multiple
        alert locations, caps bundles at three actions, and enforces a hard raw
        operational-impact budget. An action is redundant when removing it does
        not increase expected attacker value. Shared critical-service node
        quarantine is excluded unless a caller explicitly opts in.
        """

        from .containment_planner import ContainmentPlanner

        if require_fresh_snapshot:
            self.require_fresh_snapshot(snapshot_max_age_seconds, now=now)
        if max_actions < 0 or max_candidates <= 0:
            raise ValueError("action and candidate limits must be non-negative")
        if operational_budget < 0 or operational_weight < 0:
            raise ValueError("operational budget and weight must be non-negative")
        if max_actions == 0:
            return []
        max_actions = min(max_actions, 3)
        identifiers = (
            [detected_ids] if isinstance(detected_ids, str) else list(detected_ids)
        )
        if not identifiers:
            return []
        for node_id in identifiers:
            if node_id not in self.assets:
                raise KeyError(f"Unknown detected node: {node_id}")

        planner = ContainmentPlanner(self)
        beliefs = [planner.infer_incident(node_id) for node_id in identifiers]
        candidates_by_key: dict[str, Any] = {}
        for belief in beliefs:
            for action in planner._candidate_actions(
                belief,
                horizon=horizon,
                temperature=temperature,
                max_candidates=max_candidates,
                allow_node_quarantine=True,
            ):
                if (
                    allow_critical_service_actions
                    or self._automatic_action_allowed(action)
                ):
                    candidates_by_key[action.key] = action
        candidates = [candidates_by_key[key] for key in sorted(candidates_by_key)]
        if not candidates:
            return []

        def action_sets(selected: tuple[Any, ...]) -> tuple[frozenset[str], frozenset[tuple[str, str]]]:
            quarantined = frozenset(
                action.node
                for action in selected
                if action.kind == "node" and action.node is not None
            )
            cuts = frozenset(
                (action.source, action.target)
                for action in selected
                if action.kind == "edge"
                and action.source is not None
                and action.target is not None
            )
            return quarantined, cuts

        def expected_loss(selected: tuple[Any, ...]) -> float:
            quarantined, cuts = action_sets(selected)
            return sum(
                planner.expected_attacker_value(
                    belief,
                    cut_edges=cuts,
                    quarantined_nodes=quarantined,
                    horizon=horizon,
                    temperature=temperature,
                )
                for belief in beliefs
            ) / len(beliefs)

        baseline = expected_loss(())
        best: tuple[tuple[float, float, int, tuple[str, ...]], tuple[Any, ...], float, float] | None = None
        for size in range(1, min(max_actions, len(candidates)) + 1):
            for selected in combinations(candidates, size):
                quarantined, cuts = action_sets(selected)
                if any(
                    source in quarantined or target in quarantined
                    for source, target in cuts
                ):
                    continue
                impact = planner._operational_impact(quarantined, cuts)
                if impact > operational_budget:
                    continue
                loss = expected_loss(selected)
                reduction = baseline - loss
                if reduction <= 1e-12:
                    continue
                # Every included operation must make a unique marginal
                # contribution within this bundle.
                if size > 1 and any(
                    expected_loss(selected[:index] + selected[index + 1 :])
                    <= loss + 1e-12
                    for index in range(size)
                ):
                    continue
                utility = reduction - operational_weight * impact
                keys = tuple(action.key for action in selected)
                rank = (utility, reduction, -size, tuple(reversed(keys)))
                if best is None or rank > best[0]:
                    best = (rank, selected, loss, impact)

        if best is None or best[0][0] <= 0:
            return []
        _, selected, final_loss, impact = best
        quarantined, cuts = action_sets(selected)
        coverage = sum(
            planner._containment_coverage(belief, quarantined, cuts)
            for belief in beliefs
        ) / len(beliefs)
        reduction = baseline - final_loss
        reduction_percent = 100 * reduction / baseline if baseline > 0 else 0.0
        rows: list[dict[str, Any]] = []
        for action in selected:
            row = action.to_dict()
            row["disruption_cost"] = row.pop("operational_impact")
            row["coverage_percent"] = round(coverage * 100, 1)
            row["risk_reduction_percent"] = round(reduction_percent, 1)
            row["score"] = round(reduction / max(impact, 1e-9), 2)
            row["automatic_allowed"] = self._automatic_action_allowed(action)
            row["requires_human_approval"] = True
            rows.append(row)
        return rows

    containment_bundle = containment_action_bundle

    def incident_analysis(self, detected_id: str, **options: Any) -> tuple[Any, Any]:
        """Infer the hidden intrusion and choose a bounded optimal response."""
        from .containment_planner import ContainmentPlanner

        return ContainmentPlanner(self).analyze(detected_id, **options)

    def node_rows(self) -> list[dict[str, Any]]:
        business_impact = self.business_impact_scores()
        attack_likelihood = self.attack_likelihood_scores()
        attack_importance = self.attack_importance_scores()
        compromise_evidence = self.compromise_evidence_scores()
        risk = self.risk_scores()
        return [
            {
                "id": node.id,
                "name": node.name,
                "type": node.kind,
                "business_function": node.business_function,
                "provider": node.provider,
                "status": node.status,
                # Product-facing importance means attack likelihood/attraction.
                "importance": attack_importance[node.id],
                "business_impact": business_impact[node.id],
                "attack_likelihood": attack_likelihood[node.id],
                "attack_importance": attack_importance[node.id],
                "compromise_evidence": compromise_evidence[node.id],
                "likelihood": attack_likelihood[node.id],
                "risk": risk[node.id],
                "crown_jewel": node.crown_jewel,
            }
            for node in self.assets.values()
        ]
