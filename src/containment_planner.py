"""Unified uncertainty, attacker-choice, and containment planning layer.

The planner composes :class:`src.graph_engine.ContainmentGraph` with the shared
probability and game primitives in :mod:`graph_agent`. It intentionally keeps
three quantities separate:

``choice_probability``
    The attacker's softmax probability of attempting an available edge.
``success_probability``
    The topology's estimate that the attempted traversal succeeds.
``transition_probability``
    Their product. Remaining probability mass represents a failed attempt.

The optimizer is a finite-horizon quantal-response Stackelberg approximation:
it exhaustively evaluates bounded, static containment action sets while the
partially informed attacker re-normalizes its choices after every proposed cut.
It is exact over the reported candidate set, not a claim of a global adaptive
equilibrium for an unbounded real network.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from functools import lru_cache
from itertools import combinations
from typing import TYPE_CHECKING, Any, Iterable, Iterator, Mapping

import networkx as nx

from graph_agent.containment_game import (
    ContainmentAction,
    HiddenIntrusionState,
    attacker_action_probabilities,
    compromise_marginal,
    containment_impact,
    defender_loss,
    entry_marginal,
    infer_first_alert_posterior,
    location_marginal,
)
from graph_agent.core import softmax_edge_probabilities

if TYPE_CHECKING:
    from .graph_engine import ContainmentGraph
    from .models import Relationship


DirectedEdge = tuple[str, str]


@dataclass(frozen=True)
class EdgeTransition:
    source: str
    target: str
    relationship: str
    choice_probability: float
    success_probability: float
    transition_probability: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "relationship": self.relationship,
            "choice_probability": self.choice_probability,
            "success_probability": self.success_probability,
            "transition_probability": self.transition_probability,
        }


@dataclass(frozen=True)
class IncidentBelief:
    detected_node: str
    posterior: Mapping[HiddenIntrusionState, float]
    entry_probability: Mapping[str, float]
    location_probability: Mapping[str, float]
    compromise_probability: Mapping[str, float]

    def normalized_posterior(self) -> dict[HiddenIntrusionState, float]:
        """Return a validated probability distribution over hidden states.

        :meth:`infer_incident` already returns normalized weights.  This
        defensive normalization matters for callers that construct an
        ``IncidentBelief`` from persisted evidence or another inference
        system: scaling every weight must not change expected loss, and
        coverage must never exceed one.
        """
        checked: dict[HiddenIntrusionState, float] = {}
        for state, probability in self.posterior.items():
            if (
                isinstance(probability, bool)
                or not isinstance(probability, (int, float))
                or not math.isfinite(float(probability))
                or probability < 0
            ):
                raise ValueError(
                    "posterior probabilities must be non-negative finite numbers"
                )
            checked[state] = float(probability)
        total = math.fsum(checked.values())
        if total <= 0:
            raise ValueError("posterior must have positive total probability")
        return {state: probability / total for state, probability in checked.items()}

    def scenario_rows(self, limit: int = 20) -> list[dict[str, Any]]:
        ordered = sorted(
            self.normalized_posterior().items(),
            key=lambda item: (-item[1], item[0].entry_time, str(item[0].entry_node)),
        )
        return [
            {
                "probability": round(probability, 4),
                "entry": state.entry_node,
                "entry_time": state.entry_time,
                "current": state.current_node,
                "compromised": ", ".join(sorted(str(node) for node in state.compromised_nodes)),
            }
            for state, probability in ordered[:limit]
        ]


@dataclass(frozen=True)
class PlanAction:
    key: str
    kind: str
    operational_impact: float
    description: str
    node: str | None = None
    source: str | None = None
    target: str | None = None
    relationship: str | None = None
    protocol: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result = {
            "action": self.description,
            "kind": self.kind,
            "operational_impact": round(self.operational_impact, 3),
        }
        for name in ("node", "source", "target", "relationship", "protocol"):
            value = getattr(self, name)
            if value is not None:
                result[name] = value
        return result


@dataclass(frozen=True)
class ContainmentPlan:
    detected_node: str
    actions: tuple[PlanAction, ...]
    expected_loss_before: float
    expected_loss_after: float
    operational_impact: float
    objective: float
    containment_coverage: float
    candidates_evaluated: int
    optimality_scope: str

    @property
    def risk_reduction(self) -> float:
        return max(0.0, self.expected_loss_before - self.expected_loss_after)

    @property
    def risk_reduction_percent(self) -> float:
        if self.expected_loss_before <= 0:
            return 0.0
        return 100 * self.risk_reduction / self.expected_loss_before

    @property
    def strict_containment(self) -> bool:
        return self.containment_coverage >= 1 - 1e-12

    @property
    def cut_edges(self) -> frozenset[DirectedEdge]:
        return frozenset(
            (action.source, action.target)
            for action in self.actions
            if action.kind == "edge" and action.source is not None and action.target is not None
        )

    @property
    def quarantined_nodes(self) -> frozenset[str]:
        return frozenset(
            action.node
            for action in self.actions
            if action.kind == "node" and action.node is not None
        )

    def action_rows(self) -> list[dict[str, Any]]:
        return [action.to_dict() for action in self.actions]


class ContainmentPlanner:
    """Analyze one graph using shared probability and containment primitives."""

    def __init__(self, graph: "ContainmentGraph") -> None:
        self.engine = graph
        # A planner evaluates many defender actions against the same topology.
        # Snapshot derived graph state once so each candidate does not rebuild
        # PageRank, betweenness, and the filtered attack graph recursively.
        self._attack_graph = nx.freeze(graph.attack_graph())
        self._importance_scores = graph.importance_scores()
        self._transition_cache: dict[float, dict[DirectedEdge, EdgeTransition]] = {}
        self._node_operational_cost = {
            node_id: node.operational_quarantine_cost
            for node_id, node in graph.assets.items()
        }
        self._edge_operational_cost = {
            (source, target): self._attack_graph[source][target][
                "relationship"
            ].disruption_cost
            for source, target in self._attack_graph.edges()
        }
        self._maximum_impact = math.fsum(self._node_operational_cost.values()) + math.fsum(
            cost
            for edge, cost in self._edge_operational_cost.items()
            if self._attack_graph[edge[0]][edge[1]]["relationship"].blockable
        )

    def full_information_transitions(
        self,
        *,
        temperature: float = 0.25,
    ) -> dict[DirectedEdge, EdgeTransition]:
        """Return defender-side edge probabilities using true node importance.

        This view is useful for analysis and visualization. The containment
        simulation uses :meth:`attacker_choices`, which hides unvisited node
        values from the attacker.
        """
        if (
            isinstance(temperature, bool)
            or not isinstance(temperature, (int, float))
            or not math.isfinite(float(temperature))
            or temperature <= 0
        ):
            raise ValueError("temperature must be a positive finite number")
        cache_key = float(temperature)
        cached = self._transition_cache.get(cache_key)
        if cached is not None:
            return dict(cached)

        attack_graph = self._attack_graph
        importance = {
            node_id: score / 100.0
            for node_id, score in self._importance_scores.items()
        }
        edges = sorted(attack_graph.edges())
        choices = softmax_edge_probabilities(
            importance,
            edges,
            temperature=temperature,
        )
        choice_by_edge = {
            (str(edge.source), str(edge.target)): edge.probability for edge in choices
        }
        result: dict[DirectedEdge, EdgeTransition] = {}
        for source, target in edges:
            relationship = attack_graph[source][target]["relationship"]
            choice = choice_by_edge[(source, target)]
            success = relationship.success_probability
            result[(source, target)] = EdgeTransition(
                source=source,
                target=target,
                relationship=relationship.relationship,
                choice_probability=choice,
                success_probability=success,
                transition_probability=choice * success,
            )
        self._transition_cache[cache_key] = result
        return dict(result)

    def transition_for_relationship(
        self,
        relationship: "Relationship",
        *,
        temperature: float = 0.25,
    ) -> EdgeTransition | None:
        """Return a transition only for the canonical attack relationship.

        A pair of assets can have parallel meanings, such as both an attack
        connection and an operational ``depends_on`` relationship. Consumers
        that iterate :attr:`ContainmentGraph.relationships` should use this
        method instead of looking up a transition by endpoint pair alone. The
        relationship must be the object selected in this planner's graph.
        """
        source = relationship.source
        target = relationship.target
        if not self._attack_graph.has_edge(source, target):
            return None
        canonical = self._attack_graph[source][target]["relationship"]
        if canonical is not relationship:
            return None
        return self.full_information_transitions(temperature=temperature).get(
            (source, target)
        )

    def stay_probabilities(self, *, temperature: float = 0.25) -> dict[str, float]:
        """Return failed-attempt probability for each source node."""
        totals: dict[str, float] = {}
        for transition in self.full_information_transitions(temperature=temperature).values():
            totals[transition.source] = totals.get(transition.source, 0.0) + transition.transition_probability
        return {source: max(0.0, 1.0 - total) for source, total in totals.items()}

    def attacker_choices(
        self,
        source: str,
        visited_nodes: frozenset[str],
        *,
        cut_edges: frozenset[DirectedEdge] = frozenset(),
        quarantined_nodes: frozenset[str] = frozenset(),
        temperature: float = 0.25,
    ) -> dict[str, float]:
        """Return the attacker's local mixed policy from its limited history.

        Unvisited destinations receive the same prior mean value because their
        true importance is hidden. Already visited destinations have no new
        immediate reward. Cuts are removed before softmax, so choices adapt and
        renormalize rather than retaining stale probabilities.
        """
        if source in quarantined_nodes:
            return {}
        attack_graph = self._attack_graph
        if source not in attack_graph:
            return {}
        targets = [
            target
            for target in sorted(attack_graph.successors(source))
            if (source, target) not in cut_edges and target not in quarantined_nodes
        ]
        if not targets:
            return {}
        importance = self._importance_scores
        unvisited_values = [
            value / 100.0 for node, value in importance.items() if node not in visited_nodes
        ]
        unknown_value = math.fsum(unvisited_values) / len(unvisited_values) if unvisited_values else 0.0
        expected_values = {
            target: (0.0 if target in visited_nodes else unknown_value)
            for target in targets
        }
        return attacker_action_probabilities(expected_values, temperature=temperature)

    def infer_incident(
        self,
        detected_node: str,
        *,
        max_history: int = 4,
        max_detection_delay: int = 1,
        detection_rate: float = 0.9,
        delay_decay: float = 0.6,
        temperature: float = 0.25,
        max_scenarios: int = 256,
    ) -> IncidentBelief:
        """Infer entry, current location, and footprint from an alert location.

        Candidate histories contain a bounded path into the detected node and
        optionally a short suffix after it, representing delayed telemetry.
        This deliberately allows ``entry != detected != current``.  The
        state-independent ``detection_rate`` is a common likelihood factor and
        therefore cancels when the posterior is normalized; ``delay_decay``
        changes relative scenario weights. Use the lower-level inference
        primitive for state- or sensor-specific detection likelihoods.
        """
        if detected_node not in self.engine.assets:
            raise KeyError(f"Unknown detected node: {detected_node}")
        if max_history < 0 or max_detection_delay < 0:
            raise ValueError("history and delay limits must be non-negative")
        if max_scenarios <= 0:
            raise ValueError("max_scenarios must be positive")
        if not 0 < detection_rate <= 1 or not 0 < delay_decay <= 1:
            raise ValueError("detection_rate and delay_decay must be in (0, 1]")

        attack_graph = self._attack_graph
        prefixes: list[list[str]] = [[detected_node]]
        if max_history:
            path_generators: list[Iterator[list[str]]] = []
            for entry in sorted(self.engine.assets):
                if entry == detected_node or entry not in attack_graph:
                    continue
                try:
                    path_generators.append(
                        iter(
                            nx.all_simple_paths(
                                attack_graph,
                                entry,
                                detected_node,
                                cutoff=max_history,
                            )
                        )
                    )
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    continue

            # Consume paths round-robin so max_scenarios is a global work bound
            # rather than a per-entry multiplier, and no early entry monopolizes
            # every candidate history.
            while path_generators and len(prefixes) < max_scenarios:
                remaining_generators: list[Iterator[list[str]]] = []
                for paths in path_generators:
                    try:
                        prefixes.append(next(paths))
                        remaining_generators.append(paths)
                    except (StopIteration, nx.NetworkXNoPath, nx.NodeNotFound):
                        pass
                    if len(prefixes) >= max_scenarios:
                        break
                path_generators = remaining_generators

        suffixes = self._forward_paths(
            attack_graph,
            detected_node,
            max_detection_delay,
            max_scenarios,
        )
        entry_prior: dict[tuple[str, int], float] = {}
        combined_likelihood: dict[HiddenIntrusionState, float] = {}

        for prefix in prefixes:
            for suffix in suffixes:
                if set(prefix[:-1]).intersection(suffix[1:]):
                    continue
                full_path = prefix + suffix[1:]
                state = HiddenIntrusionState(
                    entry_node=full_path[0],
                    entry_time=-(len(full_path) - 1),
                    current_node=full_path[-1],
                    compromised_nodes=frozenset(full_path),
                )
                trajectory = self._path_probability(full_path, temperature=temperature)
                if trajectory <= 0:
                    continue
                delay_steps = len(suffix) - 1
                observation = detection_rate * (delay_decay ** delay_steps)
                key = (str(state.entry_node), state.entry_time)
                entry_prior[key] = max(
                    entry_prior.get(key, 0.0),
                    self._entry_prior(str(state.entry_node)) * (0.82 ** (len(full_path) - 1)),
                )
                combined_likelihood[state] = (
                    combined_likelihood.get(state, 0.0) + trajectory * observation
                )

        ranked_states = sorted(
            combined_likelihood,
            key=lambda state: (
                -entry_prior[(str(state.entry_node), state.entry_time)]
                * combined_likelihood[state],
                state.entry_time,
                str(state.entry_node),
                str(state.current_node),
            ),
        )[:max_scenarios]
        posterior = infer_first_alert_posterior(
            ranked_states,
            entry_prior=entry_prior,
            trajectory_likelihood=lambda state: combined_likelihood[state],
            detection_likelihood=lambda _state: 1.0,
        )
        entries = entry_marginal(posterior)
        locations = location_marginal(posterior)
        compromised = compromise_marginal(posterior)
        all_nodes = self.engine.assets
        return IncidentBelief(
            detected_node=detected_node,
            posterior=posterior,
            entry_probability={node: entries.get(node, 0.0) for node in all_nodes},
            location_probability={node: locations.get(node, 0.0) for node in all_nodes},
            compromise_probability={node: compromised.get(node, 0.0) for node in all_nodes},
        )

    def expected_attacker_value(
        self,
        belief: IncidentBelief,
        *,
        cut_edges: frozenset[DirectedEdge] = frozenset(),
        quarantined_nodes: frozenset[str] = frozenset(),
        horizon: int = 4,
        discount: float = 0.9,
        temperature: float = 0.25,
    ) -> float:
        """Calculate expected existing plus future first-compromise value."""
        if horizon < 0:
            raise ValueError("horizon must be non-negative")
        if not 0 <= discount <= 1:
            raise ValueError("discount must be between zero and one")
        importance = self._importance_scores
        attack_graph = self._attack_graph

        @lru_cache(maxsize=None)
        def future_value(current: str, visited: frozenset[str], steps: int) -> float:
            if steps <= 0:
                return 0.0
            choices = self._persistent_foothold_choices(
                current=current,
                visited_nodes=visited,
                cut_edges=cut_edges,
                quarantined_nodes=quarantined_nodes,
                temperature=temperature,
            )
            if not choices:
                return 0.0
            result = 0.0
            for (source, target), choice_probability in choices.items():
                relationship = attack_graph[source][target]["relationship"]
                success = relationship.success_probability
                reward = 0.0 if target in visited else importance[target]
                next_visited = visited.union({target})
                success_value = discount * (
                    reward + future_value(target, next_visited, steps - 1)
                )
                failed_value = discount * future_value(current, visited, steps - 1)
                result += choice_probability * (
                    success * success_value + (1 - success) * failed_value
                )
            return result

        expected = 0.0
        for state, probability in belief.normalized_posterior().items():
            compromised = frozenset(str(node) for node in state.compromised_nodes)
            sunk_value = math.fsum(importance[node] for node in compromised)
            expected += probability * (
                sunk_value
                + future_value(str(state.current_node), compromised, horizon)
            )
        return expected

    def plan(
        self,
        belief: IncidentBelief,
        *,
        horizon: int = 4,
        discount: float = 0.9,
        temperature: float = 0.25,
        operational_weight: float = 0.5,
        max_actions: int = 3,
        max_candidates: int = 12,
        allow_node_quarantine: bool = True,
    ) -> ContainmentPlan:
        """Return the exact best plan within a bounded static action space."""
        if max_actions < 0 or max_candidates <= 0:
            raise ValueError("action and candidate limits must be non-negative")
        if operational_weight < 0:
            raise ValueError("operational_weight must be non-negative")
        candidates = self._candidate_actions(
            belief,
            horizon=horizon,
            temperature=temperature,
            max_candidates=max_candidates,
            allow_node_quarantine=allow_node_quarantine,
        )
        baseline = self.expected_attacker_value(
            belief,
            horizon=horizon,
            discount=discount,
            temperature=temperature,
        )
        total_importance = max(math.fsum(self._importance_scores.values()), 1.0)
        impact_denominator = max(self._maximum_operational_impact(), 1.0)
        best: ContainmentPlan | None = None
        best_key: tuple[Any, ...] | None = None
        evaluated = 0

        for size in range(min(max_actions, len(candidates)) + 1):
            for selected in combinations(candidates, size):
                quarantined = frozenset(
                    action.node for action in selected if action.kind == "node" and action.node
                )
                cut_edges = frozenset(
                    (action.source, action.target)
                    for action in selected
                    if action.kind == "edge" and action.source and action.target
                )
                if any(
                    source in quarantined or target in quarantined
                    for source, target in cut_edges
                ):
                    continue
                expected_loss = self.expected_attacker_value(
                    belief,
                    cut_edges=cut_edges,
                    quarantined_nodes=quarantined,
                    horizon=horizon,
                    discount=discount,
                    temperature=temperature,
                )
                impact = self._operational_impact(quarantined, cut_edges)
                normalized_loss = expected_loss / total_importance
                normalized_impact = impact / impact_denominator
                objective = defender_loss(
                    normalized_loss,
                    {0: normalized_impact},
                    operational_weight=operational_weight,
                )
                coverage = self._containment_coverage(belief, quarantined, cut_edges)
                evaluated += 1
                plan = ContainmentPlan(
                    detected_node=belief.detected_node,
                    actions=tuple(selected),
                    expected_loss_before=baseline,
                    expected_loss_after=expected_loss,
                    operational_impact=impact,
                    objective=objective,
                    containment_coverage=coverage,
                    candidates_evaluated=0,
                    optimality_scope="",
                )
                key = (
                    round(objective, 12),
                    len(selected),
                    round(impact, 12),
                    tuple(action.key for action in selected),
                )
                if best_key is None or key < best_key:
                    best, best_key = plan, key

        assert best is not None
        return ContainmentPlan(
            detected_node=best.detected_node,
            actions=best.actions,
            expected_loss_before=best.expected_loss_before,
            expected_loss_after=best.expected_loss_after,
            operational_impact=best.operational_impact,
            objective=best.objective,
            containment_coverage=best.containment_coverage,
            candidates_evaluated=evaluated,
            optimality_scope=(
                f"exact among plans with at most {max_actions} operations "
                f"over {len(candidates)} relevant candidates"
            ),
        )

    def analyze(
        self,
        detected_node: str,
        **plan_options: Any,
    ) -> tuple[IncidentBelief, ContainmentPlan]:
        """Convenience method used by the dashboard."""
        inference_names = {
            "max_history",
            "max_detection_delay",
            "detection_rate",
            "delay_decay",
            "temperature",
            "max_scenarios",
        }
        inference_options = {
            key: value for key, value in plan_options.items() if key in inference_names
        }
        belief = self.infer_incident(detected_node, **inference_options)
        planner_options = {
            key: value
            for key, value in plan_options.items()
            if key not in inference_names - {"temperature"}
        }
        planner_options.pop("max_scenarios", None)
        planner_options.pop("detection_rate", None)
        planner_options.pop("delay_decay", None)
        planner_options.pop("max_history", None)
        planner_options.pop("max_detection_delay", None)
        return belief, self.plan(belief, **planner_options)

    def _entry_prior(self, node_id: str) -> float:
        node = self.engine.assets[node_id]
        return (
            0.05
            + 0.45 * (node.exposure / 5)
            + 0.40 * (node.vulnerability_score / 10)
            + (0.25 if node.kind == "external" else 0.0)
        )

    def _path_probability(self, path: Iterable[str], *, temperature: float) -> float:
        nodes = list(path)
        if len(nodes) <= 1:
            return 1.0
        attack_graph = self._attack_graph
        visited = frozenset({nodes[0]})
        probability = 1.0
        for source, target in zip(nodes, nodes[1:]):
            choices = self.attacker_choices(
                source,
                visited,
                temperature=temperature,
            )
            if target not in choices or not attack_graph.has_edge(source, target):
                return 0.0
            relationship = attack_graph[source][target]["relationship"]
            probability *= choices[target] * relationship.success_probability
            visited = visited.union({target})
        return probability

    @staticmethod
    def _forward_paths(
        graph: nx.DiGraph,
        start: str,
        max_edges: int,
        limit: int,
    ) -> list[list[str]]:
        paths: list[list[str]] = [[start]]

        def walk(path: list[str], remaining: int) -> None:
            if remaining <= 0 or len(paths) >= limit:
                return
            for target in sorted(graph.successors(path[-1])):
                if target in path:
                    continue
                next_path = path + [target]
                paths.append(next_path)
                walk(next_path, remaining - 1)
                if len(paths) >= limit:
                    return

        if start in graph:
            walk([start], max_edges)
        return paths

    def _candidate_actions(
        self,
        belief: IncidentBelief,
        *,
        horizon: int,
        temperature: float,
        max_candidates: int,
        allow_node_quarantine: bool,
    ) -> list[PlanAction]:
        attack_graph = self._attack_graph
        support = {
            node
            for node, probability in belief.location_probability.items()
            if probability > 1e-6
        }
        support.update(
            node
            for node, probability in belief.compromise_probability.items()
            if probability > 1e-6
        )
        distances: dict[str, int] = {}
        for source in support:
            if source not in attack_graph:
                continue
            for node, distance in nx.single_source_shortest_path_length(
                attack_graph,
                source,
                cutoff=horizon,
            ).items():
                distances[node] = min(distance, distances.get(node, distance))

        candidates: list[PlanAction] = []
        if allow_node_quarantine:
            likely_nodes = sorted(
                (
                    (probability, node_id)
                    for node_id, probability in belief.compromise_probability.items()
                    if probability >= 0.05
                    and self.engine.assets[node_id].kind not in {"external", "security_control"}
                ),
                key=lambda item: (-item[0], item[1]),
            )
            for _probability, node_id in likely_nodes[:3]:
                node = self.engine.assets[node_id]
                candidates.append(
                    PlanAction(
                        key=f"node:{node_id}",
                        kind="node",
                        node=node_id,
                        operational_impact=node.operational_quarantine_cost,
                        description=f"Quarantine {node.name}",
                    )
                )

        importance = self._importance_scores
        transitions = self.full_information_transitions(temperature=temperature)
        edge_candidates: list[tuple[float, PlanAction]] = []
        for source, target in sorted(attack_graph.edges()):
            relationship = attack_graph[source][target]["relationship"]
            if not relationship.blockable or source not in distances:
                continue
            transition = transitions[(source, target)].transition_probability
            source_evidence = (
                belief.compromise_probability.get(source, 0.0)
                + belief.location_probability.get(source, 0.0)
                + 1 / (1 + distances[source])
            )
            score = (
                source_evidence
                * transition
                * importance[target]
                / relationship.disruption_cost
            )
            edge_candidates.append(
                (
                    score,
                    PlanAction(
                        key=f"edge:{source}->{target}",
                        kind="edge",
                        source=source,
                        target=target,
                        relationship=relationship.relationship,
                        protocol=relationship.protocol,
                        operational_impact=relationship.disruption_cost,
                        description=(
                            relationship.description or f"Block {source} → {target}"
                        ),
                    ),
                )
            )
        edge_candidates.sort(key=lambda item: (-item[0], item[1].key))
        candidates.extend(
            action for _score, action in edge_candidates[: max(0, max_candidates - len(candidates))]
        )
        return sorted(candidates[:max_candidates], key=lambda action: action.key)

    def _operational_impact(
        self,
        quarantined_nodes: frozenset[str],
        cut_edges: frozenset[DirectedEdge],
    ) -> float:
        return containment_impact(
            ContainmentAction(
                quarantined_nodes=quarantined_nodes,
                cut_edges=cut_edges,
            ),
            node_availability_cost=self._node_operational_cost,
            edge_availability_cost=self._edge_operational_cost,
        )

    def _maximum_operational_impact(self) -> float:
        return self._maximum_impact

    def _containment_coverage(
        self,
        belief: IncidentBelief,
        quarantined_nodes: frozenset[str],
        cut_edges: frozenset[DirectedEdge],
    ) -> float:
        graph = self._attack_graph.copy()
        graph.remove_nodes_from(node for node in quarantined_nodes if node in graph)
        graph.remove_edges_from(edge for edge in cut_edges if graph.has_edge(*edge))
        coverage = 0.0
        for state, probability in belief.normalized_posterior().items():
            compromised = {str(node) for node in state.compromised_nodes}
            active_footholds = compromised.union({str(state.current_node)})
            reachable: set[str] = set()
            for foothold in sorted(active_footholds):
                if foothold in graph:
                    reachable.update(nx.descendants(graph, foothold))
            if not reachable.difference(compromised):
                coverage += probability
        return coverage

    def _persistent_foothold_choices(
        self,
        *,
        current: str,
        visited_nodes: frozenset[str],
        cut_edges: frozenset[DirectedEdge],
        quarantined_nodes: frozenset[str],
        temperature: float,
    ) -> dict[DirectedEdge, float]:
        """Choose one attempt from every foothold where access persists.

        ``current`` remains part of the hidden state and is included defensively
        if a caller supplies a malformed footprint that omits it. Successful
        movement adds a foothold; it does not remove access to earlier nodes.
        """
        unvisited_values = [
            value / 100.0
            for node, value in self._importance_scores.items()
            if node not in visited_nodes
        ]
        unknown_value = (
            math.fsum(unvisited_values) / len(unvisited_values)
            if unvisited_values
            else 0.0
        )
        expected_values: dict[DirectedEdge, float] = {}
        active_footholds = visited_nodes.union({current})
        for source in sorted(active_footholds):
            if source in quarantined_nodes or source not in self._attack_graph:
                continue
            for target in sorted(self._attack_graph.successors(source)):
                edge = (source, target)
                if edge in cut_edges or target in quarantined_nodes:
                    continue
                expected_values[edge] = (
                    0.0 if target in visited_nodes else unknown_value
                )
        return attacker_action_probabilities(
            expected_values,
            temperature=temperature,
        )
