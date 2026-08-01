r"""Reference model for game-theoretic containment under uncertainty.

This module documents and implements the accounting primitives for a security
game in which:

* the network is a directed graph;
* the attacker learns the graph only through nodes it reaches and observations
  available at its current node;
* the defender knows the network but does not necessarily know the attacker's
  entry node, entry time, current location, or complete compromised footprint;
* quarantine protects the network but also disrupts legitimate systems.

It is important not to equate an alert at node ``D`` with entry at ``D``. An
alert is evidence. The attacker might have entered at another node, traversed
several edges, left compromised systems behind, and only then generated an
observable event at ``D``. The hidden state at time ``t`` is therefore

.. math::

    X_t = (E, T_0, V_t, \mathcal C_t),

where ``E`` is the entry node, ``T_0`` is the entry time, ``V_t`` is the
attacker's current node, and ``C_t`` is the set of nodes already compromised.

First-alert inference
=====================

For an alert ``Y_t = D``, the defender's posterior over a possible hidden
scenario is obtained with Bayes' rule:

.. math::

    P(E=e,T_0=\tau,V_t=v,\mathcal C_t=C \mid Y_t=D)
    \propto
    P(Y_t=D \mid v,C)
    P(v,C \mid e,\tau,\pi_A)
    P(e,\tau).

The three factors are represented by ``detection_likelihood``,
``trajectory_likelihood``, and ``entry_prior`` in
:func:`infer_first_alert_posterior`. A detection model can include sensor
coverage, false negatives, false positives, and reporting delay. A trajectory
model describes how likely the partially informed attacker is to produce a
particular current location and footprint from a proposed entry event.

Sequential belief update
========================

After the first alert, the defender maintains a belief distribution
``b_t^D(x) = P(X_t=x | observations and past containment actions)``. The
standard Bayesian-filter update is

.. math::

    b_t^D(x) = \eta\,O(y_t\mid x)
      \sum_{x'}T(x\mid x',\pi_A,d_{t-1})b_{t-1}^D(x'),

where ``T`` is the state-transition model, ``O`` is the observation model,
``d`` is the defender's previous action, and ``eta`` normalizes the result.
:func:`bayesian_belief_update` implements this equation over a finite state
space. The caller supplies the transition and observation models because they
depend on the actual telemetry and attacker model.

Attacker policy under incomplete information
============================================

An attacker that cannot see the full network should not softmax the true value
of every destination. It should softmax an expected action value derived from
its own observation history and belief about the unknown network:

.. math::

    \pi_A(a\mid h_t^A) =
      \frac{\exp(Q_A(b_t^A,h_t^A,a)/\tau_A)}
      {\sum_{a'}\exp(Q_A(b_t^A,h_t^A,a')/\tau_A)}.

If two unseen connections are indistinguishable to the attacker, their
expected Q-values—and therefore their probabilities—are equal.
:func:`attacker_action_probabilities` performs the stable softmax after a
separate belief or planning model has produced those expected Q-values.

Payoffs and system impact
=========================

The attacker is rewarded only the first time it compromises a node, preventing
cycles from repeatedly earning the same value:

.. math::

    J_A = E\left[\sum_{t=0}^{H}\gamma^t
      \sum_{v\in V}I_v n_{v,t}\right],

where ``n[v,t]`` is one only when ``v`` is first compromised at time ``t``.

System impact must be kept separate from attacker value. ``I_v`` measures the
security value of compromising a node, while ``A_v`` measures the legitimate
availability cost of quarantining it. They may be related, but treating them as
identical hides important cases such as a low-sensitivity system that is
operationally essential. Per-timestep containment impact is

.. math::

    C_{sys}(t) =
      \sum_v A_v q_{v,t}
      + \sum_{(u,v)}L_{uv}c_{uv,t}
      + \kappa\lVert d_t-d_{t-1}\rVert_0.

Here ``q`` indicates quarantined nodes, ``c`` indicates severed directed edges,
``L`` is legitimate link impact, and the final term penalizes repeatedly
changing containment. Because this cost is charged at each time step, a long
outage naturally costs more than a short one.

Game-theoretic objective
========================

For a defender policy ``pi_D``, the partially informed attacker's best response
is

.. math::

    BR_A(\pi_D) = \arg\max_{\pi_A\in\Pi(h_t^A)}J_A(\pi_A,\pi_D).

The defender then solves the Stackelberg objective

.. math::

    \pi_D^*(b_t^D) = \arg\min_{\pi_D}
      J_D(\pi_D,BR_A(\pi_D);b_t^D),

with

.. math::

    J_D = J_A + \lambda E\left[\sum_t\gamma^t C_{sys}(t)\right].

Derivation and proof
====================

The equations above follow from four standard steps. The derivation is
included explicitly so that assumptions can be audited and replaced.

**1. Hidden-entry posterior.** Let
``x=(e,tau,v,C)`` be one complete hidden intrusion scenario and let ``y`` be
the observed alert. Bayes' rule gives

.. math::

    P(x\mid y)=\frac{P(y\mid x)P(x)}{P(y)}.

Before observing the alert, factor the probability of a scenario into an entry
prior and the probability of the subsequent attacker trajectory:

.. math::

    P(x)=P(v,C\mid e,\tau,\pi_A)P(e,\tau).

Substitution produces

.. math::

    P(x\mid y)=\frac{
      P(y\mid v,C)P(v,C\mid e,\tau,\pi_A)P(e,\tau)
    }{
      \sum_{\bar x}P(y\mid\bar x)
      P(\bar v,\bar C\mid\bar e,\bar\tau,\pi_A)
      P(\bar e,\bar\tau)
    }.

The denominator does not depend on the particular scenario ``x``; it is the
normalizing constant. Removing it yields the proportional first-alert formula
implemented by :func:`infer_first_alert_posterior`. Consequently, observing an
alert at ``D`` only forces entry at ``D`` if the prior or likelihood model
assigns zero probability to every earlier path into ``D``. The inference code
does not make that unsupported assumption.

**2. Recursive defender belief.** Assume the hidden intrusion process is
Markov once ``X_t`` contains the entry event, current location, and compromised
footprint. Before processing the new observation, the law of total probability
gives the one-step prediction

.. math::

    P(X_t=x\mid y_{0:t-1})=
      \sum_{x'}P(X_t=x\mid X_{t-1}=x',\pi_A,d_{t-1})
      b_{t-1}^D(x').

Applying Bayes' rule with observation likelihood ``O(y_t|x)`` gives

.. math::

    b_t^D(x)=\frac{
      O(y_t\mid x)\sum_{x'}T(x\mid x',\pi_A,d_{t-1})b_{t-1}^D(x')
    }{
      \sum_{\bar x}O(y_t\mid\bar x)
      \sum_{x'}T(\bar x\mid x',\pi_A,d_{t-1})b_{t-1}^D(x')
    }.

Writing the reciprocal denominator as ``eta`` produces exactly the Bayesian
filter used by :func:`bayesian_belief_update`.

**3. Attacker softmax.** The softmax policy is not arbitrary. It is the unique
solution of an entropy-regularized choice problem. Given attacker-visible
expected action values ``Q(a)``, solve

.. math::

    \max_{\pi\in\Delta(\mathcal A)}
      \left[\sum_a\pi(a)Q(a)+\tau_A H(\pi)\right],
      \qquad
      H(\pi)=-\sum_a\pi(a)\log\pi(a).

Introduce multiplier ``mu`` for ``sum_a pi(a)=1``. The first-order condition
for each action is

.. math::

    Q(a)-\tau_A(\log\pi(a)+1)+\mu=0.

Rearranging gives ``pi(a)=K exp(Q(a)/tau_A)``, where ``K`` is constant across
actions. Normalization proves

.. math::

    \pi_A(a\mid h_t^A)=
      \frac{\exp(Q_A(b_t^A,h_t^A,a)/\tau_A)}
      {\sum_{a'}\exp(Q_A(b_t^A,h_t^A,a')/\tau_A)}.

Thus the temperature is an explicit bounded-rationality or exploration
parameter. As ``tau_A`` approaches zero the attacker approaches a greedy best
response; as it grows, the policy approaches uniform exploration. Crucially,
``Q`` is conditioned on attacker information. Substituting hidden true node
values would solve a different, full-information game.

**4. Stackelberg containment objective.** For a fixed defender policy, a
rational follower selects an attacker policy from

.. math::

    BR_A(\pi_D)=\arg\max_{\pi_A\in\Pi(h_t^A)}J_A(\pi_A,\pi_D).

The defender pays both compromise damage and legitimate operational impact, so
its loss against an attacker policy is

.. math::

    J_D(\pi_D,\pi_A;b_t^D)=
      E_{X_t\sim b_t^D}^{\pi_D,\pi_A}\left[
        \sum_{k=t}^{H}\gamma^{k-t}
        \left(
          \sum_v I_v n_{v,k}+\lambda C_{sys}(k)
        \right)
      \right].

In a leader-follower game the defender anticipates the follower's best response.
Substituting ``BR_A(pi_D)`` for the follower policy and minimizing over the
leader's policy proves

.. math::

    \pi_D^*(b_t^D)=\arg\min_{\pi_D}
      J_D(\pi_D,BR_A(\pi_D);b_t^D).

The compromise indicator ``n[v,k]`` is one only on first compromise, so summing
it proves that cycles cannot create artificial repeated reward. The
``C_sys`` expression follows from the explicit additive assumption that active
node outages, active link outages, and action changes contribute separable
operational costs. If real dependencies are non-additive, this term must be
replaced by a measured service-impact function; the Bayes and Stackelberg
derivations remain unchanged.

For a finite graph, finite horizon, and finite action sets, allowing mixed
policies makes each policy space a compact probability simplex. Expected
payoffs are continuous, so a follower best response exists and the leader's
minimum exists after specifying how follower ties are resolved. This establishes
existence within the stated model. It does not claim that the chosen priors,
detection likelihoods, or impact costs are empirically correct; those must be
estimated and validated for the deployment.

The expectation starts from the defender's posterior belief, rather than from
a falsely certain entry node. This file supplies posterior inference, belief
updates, marginals, softmax action probabilities, and payoff accounting. A
complete equilibrium solver is deliberately not hard-coded: its policy spaces,
transition dynamics, detection model, and planning horizon are deployment-
specific and should be supplied explicitly rather than silently assumed.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Callable, Hashable, Iterable, Mapping


Node = Hashable
DirectedEdge = tuple[Node, Node]


@dataclass(frozen=True)
class HiddenIntrusionState:
    """One hypothesis about the attacker's hidden intrusion history.

    ``compromised_nodes`` includes persistent footholds, not just the current
    location. Keeping both values is necessary because the attacker may move
    away from a node while retaining access to it.
    """

    entry_node: Node
    entry_time: int
    current_node: Node
    compromised_nodes: frozenset[Node]


@dataclass(frozen=True)
class ContainmentAction:
    """Defensive actions active during one timestep."""

    quarantined_nodes: frozenset[Node] = frozenset()
    cut_edges: frozenset[DirectedEdge] = frozenset()


def _nonnegative_finite(value: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a non-negative finite number")
    converted = float(value)
    if not math.isfinite(converted) or converted < 0:
        raise ValueError(f"{label} must be a non-negative finite number")
    return converted


def _positive_temperature(temperature: float) -> float:
    converted = _nonnegative_finite(temperature, "temperature")
    if converted == 0:
        raise ValueError("temperature must be positive")
    return converted


def _normalized(weights: Mapping[Any, float]) -> dict[Any, float]:
    checked = {
        key: _nonnegative_finite(value, f"weight for {key!r}")
        for key, value in weights.items()
    }
    total = math.fsum(checked.values())
    if total <= 0:
        raise ValueError("the supplied evidence has zero total probability")
    return {key: value / total for key, value in checked.items()}


def infer_first_alert_posterior(
    scenarios: Iterable[HiddenIntrusionState],
    *,
    entry_prior: Mapping[tuple[Node, int], float],
    trajectory_likelihood: Callable[[HiddenIntrusionState], float],
    detection_likelihood: Callable[[HiddenIntrusionState], float],
) -> dict[HiddenIntrusionState, float]:
    """Infer hidden entry scenarios after the first alert.

    The returned probability for scenario ``x=(e,tau,v,C)`` is proportional to

    ``entry_prior[e,tau] * trajectory_likelihood(x) * detection_likelihood(x)``.

    The detection callable should evaluate the actual alert. For example, when
    an alert is observed at ``D``, it might give high likelihood to scenarios
    where ``D`` is compromised, but it need not require the attacker's current
    node or original entry node to equal ``D``.
    """
    unnormalized: dict[HiddenIntrusionState, float] = {}
    for state in scenarios:
        prior = _nonnegative_finite(
            entry_prior.get((state.entry_node, state.entry_time), 0.0),
            "entry prior",
        )
        trajectory = _nonnegative_finite(trajectory_likelihood(state), "trajectory likelihood")
        detection = _nonnegative_finite(detection_likelihood(state), "detection likelihood")
        unnormalized[state] = unnormalized.get(state, 0.0) + prior * trajectory * detection
    return _normalized(unnormalized)


def bayesian_belief_update(
    prior: Mapping[HiddenIntrusionState, float],
    possible_next_states: Iterable[HiddenIntrusionState],
    *,
    transition_probability: Callable[[HiddenIntrusionState, HiddenIntrusionState], float],
    observation_likelihood: Callable[[HiddenIntrusionState], float],
) -> dict[HiddenIntrusionState, float]:
    """Perform one finite-state Bayesian filter update.

    Attacker policy and the previous containment action belong inside the
    supplied transition model. The current alert, detection delay, and sensor
    reliability belong inside the observation model.
    """
    normalized_prior = _normalized(prior)
    next_states = list(possible_next_states)
    unnormalized: dict[HiddenIntrusionState, float] = {}
    for next_state in next_states:
        predicted = math.fsum(
            probability
            * _nonnegative_finite(
                transition_probability(previous_state, next_state),
                "transition probability",
            )
            for previous_state, probability in normalized_prior.items()
        )
        observation = _nonnegative_finite(
            observation_likelihood(next_state),
            "observation likelihood",
        )
        unnormalized[next_state] = predicted * observation
    return _normalized(unnormalized)


def attacker_action_probabilities(
    expected_action_values: Mapping[Hashable, float],
    *,
    temperature: float = 1.0,
) -> dict[Hashable, float]:
    """Softmax attacker-visible expected Q-values into a mixed policy.

    These values must be computed from information available to the attacker.
    Passing the true value of unknown destination nodes would violate the
    partial-information assumption.
    """
    if not expected_action_values:
        return {}
    temperature = _positive_temperature(temperature)
    logits: dict[Hashable, float] = {}
    for action, value in expected_action_values.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"expected value for action {action!r} must be finite")
        logit = float(value) / temperature
        if not math.isfinite(logit):
            raise ValueError(f"expected value for action {action!r} must be finite")
        logits[action] = logit
    maximum = max(logits.values())
    weights = {action: math.exp(logit - maximum) for action, logit in logits.items()}
    total = math.fsum(weights.values())
    return {action: weight / total for action, weight in weights.items()}


def compromise_marginal(
    posterior: Mapping[HiddenIntrusionState, float],
) -> dict[Node, float]:
    """Return ``P(node is already compromised | all defender evidence)``."""
    belief = _normalized(posterior)
    marginal: dict[Node, float] = {}
    for state, probability in belief.items():
        for node in state.compromised_nodes:
            marginal[node] = marginal.get(node, 0.0) + probability
    return marginal


def location_marginal(
    posterior: Mapping[HiddenIntrusionState, float],
) -> dict[Node, float]:
    """Return ``P(attacker is currently at node | all defender evidence)``."""
    belief = _normalized(posterior)
    marginal: dict[Node, float] = {}
    for state, probability in belief.items():
        node = state.current_node
        marginal[node] = marginal.get(node, 0.0) + probability
    return marginal


def entry_marginal(
    posterior: Mapping[HiddenIntrusionState, float],
) -> dict[Node, float]:
    """Return ``P(node was the original entry point | defender evidence)``."""
    belief = _normalized(posterior)
    marginal: dict[Node, float] = {}
    for state, probability in belief.items():
        node = state.entry_node
        marginal[node] = marginal.get(node, 0.0) + probability
    return marginal


def attacker_discounted_value(
    newly_compromised_by_time: Mapping[int, Iterable[Node]],
    node_importance: Mapping[Node, float],
    *,
    discount: float = 1.0,
    start_time: int = 0,
) -> float:
    """Calculate ``J_A`` while rewarding every node at most once."""
    discount = _nonnegative_finite(discount, "discount")
    if discount > 1:
        raise ValueError("discount must be between zero and one")
    seen: set[Node] = set()
    value = 0.0
    for timestep in sorted(newly_compromised_by_time):
        if timestep < start_time:
            raise ValueError("compromise time cannot be earlier than start_time")
        for node in newly_compromised_by_time[timestep]:
            if node in seen:
                continue
            if node not in node_importance:
                raise ValueError(f"missing importance for node {node!r}")
            importance = _nonnegative_finite(node_importance[node], f"importance for {node!r}")
            value += (discount ** (timestep - start_time)) * importance
            seen.add(node)
    return value


def containment_impact(
    action: ContainmentAction,
    *,
    node_availability_cost: Mapping[Node, float],
    edge_availability_cost: Mapping[DirectedEdge, float],
    previous_action: ContainmentAction | None = None,
    switching_penalty: float = 0.0,
) -> float:
    """Calculate one timestep of legitimate operational impact ``C_sys``."""
    impact = 0.0
    for node in action.quarantined_nodes:
        if node not in node_availability_cost:
            raise ValueError(f"missing availability cost for node {node!r}")
        impact += _nonnegative_finite(
            node_availability_cost[node],
            f"availability cost for node {node!r}",
        )
    for edge in action.cut_edges:
        if edge not in edge_availability_cost:
            raise ValueError(f"missing availability cost for edge {edge!r}")
        impact += _nonnegative_finite(
            edge_availability_cost[edge],
            f"availability cost for edge {edge!r}",
        )

    penalty = _nonnegative_finite(switching_penalty, "switching penalty")
    if previous_action is not None and penalty:
        changed_nodes = action.quarantined_nodes.symmetric_difference(
            previous_action.quarantined_nodes
        )
        changed_edges = action.cut_edges.symmetric_difference(previous_action.cut_edges)
        impact += penalty * (len(changed_nodes) + len(changed_edges))
    return impact


def defender_loss(
    expected_attacker_value: float,
    system_impact_by_time: Mapping[int, float],
    *,
    operational_weight: float = 1.0,
    discount: float = 1.0,
    start_time: int = 0,
) -> float:
    """Combine expected compromise damage and discounted operational impact.

    This is the numerical payoff ``J_D`` minimized by the outer Stackelberg
    problem after an attacker best-response model has supplied the expected
    compromise value.
    """
    loss = _nonnegative_finite(expected_attacker_value, "expected attacker value")
    weight = _nonnegative_finite(operational_weight, "operational weight")
    discount = _nonnegative_finite(discount, "discount")
    if discount > 1:
        raise ValueError("discount must be between zero and one")
    discounted_impact = 0.0
    for timestep, impact in system_impact_by_time.items():
        if timestep < start_time:
            raise ValueError("impact time cannot be earlier than start_time")
        discounted_impact += (
            discount ** (timestep - start_time)
        ) * _nonnegative_finite(impact, f"system impact at time {timestep}")
    return loss + weight * discounted_impact
