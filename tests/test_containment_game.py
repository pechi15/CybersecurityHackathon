import unittest

from graph_agent.containment_game import (
    ContainmentAction,
    HiddenIntrusionState,
    attacker_action_probabilities,
    attacker_discounted_value,
    bayesian_belief_update,
    compromise_marginal,
    containment_impact,
    defender_loss,
    entry_marginal,
    infer_first_alert_posterior,
    location_marginal,
)


class ContainmentGameTests(unittest.TestCase):
    def setUp(self):
        self.entered_at_a = HiddenIntrusionState(
            entry_node="A",
            entry_time=0,
            current_node="D",
            compromised_nodes=frozenset({"A", "C", "D"}),
        )
        self.entered_at_d = HiddenIntrusionState(
            entry_node="D",
            entry_time=2,
            current_node="D",
            compromised_nodes=frozenset({"D"}),
        )

    def test_alert_at_d_does_not_force_entry_at_d(self):
        posterior = infer_first_alert_posterior(
            [self.entered_at_a, self.entered_at_d],
            entry_prior={("A", 0): 0.6, ("D", 2): 0.4},
            trajectory_likelihood=lambda state: 0.5 if state.entry_node == "A" else 0.25,
            detection_likelihood=lambda state: 0.9 if "D" in state.compromised_nodes else 0.0,
        )
        self.assertAlmostEqual(sum(posterior.values()), 1.0)
        self.assertGreater(posterior[self.entered_at_a], posterior[self.entered_at_d])
        self.assertGreater(entry_marginal(posterior)["A"], entry_marginal(posterior)["D"])

    def test_posterior_marginals_capture_earlier_footprint(self):
        posterior = {self.entered_at_a: 0.75, self.entered_at_d: 0.25}
        compromised = compromise_marginal(posterior)
        current = location_marginal(posterior)
        self.assertEqual(compromised["D"], 1.0)
        self.assertEqual(compromised["A"], 0.75)
        self.assertEqual(current, {"D": 1.0})

    def test_bayesian_update_combines_transition_and_observation(self):
        next_at_d = self.entered_at_a
        next_at_c = HiddenIntrusionState(
            entry_node="A",
            entry_time=0,
            current_node="C",
            compromised_nodes=frozenset({"A", "C"}),
        )
        posterior = bayesian_belief_update(
            {next_at_c: 1.0},
            [next_at_c, next_at_d],
            transition_probability=lambda _old, new: 0.4 if new == next_at_c else 0.6,
            observation_likelihood=lambda new: 0.1 if new == next_at_c else 0.9,
        )
        self.assertGreater(posterior[next_at_d], posterior[next_at_c])
        self.assertAlmostEqual(sum(posterior.values()), 1.0)

    def test_unseen_equal_actions_receive_equal_probability(self):
        policy = attacker_action_probabilities({"unknown-edge-1": 2.0, "unknown-edge-2": 2.0})
        self.assertEqual(policy, {"unknown-edge-1": 0.5, "unknown-edge-2": 0.5})

    def test_attacker_value_counts_each_node_once(self):
        value = attacker_discounted_value(
            {0: ["A"], 1: ["B"], 2: ["B", "C"]},
            {"A": 1, "B": 4, "C": 2},
            discount=0.5,
        )
        self.assertEqual(value, 1 + 0.5 * 4 + 0.25 * 2)

    def test_containment_impact_includes_system_and_switching_costs(self):
        previous = ContainmentAction(quarantined_nodes=frozenset({"D"}))
        action = ContainmentAction(
            quarantined_nodes=frozenset({"C", "D"}),
            cut_edges=frozenset({("C", "E")}),
        )
        impact = containment_impact(
            action,
            node_availability_cost={"C": 3, "D": 5},
            edge_availability_cost={("C", "E"): 2},
            previous_action=previous,
            switching_penalty=0.5,
        )
        self.assertEqual(impact, 3 + 5 + 2 + 0.5 * 2)

    def test_defender_loss_combines_breach_and_operational_impact(self):
        loss = defender_loss(
            10,
            {0: 4, 1: 2},
            operational_weight=2,
            discount=0.5,
        )
        self.assertEqual(loss, 10 + 2 * (4 + 0.5 * 2))


if __name__ == "__main__":
    unittest.main()
