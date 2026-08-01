import json
import math
import tempfile
import unittest
from pathlib import Path

from graph_agent import GraphProbabilityAgent, softmax_edge_probabilities
from graph_agent.io import transform_graph, transform_graph_file


class GraphProbabilityTests(unittest.TestCase):
    def test_softmax_normalizes_each_sources_outgoing_edges(self):
        result = softmax_edge_probabilities(
            {"A": 2, "B": 5, "C": 3},
            [("A", "B"), ("A", "C"), ("C", "A")],
        )
        self.assertAlmostEqual(sum(edge.probability for edge in result if edge.source == "A"), 1.0)
        self.assertEqual(sum(edge.probability for edge in result if edge.source == "C"), 1.0)

    def test_edges_are_strictly_directional(self):
        result = GraphProbabilityAgent(
            {"A": 2, "B": 5, "C": 3},
            [("A", "B"), ("A", "C"), ("C", "A")],
        ).run()
        pairs = [(edge.source, edge.target) for edge in result]
        self.assertEqual(pairs, [("A", "B"), ("A", "C"), ("C", "A")])
        self.assertNotIn(("B", "A"), pairs)

    def test_higher_importance_target_has_higher_probability(self):
        result = softmax_edge_probabilities(
            {"A": 2, "B": 5, "C": 3},
            [("A", "B"), ("A", "C")],
        )
        probabilities = {edge.target: edge.probability for edge in result}
        self.assertGreater(probabilities["B"], probabilities["C"])

    def test_large_values_do_not_overflow(self):
        result = softmax_edge_probabilities(
            {"A": 0, "B": 1_000_000, "C": 999_999},
            [("A", "B"), ("A", "C")],
        )
        self.assertTrue(all(math.isfinite(edge.probability) for edge in result))
        self.assertAlmostEqual(sum(edge.probability for edge in result), 1.0)

    def test_rejects_undirected_input(self):
        with self.assertRaisesRegex(ValueError, "only directed graphs"):
            transform_graph(
                {"directed": False, "nodes": {"A": 1, "B": 2}, "edges": [["A", "B"]]}
            )

    def test_rejects_unknown_nodes(self):
        with self.assertRaisesRegex(ValueError, "unknown node"):
            softmax_edge_probabilities({"A": 1}, [("A", "B")])

    def test_file_transformation(self):
        graph = {
            "nodes": {"A": 2, "B": 5, "C": 3},
            "edges": [["A", "B"], ["A", "C"], ["C", "A"]],
        }
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "graph.json"
            output_path = Path(directory) / "result.json"
            input_path.write_text(json.dumps(graph), encoding="utf-8")
            result = transform_graph_file(input_path, output_path)
            self.assertEqual(len(result["transitions"]), 3)
            self.assertEqual(json.loads(output_path.read_text()), result)


if __name__ == "__main__":
    unittest.main()
