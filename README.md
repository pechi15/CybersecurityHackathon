# Directed Graph Probability Agent

A dependency-free Python agent that converts integer node importance scores into probabilities on a directed graph.

For each node `u`, the agent applies softmax independently across the importance scores of the nodes reached by `u`'s outgoing edges:

```text
P(u → v) = exp(importance[v] / temperature)
           ───────────────────────────────────────
           Σ exp(importance[w] / temperature), for every u → w
```

Edges are strictly directional. `A → B` does not imply `B → A`. If both directions exist, they must both be declared. Sink and isolated nodes have no outgoing probabilities.

The implementation subtracts the largest logit before exponentiating, preventing overflow for very large importance values.

## Usage

Python 3.9 or newer is required. There are no runtime dependencies.

Create a graph file:

```json
{
  "nodes": {
    "A": 2,
    "B": 5,
    "C": 3
  },
  "edges": [
    ["A", "B"],
    ["A", "C"],
    ["C", "A"]
  ]
}
```

Run the agent:

```bash
python3 -m graph_agent graph.json -o probability-graph.json
```

Output:

```json
{
  "directed": true,
  "temperature": 1.0,
  "nodes": {"A": 2, "B": 5, "C": 3},
  "transitions": [
    {"source": "A", "target": "B", "probability": 0.8807970779778823},
    {"source": "A", "target": "C", "probability": 0.11920292202211755},
    {"source": "C", "target": "A", "probability": 1.0}
  ]
}
```

The two probabilities leaving `A` sum to 1. Because `B` has no outgoing edges, it has no transition. `C` has only one outgoing edge, so `P(C → A) = 1`.

### Temperature

Use a temperature below `1` to favor higher-importance targets more strongly, or above `1` to flatten the distribution:

```bash
python3 -m graph_agent graph.json -o result.json --temperature 2
```

The input can optionally contain `"directed": true`. Explicitly undirected input is rejected.

## Python API

```python
from graph_agent import GraphProbabilityAgent

agent = GraphProbabilityAgent(
    nodes={"A": 2, "B": 5, "C": 3},
    edges=[("A", "B"), ("A", "C"), ("C", "A")],
)

for edge in agent.run():
    print(edge.source, edge.target, edge.probability)
```

## Containment game model

[`graph_agent/containment_game.py`](graph_agent/containment_game.py) documents
the partially observable Stackelberg formulation for containment when the
detected node may not be the attacker's original entry point. It includes
executable reference functions for first-alert posterior inference, sequential
Bayesian belief updates, defender marginals, attacker mixed strategies, system
impact, and discounted attacker/defender payoffs.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
