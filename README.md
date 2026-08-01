# Cybersecurity Containment Graph

Cybersecurity Containment Graph is an incident-response decision-support system for answering a difficult question:

> An alert appeared at one system, but the attacker may have entered earlier and moved elsewhere. Which directed connections or systems should we isolate to reduce expected compromise damage without causing unnecessary operational disruption?

The project combines asset topology, importance scoring, probabilistic attacker behavior, Bayesian intrusion inference, and impact-aware containment planning in one Python codebase. The Streamlit dashboard makes the result inspectable; it does not automatically enforce a network change.

This repository is a simulation and decision-support prototype. Its bundled probabilities, priors, costs, and observations are synthetic; no recommendation should be treated as a calibrated breach forecast or executed without an authorized human review.

## What the system does

Given a directed infrastructure graph and an alert location, the system:

1. Scores the security importance of every asset.
2. Separates an attacker's choice of an edge from the chance that traversal succeeds.
3. Generates bounded histories in which the attacker may have entered before the detected node or moved after the alert was generated.
4. Uses Bayes' rule to infer entry-point, current-location, and compromise probabilities.
5. Simulates the partially informed attacker's response after proposed cuts.
6. Evaluates combinations of node quarantines and directed edge cuts.
7. Selects the lowest-loss plan within a declared finite action budget.
8. Reports expected breach reduction, operational impact, containment coverage, and the exact scope of the optimization.

```text
Asset topology + alert
          │
          ▼
 Importance and exploit-success model
          │
          ▼
 Bounded hidden intrusion histories
          │
          ▼
 Bayesian defender belief
          │
          ▼
 Attacker softmax response to each candidate plan
          │
          ▼
 Breach loss + operational impact
          │
          ▼
 Bounded optimal containment plan
```

## Threat model

- The network is a directed graph. `A → B` does not imply `B → A`.
- The defender knows the modeled topology but does not know the attacker's entry node, entry time, current node, or complete compromised footprint.
- The attacker observes its current node and previously visited systems, not the full network or the true value of unseen destinations.
- A detected node is evidence, not a guaranteed entry point or current location.
- Compromised nodes can remain footholds after the attacker moves.
- Containment has a legitimate availability cost and always requires human approval.

## Quick start

Python 3.10 or newer is required.

### macOS or Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run app.py
```

### Windows PowerShell

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

The dashboard starts with a flagship enterprise incident and includes smaller focused scenarios; it can also read scenarios from one configured Supabase workspace. Every source feeds the same Bayesian inference and containment planner. Choose a dataset, alert location, response posture, and action budget. The posture provides a clear operational choice:

- **Containment first** accepts more disruption to reduce modeled spread;
- **Balanced** weighs security and continuity evenly;
- **Protect operations** requires stronger risk reduction before selecting disruptive controls.

Attacker temperature `τ`, entry lookback, telemetry delay, and planning horizon are available under **Advanced model settings**. The network tab provides:

- a left-to-right directed topology with infrastructure-specific node shapes, wrapped names, parallel-link separation, pan, zoom, and fit controls;
- compact annotations by default, with complete relationship labels and residual percentages behind **Show full graph annotations**;
- `D1`, `D2`, and subsequent labels that map the recommended cuts and quarantines to the graph;
- an optional contained-segment boundary around quarantined assets and assets whose material baseline reachability falls to zero;
- an optional blue availability mesh for managed, non-quarantined assets connected by relationships that remain after the selected cuts; its low-crossing backbone is a display aid, not a second optimizer;
- four display filters: the full model decision, contained or blocked assets, still-operational services, and the residual attack graph.

These view filters do not recalculate the plan. The **Decision model** tab documents the equations and the current objective trace. Switching datasets rebuilds the topology and posterior; response settings remain in place, while an alert node missing from the new graph resets to that dataset's default.

## Included demonstration datasets

| Dataset | Attack theme | Default alert | Purpose |
|---|---|---|---|
| **Flagship enterprise compromise** | Multi-vector enterprise intrusion | CI orchestrator | Main example with 38 assets, 77 directed links, four entry families, and identity, delivery, cloud, SaaS, data, recovery, and factory routes toward seven crown jewels |
| Cloud privilege escalation | Identity compromise | Contractor identity | Federation, privileged cloud roles, control-plane access, and audit-log defense |
| Branch-office ransomware | Ransomware | Finance laptop | File-share encryption, ERP propagation, and immutable-backup protection |
| Malicious open-source dependency | Software supply chain | Compromised package | Source, build, registry, production, database, and secret-vault exposure |

These are synthetic scenarios for exercising the model, not calibrated breach forecasts. Their topology values, priors, and costs should be replaced with organization-specific evidence before operational use.

## One probability model, three different quantities

The code deliberately avoids calling every edge number “the probability.” For a directed edge `u → v`:

### 1. Attacker choice probability

The shared softmax primitive converts expected action values into an entropy-regularized mixed policy:

```text
                       exp(Q_A(b, h, a) / τ)
P(choose a | h) = ─────────────────────────
                   Σ exp(Q_A(b, h, a′) / τ)
```

`Q_A` must be based on attacker-visible information, not hidden true target importance. The repository uses the softmax in two explicitly different contexts:

- `graph_agent/core.py` and `full_information_transitions()` provide the original defender-side graph transform. They softmax true target importance independently over each source node's outgoing directed edges, so each source's choice probabilities sum to one.
- The containment rollout treats every previously compromised node as a persistent foothold and chooses one attempted edge per timestep across the complete feasible foothold action set. In the current opaque-destination surrogate, every unvisited asset receives the mean normalized importance of all unvisited assets, while revisiting an already compromised target receives zero immediate value. Indistinguishable unseen destinations therefore receive equal choice probability.

The global mean is a deliberately simple prior supplied by the model, not knowledge that the attacker has discovered the complete topology.

The softmax follows from maximizing expected action value plus an entropy term:

```text
max  Σ π(a)Q(a) + τH(π)
 π
```

The first-order condition gives `π(a) ∝ exp(Q(a)/τ)`.

### 2. Exploit-success probability

`Relationship.attack_probability` in the JSON is retained for compatibility but semantically represents:

```text
P(success | edge attempted)
```

It is an independent topology estimate and does not need to sum to one across outgoing edges. In code it is also exposed as `Relationship.success_probability`.

### 3. Effective transition probability

Choice and exploit success remain separate. Their product is the probability of moving over a particular edge during one attempt:

```text
P(move u→v | h) = P(choose u→v | h) × P(success | u→v attempted)
```

In the original per-source transform, effective outgoing movement probabilities can sum to less than one. In the containment rollout, choice probability sums to one across the feasible persistent-foothold actions. In both cases, failed-attempt mass leaves the compromised footprint unchanged and consumes one modeled timestep.

## Importance rubric

| Factor | Weight | Scale |
|---|---:|---:|
| Business criticality | 30% | 0–5 |
| Data sensitivity | 20% | 0–5 |
| Availability requirement | 15% | 0–5 |
| Dependency influence | 15% | Calculated |
| Irreplaceability | 10% | 0–5 |
| Privilege level | 10% | 0–5 |

The result is normalized to `0–100` and represents damage if the asset is compromised.

Operational containment uses separate costs:

- `quarantine_cost`: impact of isolating a node, `0–5`;
- `disruption_cost`: impact of cutting a relationship;
- if `quarantine_cost` is absent, the MVP transparently uses `0.7 × availability_requirement + 0.3 × business_criticality` as a proxy.

Keeping these values separate allows a system to be security-sensitive, operationally essential, both, or neither.

## Uncertain entry and delayed detection

The hidden intrusion state is:

```text
X_t = (entry node, entry time, current node, compromised set)
```

For an alert observed at node `D`, the first-alert posterior is:

```text
P(E=e, T₀=τ, V_t=v, C_t=C | alert at D)
  ∝ P(alert at D | v, C)
    × P(v, C | e, τ, attacker policy)
    × P(e, τ)
```

The dashboard convenience model generates bounded simple histories leading into `D` and optional suffixes after `D` to model delayed telemetry. This means:

```text
entry node ≠ detected node ≠ current node
```

is allowed. Posterior outputs include:

```text
P(node was entry)
P(attacker is currently at node)
P(node is already compromised)
```

The convenience model's global detection-rate factor is identical for every candidate history and therefore cancels during posterior normalization. Telemetry-delay decay does change relative history weights. Production sensor reliability must be represented with state- or sensor-specific detection likelihoods through the lower-level inference primitive.

The complete Bayes derivation, recursive belief update, entropy-softmax proof, and Stackelberg derivation are documented beside executable reference functions in [graph_agent/containment_game.py](graph_agent/containment_game.py).

## Containment objective

For a candidate static containment action `d`, the planner estimates future first-compromise loss over a finite horizon. A node earns attacker value only on its first compromise, so cycles cannot manufacture repeated reward.

For the dashboard's static decision window, system impact is modeled as:

```text
C_sys(d) = Σ node quarantine costs + Σ directed edge-cut costs
```

The implemented normalized defender objective is:

```text
                 expected compromise loss under d
J_D(d) = ─────────────────────────────────────────────────
                      total modeled importance

                         system impact of d
         + λ × ─────────────────────────────────────
                 maximum modeled containment impact
```

The attacker re-computes its softmax response for every candidate defender action. The planner enumerates all feasible combinations up to the configured action limit and chooses:

```text
d* = argmin J_D(d)
      d
```

This is a finite-horizon quantal-response Stackelberg approximation. It is exact only among the generated candidate operations and combinations within the action budget. The current candidate generator includes up to three sufficiently likely compromised-node quarantines and then ranks blockable attack edges reachable within the planning horizon, capped by the scenario's candidate limit. It is not a claim of a global infinite-horizon equilibrium or a classical minimum cut.

The plan also reports strict-containment coverage across posterior scenarios. Strict containment means no persistent foothold in a modeled hidden state can structurally reach a node outside that state's already-compromised footprint after the action. This coverage check is not probability- or horizon-weighted; it is a stronger structural reachability test on the filtered attack graph. A risk-balanced plan can intentionally have lower coverage when the operational cost of stricter containment is too high.

## Python API

```python
from src import ContainmentGraph, ContainmentPlanner

graph = ContainmentGraph.from_json("data/sample_topology.json")
planner = ContainmentPlanner(graph)

belief = planner.infer_incident(
    "source-control",
    max_history=4,
    max_detection_delay=1,
)

plan = planner.plan(
    belief,
    horizon=4,
    temperature=0.25,
    operational_weight=0.5,
    max_actions=3,
)

print(belief.entry_probability)
print(belief.location_probability)
print(plan.action_rows())
print(plan.risk_reduction_percent)
print(plan.optimality_scope)
```

The original JSON-to-softmax CLI remains available as the shared full-information probability primitive:

```bash
python -m graph_agent graph.json -o probability-graph.json
```

The CLI input is intentionally smaller than the infrastructure scenario schema. It accepts numeric node importance values and directed endpoint pairs:

```json
{
  "directed": true,
  "temperature": 1.0,
  "nodes": {"A": 2, "B": 5, "C": 3},
  "edges": [["A", "B"], ["A", "C"], ["C", "A"]]
}
```

It writes `source`, `target`, and per-source softmax `probability` records. The richer files under `data/` cannot be passed directly to this CLI because they store scoring factors and relationship objects rather than precomputed importance values and endpoint pairs.

## Topology data

Each JSON file has scenario metadata plus directed nodes and edges:

```json
{
  "scenario": {
    "id": "supply_chain_compromise",
    "name": "Malicious open-source dependency",
    "description": "A malicious package reaches the delivery chain.",
    "default_detected": "oss-package",
    "source": "local-dataset"
  }
}
```

`default_detected` is the preferred field because it is only a UI starting point. The incoming datasets' `default_compromised` field is accepted as a legacy alias; neither field asserts that the alert node was the entry point. `id` is the stable persistence key, while `name` is the display label. Keep both IDs and names unique within a local catalog or Supabase workspace.

Nodes contain business and technical properties:

```json
{
  "id": "source-control",
  "name": "Source Control",
  "kind": "saas",
  "business_function": "Software delivery",
  "business_criticality": 4,
  "data_sensitivity": 4,
  "availability_requirement": 4,
  "irreplaceability": 4,
  "privilege_level": 4,
  "vulnerability_score": 2.4,
  "exposure": 4,
  "quarantine_cost": 4,
  "crown_jewel": false
}
```

Directed relationships contain attack and operational properties:

```json
{
  "source": "source-control",
  "target": "ci-runner",
  "relationship": "triggers",
  "attack_probability": 0.67,
  "blockable": true,
  "disruption_cost": 2,
  "protocol": "Webhook"
}
```

Only `administers`, `authenticates_to`, `can_connect_to`, `controls`, `replicates_to`, `supplies_code_to`, `triggers`, and `trusts` participate in the attack graph. The engine also omits attack-capable relationships whose conditional success probability is below `0.05`. Other operational relationships remain available to scoring and visualization but do not permit attacker traversal. When several attack relationships share the same ordered source/target pair, the current attack graph retains the one with the highest conditional success probability.

## Project structure

```text
app.py                              Unified Streamlit dashboard
data/sample_topology.json           Flagship enterprise demonstration topology
data/scenarios/                     Additional incident datasets
graph_agent/core.py                 Shared directed softmax primitive
graph_agent/containment_game.py     Formula derivations and game primitives
graph_agent/cli.py                  JSON probability CLI
src/models.py                       Asset and relationship validation
src/graph_engine.py                 Topology, scoring, paths, and blast radius
src/containment_planner.py          Bayesian belief adapter and bounded optimizer
src/datasets.py                     Local scenario discovery and validation
src/triage.py                       Post-containment workflow and simulation executor
src/integrity.py                    Integrity manifests and Merkle comparison
src/triage_integrations.py          Vendor/executor contracts and local rollout helper
src/supabase_store.py               Workspace-scoped graph persistence adapter
src/triage_store.py                 Redacted triage persistence adapter
scripts/triage_demo.py              Non-interactive triage replay
scripts/supabase_sync.py            Trusted scenario list/push/pull CLI
modal_triage.py                     Optional network-blocked static artifact function
supabase/schema.sql                 Experimental persistence schema draft
.streamlit/secrets.toml.example     Server-side connection template
tests/                              Unit, integration, and dashboard tests
```

`src` and `graph_agent` are installed together by `pyproject.toml`; they are two layers of the same system, not competing implementations.

## Post-containment triage agent

The **Post-containment triage** tab implements an analyst-driven,
simulation-first deny/deceive/devalue/recover workflow. It does not infer that
containment has been verified merely because the graph planner produced a plan:
the demo analyst must preserve an evidence checkpoint and explicitly confirm
containment before assessment and proposals are enabled. It then replays
fixture observations, estimates what the attacker may have learned, surfaces
modeled integrity changes, and ranks reversible response actions. Every
execution requires explicit analyst approval, and the dashboard uses the
in-memory `SimulationResponseExecutor`, which has no external side effects.

The deterministic core in `src/triage.py` provides:

- The incident state machine and hard evidence/containment gates
- Noisy-OR knowledge inference over graph reachability and sensor evidence
- MITRE-tactic evidence timelines, integrity manifests, and Merkle roots
- Expected-loss action ranking, bounded greedy bundles, and entropy-based canary placement
- Approval, idempotency, simulated execution, verification, and analyst-only closure

Run a non-interactive replay with:

```bash
python scripts/triage_demo.py data/scenarios/supply_chain_compromise.json
```

The scenario fixtures include modeled observations, attacker-knowledge ground
truth, and integrity findings. They contain no credentials or malware.

### Integration status and boundaries

The local application and fixtures require no sponsor credentials. The current
repository contains integration contracts and prototypes, not turnkey live
connectors:

| Component | Implemented in this repository | Not implemented here |
|---|---|---|
| Azure Defender/Sentinel | `AzureDefenderSignalSource` normalizes redacted events supplied by an injected callable | Authentication, polling, webhooks, and a production Azure transport |
| Ossprey Security | `OsspreySignalSource` uses the same hashed, redacted event contract | Authenticated vendor API access and automatic topology enrichment |
| Overmind | `OvermindObservationSource` accepts redacted observations from an injected callable | Live dependency discovery, change-risk queries, and graph synchronization |
| Azure response | `AzureManagedIdentityExecutor` defines preview, submit, and verification boundaries; it is disabled by default and allowlists three reversible action types | Azure hosting, managed-identity/RBAC configuration, and wiring into the Streamlit demo |
| Modal | `modal_triage.py` defines one network-blocked static artifact-analysis function; `LocalMonteCarloBackend` runs deterministic rollouts locally | Streamlit hosting, remote graph workers, artifact acquisition, and production orchestration |
| Supabase | Tested Python adapter contracts for workspace-scoped topology reads/replacement and redacted triage writes | A production-ready combined migration and end-user authentication in the app |
| Cursor | Development tooling only | Any production runtime role |

The optional Modal function validates an uploaded byte string against its SHA-256
and extracts bounded printable strings and ZIP metadata. It does not execute the
artifact:

```powershell
pip install -e ".[modal]"
modal deploy modal_triage.py
```

Raw evidence, malware, signed evidence URLs, and secrets must remain in Azure.
If Supabase is used, it should hold only sanitized control-plane metadata,
hashes, and unsigned evidence pointers. Modal must never receive Azure action
credentials or production secrets. Defensive decoys are modeled as inert,
non-privileged, egress-blocked, time-limited records on defender-owned assets.
The included application does not contact or modify attacker infrastructure.

## Tests

Install test and dashboard dependencies, then run the complete suite:

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

`python -m unittest discover -s tests -v` also runs the 14 legacy
`unittest.TestCase` tests, but it does not collect the full pytest suite.

## Optional Supabase persistence (experimental)

`SupabaseGraphStore` implements workspace-scoped scenario listing, paginated
graph loading, and atomic replacement through a `replace_graph_scenario` RPC.
The sidebar's **Supabase** topology source only reads. Separately, the
dashboard's **Supabase** tab currently exposes explicit buttons that call graph
replacement and redacted triage-case writes using the configured backend key.
Because the app has no end-user authentication or authorization prompt, do not
enable those controls on an untrusted deployment.

The included [supabase/schema.sql](supabase/schema.sql) is currently a schema
design draft, not a deployable one-shot migration. It contains an invalid extra
primary-key declaration on `workspaces` and later reuses `incidents`,
`observations`, and `belief_snapshots` for an incompatible triage schema.
`CREATE TABLE IF NOT EXISTS` cannot reconcile those definitions. Do **not** run
the file unmodified against a Supabase project. Split the graph-analysis and
triage tables into compatible, versioned, workspace-scoped migrations before
enabling either dashboard write button.

The following configuration and CLI commands describe the implemented adapter
contract and are usable only after a compatible reviewed schema has been
deployed:

1. Copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml`, or use server environment variables.
2. Set `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and `SUPABASE_WORKSPACE_ID`. `SUPABASE_SERVICE_ROLE_KEY` is accepted as a legacy key name by the Python adapter, but the Streamlit configuration currently expects `SUPABASE_SECRET_KEY`.
3. Install the client with `python -m pip install -e '.[supabase]'`; `requirements.txt` already includes it for the dashboard setup above.

Use the administrative CLI to synchronize scenario JSON:

```bash
python scripts/supabase_sync.py list
python scripts/supabase_sync.py push data/scenarios/ransomware_branch_office.json
python scripts/supabase_sync.py pull ransomware_branch_office exported.json
```

The graph replacement adapter sends all assets and relationships to one RPC and
supports optimistic revision checking. Its intended database contract rejects
unknown endpoints, scopes rows to the configured workspace, and pins a scenario
once an analysis incident references it. The current app does not persist the
Bayesian containment posterior or selected containment plan. Its separate
triage-store adapter writes redacted case state only and still requires the
schema conflict above to be resolved.

The backend key remains server-side and bypasses row-level security. Never put
it in browser fields or commit `.streamlit/secrets.toml`; restrict any configured
deployment to trusted operators and one intended workspace.

## Current limits

- The sample priors, sensor likelihoods, costs, and success probabilities are demonstration estimates, not calibrated production values.
- Hidden histories are bounded and represent a single traversal footprint; branching attacker control is future work.
- The optimizer commits to a static action set for a finite horizon rather than solving every adaptive policy.
- Previously compromised nodes are treated as persistent active footholds unless quarantined; credential revocation and loss of access are not yet modeled as separate actions.
- The attack graph currently chooses one attack relationship for a repeated source/target pair.
- Candidate counts are capped to keep dashboard interaction responsive.
- The availability mesh treats every non-cut relationship between managed,
  non-quarantined assets as operationally available; it is a visualization, not
  a service-health or dependency-failure simulation.
- Supabase adapters are implemented and unit tested against fake clients, but
  the bundled combined SQL draft must be corrected before deployment.
- Suggested actions must be reviewed by a human and translated into real controls through an authorized response process.

## Roadmap

1. Split and repair the Supabase schema as versioned, workspace-scoped migrations; add authenticated operator authorization before exposing writes.
2. Add CSV/JSON import and an analyst form for nodes and connections.
3. Connect the read-only Azure, Overmind, and Ossprey contracts to licensed test environments.
4. Deploy the managed-identity Azure response function and validate dry runs in a test subscription.
5. Calibrate transition and sensor likelihoods from labeled incident replays.
6. Exercise restoration, rollback, and containment-escape runbooks with responders.
