# Cybersecurity Containment Graph

Cybersecurity Containment Graph is an incident-response decision-support system for answering a difficult question:

> An alert appeared at one system, but the attacker may have entered earlier and moved elsewhere. Which directed connections or systems should we isolate to reduce expected compromise damage without causing unnecessary operational disruption?

The project combines asset topology, importance scoring, probabilistic attacker behavior, Bayesian intrusion inference, and impact-aware containment planning in one Python codebase. The Streamlit dashboard makes the result inspectable; it does not automatically enforce a network change.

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

Python 3.9 or newer is required.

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

Attacker temperature `τ`, entry lookback, telemetry delay, and planning horizon remain available under **Advanced model settings**. The professional light interface leads with the recommended response. Its network view layers directed attack flow from left to right, uses infrastructure-specific node shapes, wraps asset names, separates parallel links, colors nodes by inferred compromise probability, and marks selected quarantines and cuts. The compact default suppresses routine relationship labels and residual percentages while retaining them on hover; **Show full graph annotations** restores every label when needed. Long attack chains are compacted into at most nine visual columns, telemetry sinks are placed after their sources, and navigation controls support pan, zoom, and fit. The default decision overlay maps numbered `D1`, `D2`, and subsequent operations to their exact nodes or edges, highlights attacker-reachable residual routes, and marks assets whose baseline reachability the decision removes. An optional dashed boundary groups every connected, fully contained segment: quarantined assets plus assets whose modeled reachability falls from a material baseline probability to zero after the decision. A separate blue available-service mesh encloses managed, non-quarantined assets and uses a low-crossing spanning backbone, making operational continuity distinct from residual attacker reachability. Analysts can switch between the decision view, only the complete contained or blocked segment, the services and relationships that remain operational, and the residual attack graph; these display filters never change the plan. The **Decision model** panel documents the implemented equations, their variables, bounded-optimality scope, calibration limits, and a live trace of the inputs and objective behind the current recommendation. Switching datasets rebuilds the topology and posterior; response settings remain in place, while an alert node that does not exist in the new graph resets to that dataset's default.

## Included demonstration datasets

| Dataset | Attack theme | Default alert | Purpose |
|---|---|---|---|
| **Flagship enterprise compromise** | Multi-vector enterprise intrusion | CI orchestrator | Main example with 38 assets, 77 directed links, four plausible entry families, seven operational zones, and routes toward seven crown jewels |
| Cloud privilege escalation | Identity compromise | Contractor identity | Federation, privileged cloud roles, control-plane access, and audit-log defense |
| Branch-office ransomware | Ransomware | Finance laptop | File-share encryption, ERP propagation, and immutable-backup protection |
| Malicious open-source dependency | Software supply chain | Compromised package | Source, build, registry, production, database, and secret-vault exposure |

These are synthetic scenarios for exercising the model, not calibrated breach forecasts. Their topology values, priors, and costs should be replaced with organization-specific evidence before operational use.

## One probability model, three different quantities

The code deliberately avoids calling every edge number “the probability.” For a directed edge `u → v`:

### 1. Attacker choice probability

The attacker selects among currently available actions using an entropy-regularized softmax:

```text
                       exp(Q_A(b, h, u→v) / τ)
P(choose u→v | h) = ─────────────────────────────
                     Σ exp(Q_A(b, h, u→w) / τ)
```

`Q_A` is an attacker-visible expected value based on its belief `b` and history `h`. It is not automatically the true target importance. In the current opaque-destination model, indistinguishable unvisited targets receive the same expected value and therefore equal initial choice probability.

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

### What Supabase deploys

Supabase is the triage agent's **control plane**, not the host for the current
Python/Streamlit application. It provides Postgres, Auth/RLS, Realtime, and the
durable analysis queue. Supabase Edge Functions use TypeScript/Deno and are a
good fit for small authenticated webhooks, but the Python UI and long-running
analysis jobs should run on Modal (or locally during development).

The Azure-disabled shared-demo topology is:

```text
Analyst browser
    -> Streamlit on Modal
        -> Supabase Auth + Postgres/RLS + Realtime

Ossprey webhook ----\
                     -> Supabase observations + triage_jobs queue
Overmind webhook ---/                 |
                                      v
                              Modal triage workers
                                      |
                                      v
                              Supabase -> live UI
```

Supabase should contain redacted case data, hashes, decisions, and unsigned
evidence references. It is not a malware sandbox or a forensic WORM store. Raw
malware, secrets, complete logs, and evidence-bearing originals belong in a
separate immutable forensic store. For the current Azure-disabled MVP, use the
included fixtures and store only sanitized metadata in Supabase.

### Deployment modes

| Mode | Components | External mutation |
|---|---|---|
| Local demo | Streamlit + scenario fixtures | None |
| Shared demo | Modal-hosted Streamlit/workers + Supabase | None; simulation only |
| Sponsor-connected shadow mode | Shared demo + read-only Ossprey/Overmind feeds | None; recommendations only |
| Approved response mode (future) | Independent policy gate + trusted executor | Explicitly approved, scoped actions only |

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

The complete Bayes derivation, recursive belief update, entropy-softmax proof, and Stackelberg derivation are documented beside executable reference functions in [graph_agent/containment_game.py](graph_agent/containment_game.py).

## Containment objective

For a candidate static containment action `d`, the planner estimates future first-compromise loss over a finite horizon. A node earns attacker value only on its first compromise, so cycles cannot manufacture repeated reward.

Per-step system impact is modeled as:

```text
C_sys(d) = Σ node quarantine costs + Σ directed edge-cut costs
```

Each sponsor has one bounded responsibility. The deterministic triage core can
still run when any sponsor integration is unavailable.

| Technology | Runtime role | Data it contributes or owns | Explicit boundary |
|---|---|---|---|
| **Supabase** | Case-management control plane | Incidents, redacted observations, beliefs, proposals, approval/audit events, Auth/RLS, Realtime, and `triage_jobs` | Does not run heavy Python analysis or untrusted artifacts; browser code never receives the secret/service key |
| **Modal** | Python application and compute plane | Streamlit hosting, seeded graph rollouts, integrity batches, and isolated analysis of approved non-secret artifacts | Artifact sandboxes receive no production action credentials and have network access disabled |
| **Overmind** | Dependency and change-risk sensor | Live cloud/Kubernetes relationships, proposed-change blast radius, and stale-graph checks before approval | Enriches topology; it is not the primary compromise detector or action executor |
| **Ossprey Security** | Software-supply-chain sensor | Malicious-package findings and package-to-repository/build/image/deployment relationships | Covers package and build risk, not general endpoint or network telemetry |
| **Cursor** | Developer tooling only | Helps teammates implement connectors, fixtures, and tests | Has no production runtime role and receives no production secrets or raw incident evidence |
| **Azure** | Disabled/optional adapter in this version | None required for the local or shared demo | Keep the adapter inert; the MVP must work without an Azure subscription or licence |

The initial MVP stays local and deterministic so it can be demonstrated without
sponsor credentials. Fixture-backed integrations replace or enrich sample JSON
without changing the core engine.

                         system impact of d
         + λ × ─────────────────────────────────────
                 maximum modeled containment impact
```

The attacker re-computes its softmax response for every candidate defender action. The planner enumerates all feasible combinations up to the configured action limit and chooses:

```text
d* = argmin J_D(d)
      d
```

This is a finite-horizon quantal-response Stackelberg approximation. It is exact among the candidate operations and action count shown in the UI; it is not a claim of a global infinite-horizon equilibrium.

The plan also reports strict-containment coverage across posterior scenarios. Strict containment means the modeled current attacker cannot reach any node outside its already-compromised footprint after the action. A risk-balanced plan can intentionally have lower coverage when the operational cost of stricter containment is too high.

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

Only relationships in the attack-capable allowlist participate in traversal. Operational dependencies can remain in the visual graph with a success probability of zero.

## Project structure

```text
app.py                              Unified Streamlit dashboard
data/sample_topology.json           Cross-cloud demonstration topology
data/scenarios/                     Additional incident datasets
src/models.py                       Assets and relationship validation
src/graph_engine.py                 Topology, scoring, paths, and blast radius
src/containment_planner.py          Belief adapter and bounded optimizer
src/datasets.py                     Local scenario discovery and validation
src/supabase_store.py               Workspace-scoped optional scenario adapter
graph_agent/core.py                 Shared directed softmax primitive
graph_agent/containment_game.py     Formula derivations and game primitives
graph_agent/cli.py                  JSON probability CLI
supabase/schema.sql                 Tenant-scoped optional persistence
scripts/supabase_sync.py            Trusted scenario list/push/pull CLI
.streamlit/secrets.toml.example     Server-side connection template
tests/                              Unit, integration, and dashboard tests
```

`src` and `graph_agent` are installed together by `pyproject.toml`; they are two layers of the same system, not competing implementations.

## Post-containment triage agent

The **Post-containment triage** tab implements the simulation-first
deny/deceive/devalue/recover workflow after the graph has contained a modeled
incident. It preserves an evidence checkpoint, verifies containment, replays
redacted Azure/Ossprey-style observations, estimates what the attacker may
have learned, detects modeled integrity changes, and ranks reversible response
actions. Every response requires explicit analyst approval and the built-in
executor has no external side effects.

The deterministic core in `src/triage.py` provides:

- The incident state machine and hard evidence/containment gates
- Noisy-OR knowledge inference over graph reachability and sensor evidence
- MITRE-tactic evidence timelines, integrity manifests, and Merkle roots
- Expected-loss action ranking, bounded greedy bundles, and entropy-based canary placement
- Approval, idempotency, simulated execution, verification, and analyst-only closure

Run a non-interactive replay with:

```powershell
python scripts/triage_demo.py data/scenarios/supply_chain_compromise.json
```

The scenario fixtures include modeled observations, attacker-knowledge ground
truth, and integrity findings. They contain no credentials or malware.

### Integration boundaries

- **Azure Defender/Sentinel:** `AzureDefenderSignalSource` accepts redacted,
  read-only events from an injected transport. `AzureManagedIdentityExecutor`
  accepts no credential, is disabled by default, and permits only approved,
  reversible v1 actions when hosted behind an Azure managed-identity function.
- **Ossprey:** `OsspreySignalSource` implements the normalized event boundary
  while authenticated vendor API access remains optional.
- **Overmind:** `OvermindObservationSource` accepts redacted blast-radius or
  dependency-change observations. The existing graph is the local fallback.
- **Supabase:** `SupabaseTriageStore` persists redacted observations, knowledge
  beliefs, proposals, approvals, and append-only action events. Apply the
  expanded `supabase/schema.sql` to create the triage tables, Realtime tables,
  and durable `triage_jobs` queue.
- **Modal:** `LocalMonteCarloBackend` provides deterministic local rollouts.
  The optional `modal_triage.py` deployment performs bounded static inspection
  in a single-use, network-blocked restricted function and never executes the
  artifact:

```powershell
pip install -e ".[modal]"
modal deploy modal_triage.py
```

Raw evidence, malware, signed evidence URLs, and secrets must remain in Azure.
Supabase holds only hashes and unsigned evidence pointers; Modal must never
receive Azure action credentials or production secrets. Defensive decoys are
inert, non-privileged, egress-blocked, time-limited, and confined to assets the
defender owns. The project does not contact or modify attacker infrastructure.

## Tests

Install test and dashboard dependencies, then run the complete suite:

```bash
pip install -r requirements-dev.txt
python -m pytest -q
python -m unittest discover -s tests -v
```

[supabase/schema.sql](supabase/schema.sql) stores workspaces and roles, multiple scenario snapshots, directed assets and relationships, incidents and observations, full-precision Bayesian belief snapshots, containment plans, actions, and analyst approval fields. Composite foreign keys prevent an incident or analysis record from being attached across workspaces or to the wrong topology.

### Setup

1. Create a fresh Supabase project and review [supabase/schema.sql](supabase/schema.sql) before running it in the SQL editor. For a nonfresh project, write a versioned migration; `CREATE TABLE IF NOT EXISTS` cannot transform an older schema safely.
2. Create a workspace and retain its UUID.
3. Copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml` and set `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and `SUPABASE_WORKSPACE_ID`, or set the same server environment variables.
4. Install the optional client with `python -m pip install -e '.[supabase]'`. A normal `requirements.txt` installation already includes it.
5. Start Streamlit and choose **Supabase** under **Topology source**. The dashboard lists and loads scenarios but does not write them.

Use the trusted CLI to synchronize scenario JSON:

```bash
python scripts/supabase_sync.py list
python scripts/supabase_sync.py push data/scenarios/ransomware_branch_office.json
python scripts/supabase_sync.py pull ransomware_branch_office exported.json
```

Replacement is a single PostgreSQL RPC transaction. It validates duplicate keys and endpoints, scopes every row to the configured workspace, and rolls back on failure. A scenario becomes pinned when an incident references it; import a new scenario ID instead of changing the topology underneath a historical belief or plan.

### Security and persistence scope

The schema stores security importance separately from node quarantine cost and stores conditional traversal success separately from model-produced attacker choice. Row-level security distinguishes viewer, analyst, and owner operations, and incident analysis records are append-only for normal authenticated clients.

The current Streamlit app has no end-user login. Its optional backend secret stays on the server and bypasses row-level security, so remote access must be limited to the fixed configured workspace and a trusted deployment. Never place the secret in browser fields or commit `.streamlit/secrets.toml`. The dashboard is intentionally read-only; only the explicit administrative CLI invokes scenario replacement.

The database schema can hold incidents, beliefs, and plans, but this MVP does not yet save dashboard analyses. A later save workflow should create an incident explicitly and persist full-precision posterior states—not rounded display rows—only after analyst intent.

## Current limits

- The sample priors, sensor likelihoods, costs, and success probabilities are demonstration estimates, not calibrated production values.
- Hidden histories are bounded and represent a single traversal footprint; branching attacker control is future work.
- The optimizer commits to a static action set for a finite horizon rather than solving every adaptive policy.
- Previously compromised nodes are treated as persistent active footholds unless quarantined; credential revocation and loss of access are not yet modeled as separate actions.
- The attack graph currently chooses one attack relationship for a repeated source/target pair.
- Candidate counts are capped to keep dashboard interaction responsive.
- Suggested actions must be reviewed by a human and translated into real controls through an authorized response process.

## Roadmap

1. Add CSV/JSON import and an analyst form for nodes and connections.
2. Connect the read-only Azure, Overmind, and Ossprey adapters to licensed environments.
3. Deploy the managed-identity Azure response function and validate dry runs in a test subscription.
4. Calibrate transition and sensor likelihoods from labeled incident replays.
5. Exercise restoration, rollback, and containment-escape runbooks with responders.
