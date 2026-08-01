# Cybersecurity Containment Graph

Cybersecurity Containment Graph is an incident-response decision-support system for answering a difficult question:

> An alert appeared at one system, but the attacker may have entered earlier and moved elsewhere. Which directed connections or systems should we isolate to reduce expected compromise damage without causing unnecessary operational disruption?

The project combines asset topology, attack-target importance, evidence-driven control beliefs, probabilistic attacker behavior, and uncertainty-aware containment planning in one Python codebase. The Streamlit dashboard makes the result inspectable; it does not automatically enforce a network change.

## What the system does

Given a directed infrastructure graph and one or more initial alert subjects, the system:

1. Scores **attack importance**: how exposed or attractive each entity is to attack. Without independent calibration and a time horizon, this remains a score—not a probability.
2. Keeps attack importance, current attacker-control belief, and business impact separate.
3. Models people, accounts, credentials, tokens, sessions, devices, processes, workloads, packages, and resources as distinct entities.
4. Fuses supporting and contradicting evidence using calibrated sensor likelihood ratios when available; otherwise it exposes only a labelled raw belief score.
5. Propagates control through the attack graph with fixed-seed live-edge Monte Carlo while maintaining a separate operational-dependency graph for outage impact.
6. Retains competing benign, session-hijack, credential-abuse, device, workload, and multi-foothold hypotheses without naming an attacker.
7. Evaluates uncertainty-aware action bundles of at most three actions under an operational budget.
8. Reports evidence for and against, probability range when justified, affected services, rollback, verification, and model/calibration version.

```text
Typed entities + alert subjects + signed observations
          │
          ▼
 Attack-importance score + separate business impact
          │
          ▼
 Direct evidence odds update
          │
          ▼
 Live-edge graph propagation
          │
          ▼
 Entity beliefs + competing hypotheses
          │
          ▼
 Risk reduction − operational loss + information gain
          │
          ▼
 Scoped, reversible recommendation bundle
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

The dashboard starts with bundled incident datasets and can optionally read scenarios from one configured Supabase workspace in privileged server mode. Choose a dataset and alert subject, then adjust the legacy hidden-state planner controls:

- attacker temperature `τ`;
- entry lookback;
- maximum telemetry delay;
- planning horizon;
- operational-impact weight `λ`;
- maximum containment operations.

The graph colors nodes by an explicitly labelled synthetic control-belief score, displays hidden-state rankings, and marks proposed quarantines and cuts. The triage tab shows entity-level belief ranges and hides probability fields whenever required calibration inputs are absent. Switching datasets rebuilds the topology and beliefs; an alert subject that does not exist in the new graph resets to that dataset's default.

The equations, assumptions, calibration protocol, and distinction between principled components and competition heuristics are documented in [docs/methodology.md](docs/methodology.md).

## Included demonstration datasets

| Dataset | Attack theme | Default alert | Purpose |
|---|---|---|---|
| Cross-cloud developer compromise | Credentials and CI/CD | Developer workstation | Traversal from developer access through source control, CI, Kubernetes, and customer data |
| Cloud privilege escalation | Identity compromise | Contractor identity | Federation, privileged cloud roles, control-plane access, and audit-log defense |
| Branch-office ransomware | Ransomware | Finance laptop | File-share encryption, ERP propagation, and immutable-backup protection |
| Malicious open-source dependency | Software supply chain | Compromised package | Source, build, registry, production, database, and secret-vault exposure |
| Identity session hijack | Identity abuse | Payroll browser session | Separates employee, account, token, session, device, process, workload, and resource attribution |

These are synthetic scenarios for exercising the model, not calibrated breach forecasts. Their topology values, priors, and costs should be replaced with organization-specific evidence before operational use.

## Legacy hidden-state planner: three distinct quantities

This bounded scenario planner remains useful for game-theoretic comparison, but its bundled priors and likelihoods are synthetic model weights—not calibrated incident probabilities. The code deliberately avoids calling every edge number “the probability.” For a directed edge `u → v`:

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

### 3. Effective transition probability

```text
P(move u→v) = P(choose u→v) × P(success | attempt)
```

The remaining probability mass represents a failed attempt. Proposed cuts are removed before softmax, so the attacker adapts and re-normalizes its available choices.

## Asset importance and system impact

Security value and containment impact are not interchangeable.

The defender-side importance score uses:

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

The normalized defender objective is:

```text
         expected compromise loss under d
J_D(d) = ──────────────────────────────────
                  total asset value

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

### Sponsor responsibilities

Each sponsor integration has one bounded role, and the deterministic local
fixtures keep the core demonstrable when an integration is unavailable.

| Technology | Runtime role | Data it contributes or owns | Explicit boundary |
|---|---|---|---|
| **Supabase** | Workspace-scoped case control plane | Topology snapshots, incidents, redacted observations, calibrated sensor profiles, entity beliefs, plans, approvals, and append-only audit events | Does not run heavy Python analysis or hold raw malware, secrets, or unrestricted response credentials |
| **Modal** | Optional Python compute plane | Seeded graph rollouts, larger Monte Carlo batches, and isolated analysis of approved non-secret artifacts | The local deterministic backend remains available; artifact jobs receive no production action credentials |
| **Overmind** | Dependency and change-risk sensor | Cloud/Kubernetes relationships, change blast radius, and graph-freshness evidence | Enriches operational topology; it is not the primary compromise detector or action executor |
| **Ossprey Security** | Software-supply-chain sensor | Malicious-package findings and package-to-repository/build/image/deployment relationships | Covers package and build risk, not general endpoint or identity telemetry |

All sponsor-connected modes remain read-only or simulation-only until analyst
authentication, RBAC, and an independent response policy gate are deployed.

## Tests

Install test and dashboard dependencies, then run the complete suite:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Tests cover:

- directed softmax normalization and numerical stability;
- separation of choice, success, and transition probabilities;
- re-normalization after a cut;
- hidden entry before the alert location;
- delayed current location after the alert;
- compromise, location, and entry marginals;
- system and switching impact;
- finite-horizon joint containment planning;
- operational weight changing the selected action;
- persistent footholds remaining active after the attacker moves;
- every bundled scenario passing metadata, path, posterior, and planner checks;
- graph and Supabase row round-tripping without changing success probabilities;
- workspace filters, pagination, and atomic scenario-RPC invocation;
- graph validation and dashboard startup.

GitHub Actions runs the suite on Python 3.9 and 3.12.

## Optional Supabase persistence

Supabase is optional; all bundled scenarios work without it. The schema follows this key hierarchy:

```text
workspace → scenario/topology → incident → observation → belief → plan/actions
```

[supabase/schema.sql](supabase/schema.sql) stores workspaces and roles, multiple scenario snapshots, directed assets and relationships, incidents and observations, full-precision Bayesian belief snapshots, containment plans, actions, and analyst approval fields. Composite foreign keys prevent an incident or analysis record from being attached across workspaces or to the wrong topology.

### What Supabase deploys

Supabase is the control plane, not the host for the Python/Streamlit process. It
provides Postgres, Auth/RLS, Realtime, and an optional durable triage queue.
Long-running Python analysis runs locally or on Modal; small authenticated
webhooks may use Supabase Edge Functions.

```text
Analyst browser
    -> read-only Streamlit UI (local or Modal)
        -> authenticated response backend
            -> Supabase Auth + Postgres/RLS + Realtime

Ossprey/Overmind read-only feeds
    -> redacted observations + triage_jobs
        -> local or Modal workers
            -> beliefs and recommendations in Supabase
```

Supabase stores sanitized case data, hashes, decisions, model versions, and
immutable evidence references. Raw malware, secrets, complete logs, and forensic
originals belong in a separate immutable evidence store.

| Mode | Components | External mutation |
|---|---|---|
| Local demo | Streamlit + scenario fixtures | None |
| Shared demo | Streamlit/workers + Supabase | None; simulation only |
| Sponsor-connected shadow mode | Shared demo + read-only Ossprey/Overmind feeds | None; recommendations only |
| Approved response mode (future) | Authenticated backend + independent policy gate + trusted executor | Explicitly approved, scoped actions only |

### Setup

1. Create a fresh Supabase project and review [supabase/schema.sql](supabase/schema.sql) before running it in the SQL editor. For a nonfresh project, write a versioned migration; `CREATE TABLE IF NOT EXISTS` cannot transform an older schema safely.
2. Create a workspace and retain its UUID.
3. Copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml` and set `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and `SUPABASE_WORKSPACE_ID`, or set the same server environment variables. Never expose these values to browser code.
4. Install the optional client with `python -m pip install -e '.[supabase]'`. A normal `requirements.txt` installation already includes it.
5. Set `CONTAINMENT_DASHBOARD_MODE=privileged` only on the trusted server process, then start Streamlit and choose **Supabase** under **Topology source**. The default public mode never loads the secret and offers bundled scenarios only.
6. Keep response execution disabled. The privileged flag separates the process and unlocks simulation controls; it is not authentication or RBAC.

Use the trusted CLI to synchronize scenario JSON:

```bash
python scripts/supabase_sync.py list
python scripts/supabase_sync.py push data/scenarios/ransomware_branch_office.json
python scripts/supabase_sync.py pull ransomware_branch_office exported.json
```

Replacement is a single PostgreSQL RPC transaction. It validates duplicate keys and endpoints, scopes every row to the configured workspace, and rolls back on failure. A scenario becomes pinned when an incident references it; import a new scenario ID instead of changing the topology underneath a historical belief or plan.

### Security and persistence scope

The schema stores security importance separately from node quarantine cost and stores conditional traversal success separately from model-produced attacker choice. Row-level security distinguishes viewer, analyst, and owner operations, and incident analysis records are append-only for normal authenticated clients.

The current Streamlit app has no end-user login. Public mode never reads a backend secret and hides approval/execution controls. In privileged mode, the optional backend secret stays on the server and bypasses row-level security, so access must be limited to the fixed configured workspace and a trusted deployment. Never place the secret in browser fields or commit `.streamlit/secrets.toml`. Only the explicit administrative CLI invokes scenario replacement.

The database schema can hold incidents, beliefs, and plans, but this MVP does not yet save dashboard analyses. A later save workflow should create an incident explicitly and persist full-precision posterior states—not rounded display rows—only after analyst intent.

## Current limits

- The bundled priors, sensor profiles, attack-importance values, costs, and edge probabilities are synthetic; none is an empirical production claim.
- The fallback attack-importance calculation is a transparent ranking heuristic until a time horizon and independent attack-attempt labels are supplied.
- Correlated observations are conservatively deduplicated, but the log-likelihood update does not yet fit a full joint dependence model.
- The Wilson graph interval measures Monte Carlo error, not topology/model misspecification; production use needs parameter and snapshot uncertainty.
- The optimizer chooses a static bundle of at most three actions rather than a complete sequential POMDP policy.
- Human or threat-group attribution is out of scope. A controlled account/session/device never proves malicious intent by its owner.
- Live action execution remains disabled until real analyst authentication, RBAC, policy enforcement, rollback, and independent verification are deployed.

## Roadmap

1. Calibrate entry priors and detection likelihoods from real incident telemetry.
2. Preserve and simulate parallel attack channels with stable relationship IDs.
3. Import cloud and Kubernetes topology snapshots.
4. Ingest software-supply-chain findings as observation evidence.
5. Add sequential alerts and recursive belief updates to the dashboard.
6. Persist and replay analyst decisions through Supabase.
7. Compare bounded enumeration with minimum-cut and larger-scale optimization backends.
8. Add service-level dependency constraints, quorum, monitoring, and forensic-access requirements.
9. Validate scoped dry runs behind an authenticated, policy-gated response service.
10. Exercise restoration, rollback, and containment-escape runbooks with responders.
