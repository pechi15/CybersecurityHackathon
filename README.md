# Cybersecurity Containment Graph

Cybersecurity Containment Graph is an incident-response decision-support system for answering a difficult question:

> An alert appeared at one system, but the attacker may have entered earlier and moved elsewhere. Which directed connections or systems should we isolate to reduce expected compromise damage without causing unnecessary operational disruption?

The project combines asset topology, importance scoring, probabilistic attacker behavior, Bayesian intrusion inference, and impact-aware containment planning in one Python codebase. The Streamlit dashboard makes the result inspectable; it does not automatically enforce a network change.

## Project Olympus narrative

The dashboard presents the defensive workflow as one command system:

- **Project Olympus — the Realm:** the cloud-security control plane and incident
  command view that maintains system context, evidence gates, and human authority.
- **Themis — the Triage Agent:** the impartial judge that weighs redacted
  telemetry against the Bayesian belief, prioritizes uncertainty, and issues
  evidence-linked response proposals.
- **Athena — the Protection Agent:** the tactical defender that turns Themis's
  verdict into reversible containment plans, dry runs, rollback instructions,
  and verification steps.

The mythology is presentation, not additional autonomy. Themis produces
decision-support rankings rather than calibrated execution probabilities.
Athena remains simulation-only by default and cannot act before evidence
preservation, containment verification, and authenticated human approval.

## Dashboard preview

![Containment topology showing the selected quarantine, contained segment, reduced attacker reach, crown jewels, and available-service mesh](docs/assets/containment-topology.png)

*The flagship scenario after containment. The dashed green boundary groups the contained segment, orange paths show residual attacker reach, and the blue mesh highlights services that remain available.*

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

Attacker temperature `τ`, entry lookback, telemetry delay, and planning horizon remain available under **Advanced model settings**. The Olympus command interface leads with the Realm, Themis, and Athena responsibilities before the recommended response. Its network view layers directed attack flow from left to right, uses infrastructure-specific node shapes, wraps asset names, separates parallel links, colors nodes by inferred compromise probability, and marks selected quarantines and cuts. The compact default suppresses routine relationship labels and residual percentages while retaining them on hover; **Show full graph annotations** restores every label when needed. Long attack chains are compacted into at most nine visual columns, telemetry sinks are placed after their sources, and navigation controls support pan, zoom, and fit. The default decision overlay maps numbered `D1`, `D2`, and subsequent operations to their exact nodes or edges, highlights attacker-reachable residual routes, and marks assets whose baseline reachability the decision removes. An optional dashed boundary groups every connected, fully contained segment: quarantined assets plus assets whose modeled reachability falls from a material baseline probability to zero after the decision. A separate blue available-service mesh encloses managed, non-quarantined assets and uses a low-crossing spanning backbone, making operational continuity distinct from residual attacker reachability. Analysts can switch between the decision view, only the complete contained or blocked segment, the services and relationships that remain operational, and the residual attack graph; these display filters never change the plan. The **Decision model** panel documents the implemented equations, their variables, bounded-optimality scope, calibration limits, and a live trace of the inputs and objective behind the current recommendation. Switching datasets rebuilds the topology and posterior; response settings remain in place, while an alert node that does not exist in the new graph resets to that dataset's default.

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

The shared softmax primitive converts expected action values into an entropy-regularized mixed policy:

```text
                       exp(Q_A(b, h, a) / τ)
P(choose a | h) = ─────────────────────────
                   Σ exp(Q_A(b, h, a′) / τ)
```

`Q_A` must be based on attacker-visible information, not hidden true target importance. The repository uses the softmax in two explicitly different contexts:

- `graph_agent/core.py` and `full_information_transitions()` provide the original defender-side graph transform. They softmax true target importance independently over each source node's outgoing directed edges, so each source's choice probabilities sum to one.
- The containment rollout treats every previously compromised node as a persistent foothold and chooses one attempted edge per timestep across the complete feasible foothold action set. In the current opaque-destination surrogate, every unvisited asset receives the mean normalized importance of all unvisited assets, while revisiting an already compromised target receives zero immediate value. Indistinguishable unseen destinations therefore receive equal choice probability.

The global mean is a deliberately simple model prior, not knowledge that the attacker has discovered the complete topology.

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

In the original per-source transform, effective outgoing movement probabilities can sum to less than one. In the containment rollout, choice probability sums to one across the feasible persistent-foothold actions. In both cases, failed-attempt mass leaves the compromised footprint unchanged and consumes one modeled timestep. Proposed cuts are removed before softmax, so the attacker adapts and re-normalizes its available choices.

## Asset importance and system impact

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

The convenience model's global detection-rate factor is identical for every candidate history and therefore cancels during posterior normalization. Telemetry-delay decay does change relative history weights. Production sensor reliability must be represented with state- or sensor-specific detection likelihoods through the lower-level inference primitive.

## Containment objective

For a candidate static containment action `d`, the planner estimates future first-compromise loss over a finite horizon. A node earns attacker value only on its first compromise, so cycles cannot manufacture repeated reward.

For the dashboard's static decision window, system impact is modeled as:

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

Only `administers`, `authenticates_to`, `can_connect_to`, `controls`, `replicates_to`, `supplies_code_to`, `triggers`, and `trusts` participate in traversal, and the default attack-graph view excludes edges below `0.05` exploit-success probability. Operational dependencies can remain in the visual graph without becoming attacker actions.

## Project structure

```text
app.py                              Unified Streamlit dashboard
data/sample_topology.json           Cross-cloud demonstration topology
data/scenarios/                     Additional incident datasets
src/models.py                       Assets and relationship validation
src/graph_engine.py                 Topology, scoring, paths, and blast radius
src/containment_planner.py          Belief adapter and bounded optimizer
src/compromise_inference.py         Correlation-aware entity-control inference
src/integrity.py                    SHA-256 manifests and deterministic Merkle roots
src/triage.py                       State machine, beliefs, proposals, and safety gates
src/triage_integrations.py          Fixture-first sponsor and executor boundaries
src/triage_store.py                 Redacted Supabase triage persistence
src/triage_worker.py                Trusted Supabase queue worker logic
src/datasets.py                     Local scenario discovery and validation
src/supabase_store.py               Workspace-scoped optional scenario adapter
graph_agent/core.py                 Shared directed softmax primitive
graph_agent/containment_game.py     Formula derivations and game primitives
graph_agent/cli.py                  JSON probability CLI
modal_app.py                        Proxy-authenticated Modal Streamlit UI
modal_worker.py                     Modal entrypoint for trusted analysis jobs
modal_triage.py                     Network-blocked static artifact inspection
supabase/schema.sql                 Control-plane schema, RLS, and queue RPCs
scripts/supabase_sync.py            Trusted scenario list/push/pull CLI
scripts/triage_demo.py              Non-mutating triage replay CLI
.streamlit/secrets.toml.example     Server-side connection template
tests/                              Unit, integration, and dashboard tests
```

`src` and `graph_agent` are installed together by `pyproject.toml`; they are two layers of the same system, not competing implementations.

## Post-containment triage agent

The **Post-containment triage** tab continues from the same `IncidentBelief` and
`ContainmentPlan` used by the main planner. It is a defensive
**deny, deceive, devalue, recover** workflow: preserve evidence, verify that the
selected cuts or quarantines still hold, infer which footholds and knowledge may
remain, rank bounded defensive responses, require approval, verify the modeled
effect, and monitor. It never contacts, impairs, or modifies attacker-owned
infrastructure.

The decision core is deterministic and probabilistic Python. No LLM selects or
executes an action. A future LLM may summarize already-computed evidence, but its
output must remain non-authoritative.

### Safety workflow

```text
contained_pending_evidence
        -> assessing
        -> awaiting_approval
        -> executing
        -> verifying
        -> monitoring
        -> resolved

Any failed action or verification -> escalated
Any containment_escape event     -> contained_pending_evidence
```

The following gates are implemented in `src/triage.py`:

- Assessment and proposal generation are blocked until an immutable evidence
  checkpoint is recorded and containment is verified.
- A strict planner result can supply modeled containment evidence. A
  risk-balanced plan also requires independent verification evidence.
- Duplicate observations are ignored, out-of-order observations are sorted, and
  an unknown entity, unverifiable signature flag, sensitive metadata field, or
  stale graph snapshot fails closed.
- Every proposal carries evidence, expected risk reduction, expected loss after
  the action, information gain, operational impact, dependencies, preconditions,
  a dry-run summary, reversibility, TTL when relevant, rollback, verification,
  required approval, and an idempotency key.
- Execution requires explicit approval. Live execution additionally requires an
  authenticated incident-responder principal, calibrated beliefs, a reversible
  allowlisted action, and a non-simulation policy.
- Verification recomputes the residual modeled loss from the updated entity
  beliefs; it does not install the proposal forecast as observed truth.
- An incident stays in `monitoring` until an analyst explicitly resolves it.

### Implemented inference and planning

- The containment posterior seeds entity priors, so the detected node remains
  alert evidence rather than being relabeled as a confirmed compromise.
- `src/compromise_inference.py` fuses sensor likelihood ratios with temporal
  decay, quality and confidence weights, correlation-aware deduplication,
  explicit negative evidence, deterministic control evidence, and reproducible
  uncertainty intervals. It exposes raw belief scores separately from calibrated
  probabilities and labels calibration status.
- When no containment posterior is supplied, seeded Monte Carlo propagation uses
  the effective transition probability—attacker choice multiplied by traversal
  success—and samples each edge once per trial. The main planner's propagated
  marginals are never propagated through the graph a second time.
- Attacker-knowledge classes cover credentials, sessions, privileges, routes,
  endpoints, schemas, data objects, source code, packages, and defensive
  controls. Possible exposures combine with noisy-OR using compromise belief,
  observed access, exposure duration, discoverability, and sensor confidence.
- Observations become a temporal evidence timeline with MITRE ATT&CK tactic
  labels. Integrity checks compare SHA-256 manifests and deterministic Merkle
  roots without changing either evidence copy.
- Proposals minimize the existing expected-loss objective. Among actions within
  5% of the best forecast loss, ranking favors information gain, reversibility,
  and lower disruption. Bundle selection exhaustively evaluates up to three
  actions under an operational budget and discounts overlapping dependencies.
- Canary placement maximizes binary entropy over eligible hypotheses. A proposed
  canary has no privilege, no route to a crown jewel, blocked egress, a kill
  switch, and a fixed expiry. The MVP proposes and simulates it; it does not
  deploy a production decoy.

### Public interfaces

```python
SignalSource.fetch() -> list[Observation]
TriageAgent.assess(incident_id) -> Assessment
TriageAgent.propose(incident_id, policy) -> list[ActionProposal]
ResponseExecutor.dry_run(proposal) -> ExecutionPreview
ResponseExecutor.execute(approved_proposal) -> ActionResult
ResponseExecutor.verify(action_result) -> VerificationResult
```

An `Observation` normalizes timestamp, source, event type, graph entities,
confidence, severity, evidence reference, payload SHA-256, correlation,
polarity, quality, and evidence flags. `AttackerKnowledgeBelief` stores learned
probability, current validity, evidence IDs, and exposure assets. The Streamlit
tab exposes the evidence timeline, control and knowledge beliefs, integrity
findings, ranked actions, expected graph/loss change, approval controls,
execution state, and rollback information.

### Defensive response families

| Family | Implemented modeled response | v1 execution boundary |
|---|---|---|
| Identity | Revoke a scoped session; rotate a secret with validity tracked as `rotating` then `invalidated`; reduce exposed privilege | Simulation only by default |
| Network | Propose a temporary directed-edge microsegment while preserving telemetry; skip cuts already active in the containment plan | Simulation only by default |
| Interfaces | Rotate a learned backend endpoint behind a stable gateway; schema renaming is never treated as a boundary | Simulation only |
| Data recovery | Compare trusted manifests, require an evidence copy and clean version, restore into a new namespace, validate consumers, then switch | Blocked/recommendation-only if either prerequisite is missing |
| Supply chain | Pin a known-good digest, rebuild trusted artifacts, and surface downstream relationships from the graph | Static artifact inspection is available; production rebuild is not automated |
| Deception | Propose an inert internal canary at the highest-information eligible location | No production deployment |
| Uncertainty reduction | Step-up authentication or collect scoped telemetry when intervals are wide or unvalidated | Read-only/simulated |

Run a complete fixture-backed replay without external mutations:

```powershell
python scripts/triage_demo.py data/scenarios/supply_chain_compromise.json
```

The bundled supply-chain, ransomware, and cloud-privilege scenarios include
redacted observations, attacker-knowledge ground truth, integrity events,
containment context, and expected remediation signals. They contain no
credentials, raw logs, or malware.

## Deployment and technology roles

### What Supabase deploys—and what it does not

Supabase is the **case-management control plane and data service**. It provides
Postgres persistence, workspace membership, Auth/RLS policy, Realtime updates,
and the durable `triage_jobs` queue. It does **not** host the Python/Streamlit
application or run long-lived analysis. Supabase Edge Functions are suitable
for small authenticated TypeScript/Deno webhook adapters, but Python UI and
workers run on Modal or locally.

The Azure-disabled shared-demo topology is:

```text
Analyst browser
      |
      v
Streamlit server on Modal
      |
      +----> Supabase Postgres/RLS + Realtime
      |                 |
      |                 v
      |          triage_jobs queue
      |                 |
      +<---- Modal analysis worker

Immutable evidence store owned by the team
      |
      +----> object reference + SHA-256 only -> Supabase

Ossprey / Overmind read-only feeds -> normalized observations (planned live adapters)
```

The current Streamlit app uses a fixed workspace and a server-side Supabase
secret; it does not yet implement an end-user Supabase Auth login flow. Protect
the Modal web endpoint independently. Never put the secret/service key in a
browser field, source file, log, queue payload, or committed Streamlit secrets
file.

### Sponsor and platform responsibilities

Each technology has one bounded role. The deterministic triage core and fixtures
continue to work when every sponsor API is unavailable.

| Technology | Status | Responsibility | Explicit boundary |
|---|---|---|---|
| **Supabase** | Implemented control plane | Workspace-scoped scenarios and triage cases; redacted observations; entity/knowledge beliefs; proposals; approval and append-only action events; Auth/RLS; Realtime; durable jobs | Does not run heavy Python, retain evidence-bearing originals, inspect malware, or mutate infrastructure |
| **Modal** | Implemented optional compute plane | Host Streamlit, consume trusted analysis jobs, run seeded rollouts/integrity batches, and statically inspect approved artifacts in fresh restricted containers | Holds only the Supabase worker secret it needs; never receives Azure or other production action credentials; artifact analysis is network-blocked |
| **Overmind** | Fixture adapter implemented; live connector planned | Enrich the dependency graph, report downstream blast radius, and attest graph freshness before approval | It is a topology/change-risk source, not the primary compromise detector or executor |
| **Ossprey Security** | Versioned normalized adapter implemented; authenticated API/webhook planned | Add malicious-package findings and package-to-repository/build/image/deployment relationships | It covers software-supply-chain evidence, not general endpoint/network behavior |
| **Cursor** | Development only | Help teammates implement adapters, fixtures, migrations, and tests | No runtime role; no production secrets, raw incident evidence, or approval authority |
| **Azure** | Disabled and optional | The repository retains fixture-first Defender and managed-identity adapter boundaries for a future licensed deployment | Ignore Azure for the current MVP; no Azure account, licence, evidence store, or action function is required |

### Deployment modes

| Mode | Components | External mutation | Status |
|---|---|---|---|
| Local demo | Streamlit + bundled scenario fixtures | None | Implemented |
| Shared demo | Modal-hosted Streamlit/workers + Supabase | None; simulation only | Implemented deployment path |
| Sponsor-connected shadow mode | Shared demo + read-only Ossprey/Overmind events | None; recommendations measured against analyst decisions | Planned |
| Approved response mode | Independent policy gate + trusted least-privilege executor | Explicitly approved and scoped actions only | Future; not enabled |

### Evidence boundary

Supabase stores redacted metadata, payload hashes, belief snapshots, decisions,
and unsigned evidence references—not raw evidence. Supported reference schemes
are `evidence://`, `s3://`, `gs://`, `r2://`, `supabase://`, `https://`,
`fixture://`, and the legacy `azure://` adapter. The validator rejects embedded
credentials, query strings, fragments, and path traversal; the payload SHA-256
anchors the referenced content. Storage immutability, retention lock, versioning,
and legal hold remain the responsibility of the selected evidence store.

Raw logs, malware, secrets, memory images, and evidence-bearing originals never
belong in Supabase. Modal artifact jobs accept an exact digest and approved,
non-secret bytes only. Defensive decoys remain non-privileged, egress-blocked,
time-limited, and confined to infrastructure the defender owns.

## Teammate setup and verification

### 1. Install and run locally

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dashboard,supabase,modal,dev]"
python -m pytest -q
streamlit run app.py
```

Use `python3` and `source .venv/bin/activate` on macOS/Linux. For a quick
non-interactive safety check:

```powershell
python scripts/triage_demo.py data/scenarios/supply_chain_compromise.json
```

The JSON output should end in `awaiting_approval` and list evidence-linked
knowledge beliefs and reversible proposals. It must not change an external
system.

### 2. Configure Supabase

1. Create a fresh Supabase project and review
   [supabase/schema.sql](supabase/schema.sql) before running it in the SQL
   editor. For an existing project, create and review a versioned migration;
   `CREATE TABLE IF NOT EXISTS` cannot transform an older schema safely.
2. Create a workspace and keep its UUID. Add Supabase Auth users to
   `workspace_members` with one of `viewer`, `analyst`, `approver`, or `owner`.
   Analysts create evidence and proposals; approvers approve. The
   `approve_triage_proposal` RPC derives identity from `auth.uid()` and rejects
   self-approval.
3. On a trusted server only, copy `.streamlit/secrets.toml.example` to
   `.streamlit/secrets.toml` and set `SUPABASE_URL`,
   `SUPABASE_SECRET_KEY`, and `SUPABASE_WORKSPACE_ID`, or use equivalent
   environment variables. Never commit the populated file.
4. Start Streamlit, choose **Supabase** under **Topology source**, and load the
   workspace scenario. `SupabaseTriageStore` writes only the workspace-scoped
   `triage_cases`, `triage_observations`, `triage_knowledge_items`,
   `triage_belief_snapshots`, `triage_action_proposals`, and append-only
   `triage_action_events` tables.

The separate `triage_*` names prevent collisions with the containment planner's
incident, observation, belief, plan, and action tables. Composite foreign keys
prevent cross-workspace or wrong-scenario attachment. RLS grants viewers read
access, analysts analysis writes, and approvers/owners approval through the
dedicated RPC; authenticated clients cannot update proposal approval fields
directly.

Use the trusted CLI to synchronize fixture scenarios:

```powershell
python scripts/supabase_sync.py list
python scripts/supabase_sync.py push data/scenarios/ransomware_branch_office.json
python scripts/supabase_sync.py pull ransomware_branch_office exported.json
```

Scenario replacement is one PostgreSQL RPC transaction with duplicate,
endpoint, and workspace validation. Once an incident references a scenario,
import a new scenario ID rather than changing the topology beneath historical
beliefs.

For a disposable project, run
[supabase/verify_schema.sql](supabase/verify_schema.sql) immediately after the
fresh-install schema. The verification transaction creates temporary Auth
principals and then rolls back. It exercises viewer/analyst/approver RLS,
separation of proposal creation and approval, self-approval denial, append-only
action events, service-only function grants, PGMQ idempotency and retry, and
recursive rejection of sensitive queue fields.

### 3. Deploy Streamlit and workers on Modal

Install and authenticate the Modal CLI, then run the proxy-authenticated,
fixture-only UI:

```powershell
modal serve modal_app.py
modal deploy modal_app.py
```

Fixture-only is the secure default. To enable the optional Supabase-backed
workspace, create a Modal secret named `triage-supabase-dashboard` containing
`SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and `SUPABASE_WORKSPACE_ID`, set
`TRIAGE_MODAL_UI_WITH_SUPABASE=1` in the local deploy environment, then deploy
`modal_app.py` again. The current app uses a privileged server-side key and a
fixed workspace, so keep Modal proxy authentication enabled and limit access to
trusted teammates.

The scheduled queue worker uses a different secret:

```powershell
modal secret create triage-supabase-worker SUPABASE_URL=<url> SUPABASE_WORKER_KEY=<worker-key>
modal deploy modal_worker.py
```

`modal_worker.py` drains a bounded batch once per minute. It calls only
`claim_triage_jobs`, `complete_triage_job`, and `fail_triage_job` and handles
two allowlisted jobs: seeded rollouts and hash-only integrity comparisons. Job
payloads and results are bounded, hashed, idempotent, and reject secret/raw-data
fields. The database currently requires a service-role claim for queue RPCs, so
treat `SUPABASE_WORKER_KEY` as privileged, isolate it from the UI secret, and
rotate it independently. The worker contains no Azure or other infrastructure
action capability.

Static artifact inspection is a separate deployment:

```powershell
modal deploy modal_triage.py
```

It verifies the exact SHA-256, extracts bounded strings and archive metadata in
a fresh network-blocked container, and never executes the artifact.

### 4. Run the focused safety suite

```powershell
python -m pytest tests/test_compromise_inference.py tests/test_graph_correctness.py tests/test_triage_agent.py tests/test_triage_integrations.py tests/test_triage_worker.py tests/test_modal_deployment.py tests/test_app_triage.py -q
```

### 5. Manual acceptance checklist

- [ ] The main containment posterior, plan cuts/quarantines, graph revision, and
      snapshot hash appear in the triage case.
- [ ] Assessment fails before evidence preservation or containment verification.
- [ ] A risk-balanced plan cannot be marked contained without independent
      verification evidence.
- [ ] Duplicate/out-of-order observations do not inflate belief, and an unsigned
      observation or sensitive payload field is rejected.
- [ ] A `containment_escape` event returns the case to
      `contained_pending_evidence` and blocks assessment and recovery.
- [ ] Every proposal shows evidence, supporting/contradicting signals,
      uncertainty, expected effect, dependency impact, dry run, rollback,
      verification, approval, and idempotency.
- [ ] Secret rotation enters `rotating` and invalidates old knowledge only after
      successful verification.
- [ ] Data restoration is non-executable without both a preserved evidence copy
      and a clean version; it never overwrites the evidence-bearing namespace.
- [ ] A decoy has zero privilege and egress, no crown-jewel route, a kill switch,
      and a TTL.
- [ ] An analyst cannot approve their own proposal; a viewer cannot write; direct
      approval-column updates are denied; action events cannot be updated or
      deleted.
- [ ] Queue retries preserve idempotency, enforce visibility timeouts, and never
      contain secrets, raw logs, malware, or external action credentials.
- [ ] Expected loss and belief changes are visible before and after verification,
      and only an explicit analyst decision resolves a monitoring case.
- [ ] The local fixture demo and complete `python -m pytest -q` suite pass with
      Azure unconfigured.

## Current limits

- Sample entry priors, sensor likelihoods, edge success, costs, knowledge
  discoverability, and action effectiveness are synthetic. Unvalidated beliefs
  force simulation mode and must not be presented as calibrated probabilities.
- The main hidden histories are bounded single-traversal footprints, and the
  containment optimizer chooses a static action set for a finite horizon. A
  temporal particle filter for branching footholds and adaptive response is not
  implemented.
- Correlation-aware evidence fusion is implemented, but live Defender/Sentinel
  UEBA baselines and organization-specific sensor reliability profiles are not
  connected. Missing telemetry can therefore look like uncertainty, not safety.
- Graph freshness is time-gated, but a live Overmind snapshot ID and
  proposed-change blast-radius attestation are not yet mandatory at approval.
- Ossprey and Overmind have normalized fixture/read-only adapter boundaries, not
  authenticated production API clients.
- The current Modal worker accepts only seeded rollout and hash-only integrity
  jobs. The artifact sandbox is static-only; trusted digest acquisition, YARA,
  capa, SBOM generation, decompilation, and approved dynamic analysis are future
  work.
- The built-in response executor and decoy deployment are simulation-only.
  Credential/session validity changes are modeled after verification but are not
  sent to an identity provider. Azure is disabled, and there is no live executor
  for another platform.
- Supabase Auth/RLS supports analyst and approver separation at the database
  boundary, but the Streamlit UI has no end-user Auth flow. Its optional
  Supabase mode uses a privileged fixed-workspace server credential behind Modal
  proxy authentication.
- The fresh schema and verification transaction have been exercised against
  hosted Supabase Postgres 17 with PGMQ 1.5.1. A production migration chain,
  backup/restore drill, retention policy, and disaster-recovery runbook still
  need to be created.
- The attack graph currently chooses one attack relationship for a repeated
  source/target pair, and candidate/history/rollout counts are bounded to keep
  dashboard interaction responsive.
- No LLM summarizer is currently wired. If one is added, it must consume only
  redacted evidence and can never change beliefs, select actions, approve, or
  execute.

## Refinement status

These foundations are implemented on this branch:

1. **Main-logic sync:** triage starts from the canonical containment
   `IncidentBelief` and `ContainmentPlan`, distinguishes detection evidence from
   compromise, avoids double propagation, uses per-edge marginal coverage, and
   recomputes verified residual loss.
2. **Provider-neutral evidence:** evidence pointers support owned immutable
   stores without making Azure a prerequisite; credential-bearing URLs and
   sensitive metadata fail validation.
3. **Deployable shared-demo path:** Modal hosts a proxy-authenticated Streamlit
   wrapper and scheduled bounded worker, while local fixtures remain the default.
4. **Workspace-safe control plane:** Supabase uses separate `triage_*` tables,
   workspace composite keys, Auth/RLS roles, authenticated separation-of-duty
   approval, append-only action events, and Realtime publications.
5. **Trusted analysis queue:** service-only enqueue/claim/complete/fail RPCs add
   payload bounds, secret rejection, digests, idempotency, visibility timeouts,
   retry state, worker ownership, and result hashes. The worker has no
   infrastructure-response capability.
6. **Fresh database verification:** a rollback-only SQL check covers RLS,
   analyst/approver separation, append-only events, restricted function grants,
   and live PGMQ claim/retry behavior. Queue payload and result filtering now
   rejects sensitive keys recursively, and the claim upsert uses an
   unambiguous named constraint.

## Prioritized power roadmap

The agent becomes more useful by improving evidence quality and feedback before
increasing autonomy. The priority order is therefore:

1. **Run sponsor-connected shadow mode.** Add authenticated, versioned Ossprey
   webhook/API ingestion and Overmind graph snapshots in read-only mode. Require
   a fresh snapshot ID and blast-radius result on every affected proposal.
   Measure recommendations without executing them.
2. **Calibrate from incident replays.** Build a labeled replay corpus with
   compromise intervals, benign negatives, sensor outages, and final analyst
   decisions. Calibrate each sensor profile and edge family, track Brier score,
   log loss, reliability plots, false-containment rate, and operational regret,
   and version every model.
3. **Add temporal multi-foothold inference.** Replace bounded exact enumeration
   on large graphs with a seeded particle filter that tracks entry time, multiple
   active footholds, credential/session validity, persistence, defender actions,
   and observation delay. Use Modal for deterministic parallel rollouts and
   expose effective sample size and convergence diagnostics.
4. **Build the full integrity and supply-chain pipeline.** Use a trusted fetcher
   to acquire an exact digest into quarantine, then a fresh network-blocked
   sandbox for manifest/version/AST diffs, strings, YARA and capa-style rules,
   SBOMs, signature/provenance checks, and headless decompilation. Permit
   controlled dynamic analysis only after a separate approval and never in the
   same environment as production credentials.
5. **Introduce policy-as-code and two-person control.** Evaluate proposals with
   OPA, Cedar, or an equivalently reviewable policy engine. Require separation of
   proposer and approver for disruptive actions, two approvers for crown-jewel
   changes, signed decision envelopes, bounded targets/TTL, maintenance-window
   checks, and automatic expiry/rollback alarms.
6. **Close the outcome-learning loop.** Record predicted versus observed risk,
   availability impact, rollback success, time-to-contain, and information gain
   after every verified action. Use counterfactual replay to tune ranking without
   letting an online learner bypass policy or approval.
7. **Upgrade to robust adaptive planning.** Re-plan after every observation and
   verification; use distributionally robust or risk-sensitive objectives so a
   small number of uncertain high-impact paths cannot disappear inside an
   average. Add explicit action ordering, prerequisites, partial failure, and
   rollback-failure branches.
8. **Strengthen defensive deception experimentally.** Optimize canary placement
   across competing hypotheses and sensor coverage, validate zero reachability
   to crown jewels in an isolated environment, rotate decoys, measure false
   positives, and terminate every deployment automatically at TTL or kill
   switch. Keep all engagement inside defender-owned infrastructure.
9. **Add bounded natural-language assistance last.** A redaction-first LLM may
   produce analyst summaries, evidence citations, and runbook drafts. Compare
   every statement with structured source IDs, label uncertainty, prevent tool
   access, and keep the probabilistic engine, policy gate, approval, execution,
   and verification fully deterministic.

Azure integration is intentionally absent from this priority path. It can be
added later as another optional read-only signal source or least-privilege
executor, but the Supabase + Modal MVP must remain complete and testable without
it.
