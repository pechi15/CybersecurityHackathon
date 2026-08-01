# Cybersecurity Containment Graph

An incident-response MVP that maps business assets and technical dependencies, scores their importance, traces attack paths to crown jewels, and ranks low-disruption containment actions.

The repository also retains the team's dependency-free directed probability agent in `graph_agent/`. The two components provide the foundation for graph scoring and probabilistic propagation without overwriting either teammate's work.

## Why this is different

The project does **not** assume that the most important node should be shut down. It separates:

- **Importance:** the business and technical damage if an asset is lost or compromised.
- **Likelihood:** vulnerability, exposure, evidence of compromise, and external reachability.
- **Risk:** importance multiplied by likelihood.
- **Containment value:** dangerous paths blocked per unit of operational disruption.

The importance rubric is inspired by Overmind's dependency and blast-radius approach, combined with business impact and security fundamentals. It is not an official Overmind scoring framework.

## Run the interactive graph

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

The default incident starts at the suspected developer workstation. Hover over nodes and edges, inspect paths to crown jewels, then compare candidate containment actions.

### Included debug datasets

Use the **Incident dataset** selector in the sidebar to replay:

- Cross-cloud developer and CI/CD compromise
- Branch-office ransomware propagation
- Malicious open-source dependency / software supply chain compromise
- Cloud identity and privilege escalation

The **Dataset debug** tab exposes raw relationships, expected path counts, blast-radius output, and a JSON download. Add another scenario by copying the same `scenario`, `nodes`, and `edges` structure under `data/scenarios/`.

## Supabase setup

The local datasets work without Supabase. To enable persistence:

1. Create a Supabase project.
2. Open its SQL editor and run `supabase/schema.sql` on a fresh project.
3. Copy `.streamlit/secrets.toml.example` to `.streamlit/secrets.toml`.
4. Add the project URL and a backend **secret key** (`sb_secret_...`). Never commit, paste into the browser, or send this key over chat.
5. Restart Streamlit and open the **Supabase** tab to upload the selected scenario.

You can also use environment variables:

```powershell
$env:SUPABASE_URL="https://YOUR_PROJECT_REF.supabase.co"
$env:SUPABASE_SECRET_KEY="sb_secret_REPLACE_ME"
python scripts/supabase_sync.py list
python scripts/supabase_sync.py push data/scenarios/ransomware_branch_office.json
python scripts/supabase_sync.py pull ransomware_branch_office downloaded.json
```

The integration deliberately uses a backend secret key and denies `anon` and `authenticated` access in the starter schema. The key stays in the Python process and Supabase's secret/service role bypasses Row Level Security, so it must never be exposed to frontend code.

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
| Business criticality | 30% | Human-entered 0–5 |
| Data sensitivity | 20% | Human-entered 0–5 |
| Availability requirement | 15% | Human-entered 0–5 |
| Dependency influence | 15% | Calculated from PageRank and betweenness |
| Irreplaceability/recovery difficulty | 10% | Human-entered 0–5 |
| Privilege/trust level | 10% | Human-entered 0–5 |

The weighted score is normalized to 0–100. Keeping importance separate from likelihood avoids the dangerous conclusion that a critical identity provider or primary database should automatically be disconnected.

## What can be a graph node?

- User devices, servers, routers, gateways, and OT/IoT devices
- Applications, APIs, containers, VMs, and Kubernetes resources
- Users, service accounts, roles, tokens, and identity providers
- Databases, object stores, queues, backups, and sensitive datasets
- AWS, Azure, GCP, SaaS, on-prem, and edge resources
- Security controls such as EDR, firewalls, SIEM, DNS, and monitoring

Relationships are typed and directed: `can_connect_to`, `authenticates_to`, `administers`, `trusts`, `controls`, `depends_on`, `replicates_to`, `supplies_code_to`, and more. Every attack-capable edge can carry propagation probability, protocol, blockability, and disruption cost.

## Sponsor-aligned architecture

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

## Directed probability agent

`graph_agent` converts integer node importance scores into probabilities on a directed graph. For each node `u`, it applies softmax independently across the importance scores of the nodes reached by `u`'s outgoing edges:

```text
P(u → v) = exp(importance[v] / temperature)
           ───────────────────────────────────────
           Σ exp(importance[w] / temperature), for every u → w
```

Edges remain directional. Sink and isolated nodes have no outgoing probabilities. Run it with:

```bash
python -m graph_agent graph.json -o probability-graph.json
```

Example input:

```json
{
  "nodes": {"A": 2, "B": 5, "C": 3},
  "edges": [["A", "B"], ["A", "C"], ["C", "A"]
}
```

Use `--temperature 2` to flatten the transition distribution or a value below `1` to favor higher-importance targets more strongly.

## Project layout

```text
app.py                         Streamlit graph and incident UI
data/sample_topology.json      Cross-cloud example topology
data/scenarios/                Replayable incident datasets
src/models.py                  Validated asset and relationship models
src/graph_engine.py            Scoring, attack paths, blast radius, actions
src/supabase_store.py          Supabase graph persistence adapter
graph_agent/                   Teammate's softmax probability engine and CLI
supabase/schema.sql            Optional persistence schema
scripts/supabase_sync.py       Supabase push/list/pull CLI
tests/                         Tests for both engines
```

## Containment game model

[`graph_agent/containment_game.py`](graph_agent/containment_game.py) documents
the partially observable Stackelberg formulation for containment when the
detected node may not be the attacker's original entry point. It includes
executable reference functions for first-alert posterior inference, sequential
Bayesian belief updates, defender marginals, attacker mixed strategies, system
impact, and discounted attacker/defender payoffs.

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

```bash
pip install -r requirements-dev.txt
python -m pytest -q
python -m unittest discover -s tests -v
```

## Next competition milestones

1. Add CSV/JSON import and an analyst form for nodes and connections.
2. Connect the read-only Azure, Overmind, and Ossprey adapters to licensed environments.
3. Deploy the managed-identity Azure response function and validate dry runs in a test subscription.
4. Calibrate transition and sensor likelihoods from labeled incident replays.
5. Exercise restoration, rollback, and containment-escape runbooks with responders.
