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

- **Overmind:** import real cloud/Kubernetes resources and dependency relationships; use blast-radius ideas to enrich structural importance.
- **Ossprey Security:** turn malicious or suspicious open-source packages into supply-chain signals on repositories, CI runners, images, and deployed services.
- **Supabase:** persist asset and relationship tables, incident snapshots, and analyst decisions. A starter schema is in `supabase/schema.sql`.
- **Modal:** run large path searches, Monte Carlo propagation simulations, or batch risk recomputation as scalable Python jobs.

The initial MVP stays local and deterministic so it can be demonstrated without sponsor credentials. Integrations can replace or enrich the sample JSON without changing the core engine.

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

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
python -m unittest discover -s tests -v
```

## Next competition milestones

1. Add CSV/JSON import and an analyst form for nodes and connections.
2. Feed calculated importance into `graph_agent` to estimate candidate transition probabilities.
3. Import Overmind infrastructure snapshots or source output.
4. Ingest Ossprey supply-chain findings as likelihood evidence.
5. Persist incident snapshots and feedback in Supabase.
6. Run probabilistic blast-radius simulations on Modal.
7. Add operational dependency constraints so essential services, quorum, logging, and forensic access remain available.
