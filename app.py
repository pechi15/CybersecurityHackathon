"""Streamlit dashboard for the graph containment MVP."""

import json
import os
import hashlib
from pathlib import Path

import streamlit as st
from pyvis.network import Network

from src import ContainmentGraph
from src.datasets import discover_datasets
from src.triage import (
    InMemoryCaseStore,
    ProposalStatus,
    SimulationResponseExecutor,
    TriageAgent,
    TriagePolicy,
    TriageSafetyError,
    incident_from_graph,
)
from src.triage_integrations import FixtureSignalSource
from src.triage_store import SupabaseTriageStore
from src.supabase_store import (
    SupabaseConfigurationError,
    SupabaseGraphStore,
)


ROOT = Path(__file__).parent
KIND_COLORS = {
    "external": "#64748b",
    "device": "#38bdf8",
    "identity": "#c084fc",
    "identity_service": "#a855f7",
    "network": "#22d3ee",
    "saas": "#f59e0b",
    "compute": "#fb923c",
    "orchestrator": "#f97316",
    "service": "#34d399",
    "database": "#eab308",
    "storage": "#facc15",
    "security_control": "#14b8a6",
    "software_package": "#f472b6",
}


def app_configuration() -> dict[str, str]:
    keys = (
        "SUPABASE_URL",
        "SUPABASE_SECRET_KEY",
        "SUPABASE_KEY",
        "SUPABASE_SERVICE_ROLE_KEY",
    )
    values = {key: os.environ.get(key, "") for key in keys}
    try:
        for key in keys:
            if st.secrets.get(key):
                values[key] = str(st.secrets[key])
    except FileNotFoundError:
        pass
    return values


def configured_store() -> SupabaseGraphStore:
    return SupabaseGraphStore.from_environment(app_configuration())


def render_network(engine: ContainmentGraph, selected: str) -> None:
    importance = engine.importance_scores()
    risk = engine.risk_scores()
    network = Network(
        height="620px",
        width="100%",
        bgcolor="#07111f",
        font_color="#e2e8f0",
        directed=True,
    )
    network.barnes_hut(gravity=-3800, central_gravity=0.25, spring_length=170)

    for node in engine.assets.values():
        color = "#ef4444" if node.id == selected else KIND_COLORS.get(node.kind, "#94a3b8")
        if node.crown_jewel and node.id != selected:
            color = "#facc15"
        title = (
            f"<b>{node.name}</b><br>Type: {node.kind}<br>Function: {node.business_function}"
            f"<br>Provider: {node.provider}<br>Importance: {importance[node.id]}"
            f"<br>Risk: {risk[node.id]}<br>Status: {node.status}"
        )
        network.add_node(
            node.id,
            label=node.name,
            title=title,
            color=color,
            size=16 + importance[node.id] / 6,
            borderWidth=4 if node.crown_jewel else 1,
        )

    for edge in engine.relationships:
        network.add_edge(
            edge.source,
            edge.target,
            title=f"{edge.relationship} · {edge.protocol} · p={edge.attack_probability}",
            label=edge.relationship.replace("_", " "),
            color="#f97316" if edge.attack_probability >= 0.6 else "#64748b",
            width=1 + edge.attack_probability * 3,
            dashes=edge.attack_probability == 0,
        )
    network.set_options(
        '{"interaction":{"hover":true,"navigationButtons":true},'
        '"physics":{"stabilization":{"iterations":150}}}'
    )
    st.iframe(network.generate_html(), height=640)


def triage_runtime(engine: ContainmentGraph, selected: str) -> tuple[TriageAgent, str]:
    """Return one isolated simulation runtime per scenario and selected origin."""
    scenario_id = str(engine.metadata.get("id", "scenario"))
    key = f"triage-runtime:{scenario_id}:{selected}"
    if key not in st.session_state:
        incident_id = f"incident-{scenario_id}-{selected}"
        incident = incident_from_graph(engine, incident_id=incident_id)
        incident.compromised_node = selected
        store = InMemoryCaseStore()
        store.add(incident)
        st.session_state[key] = TriageAgent(
            store,
            executor=SimulationResponseExecutor(),
        )
    return st.session_state[key], f"incident-{scenario_id}-{selected}"


st.set_page_config(page_title="Containment Graph", page_icon="🛡️", layout="wide")
st.title("Containment Graph")
st.caption("Explainable asset importance, attack paths, and low-disruption containment")

source = st.sidebar.radio("Graph source", ["Local datasets", "Supabase"])
store: SupabaseGraphStore | None = None

if source == "Local datasets":
    catalog = discover_datasets(ROOT / "data")
    dataset_name = st.sidebar.selectbox("Incident dataset", list(catalog))
    engine = ContainmentGraph.from_json(catalog[dataset_name])
else:
    try:
        store = configured_store()
        remote_scenarios = store.list_scenarios()
    except (SupabaseConfigurationError, Exception) as exc:
        st.sidebar.error(f"Supabase is unavailable: {exc}")
        st.info(
            "Configure `SUPABASE_URL` and `SUPABASE_SECRET_KEY`, then run "
            "`supabase/schema.sql` in the Supabase SQL editor."
        )
        st.stop()
    if not remote_scenarios:
        st.sidebar.warning("No scenarios are stored in Supabase yet.")
        st.stop()
    remote_by_name = {row["name"]: row["id"] for row in remote_scenarios}
    dataset_name = st.sidebar.selectbox("Supabase scenario", list(remote_by_name))
    engine = store.load_graph(remote_by_name[dataset_name])

st.sidebar.caption(engine.metadata.get("description", ""))
candidate_nodes = [node for node in engine.assets.values() if node.kind != "external"]
default_id = engine.metadata.get("default_compromised")
default_index = next(
    (index for index, node in enumerate(candidate_nodes) if node.id == default_id),
    0,
)
selected = st.sidebar.selectbox(
    "Suspected or compromised node",
    candidate_nodes,
    index=default_index,
    format_func=lambda node: f"{node.name} · {node.status}",
).id
st.sidebar.markdown(
    "**Legend**  \n🔴 Incident origin  \n🟡 Crown jewel  \n"
    "Orange edge: higher propagation probability"
)

blast = engine.cyber_blast_radius(selected)
paths = engine.incident_paths(selected)
actions = engine.containment_actions(selected)
importance = engine.importance_scores()
risk = engine.risk_scores()

metric_columns = st.columns(4)
metric_columns[0].metric("Selected importance", f"{importance[selected]:.1f}/100")
metric_columns[1].metric("Selected risk", f"{risk[selected]:.1f}/100")
metric_columns[2].metric("Reachable assets", len(blast["reachable_nodes"]))
metric_columns[3].metric("Paths to crown jewels", len(paths))

(
    graph_tab,
    incident_tab,
    inventory_tab,
    debug_tab,
    triage_tab,
    supabase_tab,
    rubric_tab,
) = st.tabs(
    [
        "Graph",
        "Incident paths",
        "Asset inventory",
        "Dataset debug",
        "Post-containment triage",
        "Supabase",
        "Importance rubric",
    ]
)

with graph_tab:
    render_network(engine, selected)

with incident_tab:
    if not paths:
        st.success("No modeled attack path reaches a crown jewel from this node.")
    else:
        st.error(
            f"{len(paths)} modeled path(s) reach "
            f"{len(blast['reachable_crown_jewels'])} crown jewel(s)."
        )
        st.markdown("#### Dangerous paths")
        for path in paths:
            st.code(
                "  →  ".join(engine.assets[node_id].name for node_id in path),
                language=None,
            )
        st.markdown("#### Candidate containment actions")
        st.caption(
            "Ranked by dangerous-path coverage and protected importance per disruption cost. "
            "Human approval is required."
        )
        st.dataframe(actions, width="stretch", hide_index=True)

with inventory_tab:
    st.dataframe(
        sorted(engine.node_rows(), key=lambda row: row["risk"], reverse=True),
        width="stretch",
        hide_index=True,
    )

with debug_tab:
    expected_paths = int(engine.metadata.get("expected_min_paths", 0))
    debug_status = len(paths) >= expected_paths if selected == default_id else None
    st.json(
        {
            "scenario": engine.metadata,
            "selected_node": selected,
            "expected_min_paths_for_default": expected_paths,
            "actual_paths": len(paths),
            "default_scenario_check_passed": debug_status,
            "blast_radius": blast,
        }
    )
    st.markdown("#### Raw relationships")
    st.dataframe(
        [
            {
                "source": edge.source,
                "target": edge.target,
                "type": edge.relationship,
                "attack_probability": edge.attack_probability,
                "blockable": edge.blockable,
                "disruption_cost": edge.disruption_cost,
            }
            for edge in engine.relationships
        ],
        width="stretch",
        hide_index=True,
    )
    st.download_button(
        "Download current graph JSON",
        data=json.dumps(engine.to_dict(), indent=2),
        file_name=f"{engine.metadata.get('id', 'scenario')}.json",
        mime="application/json",
    )

with triage_tab:
    st.markdown("#### Deny · deceive · devalue · recover")
    st.caption(
        "Deterministic simulation only. Evidence and containment gates apply before assessment; "
        "every response requires analyst approval and no external system is changed."
    )
    triage_agent, triage_incident_id = triage_runtime(engine, selected)
    triage_incident = triage_agent.store.get(triage_incident_id)
    status_columns = st.columns(4)
    status_columns[0].metric("Phase", triage_incident.phase.value.replace("_", " ").title())
    status_columns[1].metric("Evidence preserved", "Yes" if triage_incident.evidence_preserved else "No")
    status_columns[2].metric("Containment verified", "Yes" if triage_incident.containment_verified else "No")
    status_columns[3].metric("Observations", len(triage_incident.observations))

    workflow_columns = st.columns(4)
    if workflow_columns[0].button(
        "1. Preserve evidence",
        disabled=triage_incident.evidence_preserved,
        key=f"preserve:{triage_incident_id}",
    ):
        snapshot = json.dumps(engine.to_dict(), sort_keys=True).encode("utf-8")
        triage_agent.preserve_evidence(
            triage_incident_id,
            f"fixture://evidence/{triage_incident_id}",
            hashlib.sha256(snapshot).hexdigest(),
        )
        st.rerun()
    if workflow_columns[1].button(
        "2. Verify containment",
        disabled=not triage_incident.evidence_preserved or triage_incident.containment_verified,
        key=f"containment:{triage_incident_id}",
    ):
        triage_agent.verify_containment(triage_incident_id, verified=True)
        st.rerun()
    replay_events = list((engine.metadata.get("triage") or {}).get("observations", ()))
    if workflow_columns[2].button(
        "3. Ingest replay signals",
        disabled=not replay_events,
        key=f"signals:{triage_incident_id}",
    ):
        source = FixtureSignalSource(triage_incident_id, replay_events)
        accepted = triage_agent.ingest(triage_incident_id, source.fetch())
        st.success(f"Accepted {accepted} new redacted observation(s).")
    if workflow_columns[3].button(
        "4. Assess and propose",
        disabled=not (
            triage_incident.evidence_preserved and triage_incident.containment_verified
        ),
        key=f"assess:{triage_incident_id}",
    ):
        try:
            triage_agent.assess(triage_incident_id)
            triage_agent.propose(triage_incident_id, TriagePolicy(max_actions=8))
        except TriageSafetyError as exc:
            st.error(str(exc))
        st.rerun()

    assessment = triage_incident.latest_assessment
    if assessment:
        st.markdown("##### Attacker-knowledge belief")
        st.caption(
            f"Posterior expected loss: {assessment.expected_loss:.2f}. Probabilities combine "
            "reachable attack paths and sensor evidence with a noisy-OR model."
        )
        st.dataframe(
            [
                {
                    "knowledge": item.item_id,
                    "kind": item.kind.value,
                    "subject": engine.assets[item.subject].name if item.subject in engine.assets else item.subject,
                    "learned_probability": item.learned_probability,
                    "validity": item.validity.value,
                    "evidence": ", ".join(item.evidence_ids) or "graph inference",
                }
                for item in sorted(
                    assessment.beliefs,
                    key=lambda value: value.learned_probability,
                    reverse=True,
                )
            ],
            width="stretch",
            hide_index=True,
        )

        timeline_column, integrity_column = st.columns(2)
        with timeline_column:
            st.markdown("##### Evidence timeline")
            if assessment.timeline:
                st.dataframe(
                    [
                        {
                            "time": item.observed_at.isoformat(),
                            "event": item.summary,
                            "MITRE tactic": item.mitre_tactic,
                        }
                        for item in assessment.timeline
                    ],
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.info("No replay observations loaded; assessment uses graph evidence only.")
        with integrity_column:
            st.markdown("##### Data-integrity findings")
            if assessment.integrity_findings:
                st.dataframe(
                    [
                        {
                            "subject": item.subject,
                            "path": item.path,
                            "status": item.status,
                            "clean version": bool(item.clean_version_uri),
                            "evidence copy": item.evidence_copy_preserved,
                        }
                        for item in assessment.integrity_findings
                    ],
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.success("No modeled integrity difference in this replay.")

    if triage_incident.proposals:
        st.markdown("##### Ranked response proposals")
        st.dataframe(
            [
                {
                    "action": item.action_type,
                    "target": item.target,
                    "risk reduction": item.expected_risk_reduction,
                    "loss after": item.expected_loss_after,
                    "information gain": item.information_gain,
                    "operational impact": item.operational_impact,
                    "reversible": item.reversible,
                    "status": item.status.value,
                }
                for item in triage_incident.proposals.values()
            ],
            width="stretch",
            hide_index=True,
        )
        for proposal in triage_incident.proposals.values():
            with st.expander(f"{proposal.action_type} · {proposal.target} · {proposal.status.value}"):
                st.write(proposal.explanation)
                st.caption(f"Dry run: {proposal.dry_run_summary}")
                st.caption(
                    "Affected graph: "
                    + (", ".join(proposal.affected_dependencies) or "target only")
                )
                st.code("\n".join(f"✓ {item}" for item in proposal.preconditions), language=None)
                st.write(f"**Rollback:** {proposal.rollback}")
                st.write(f"**Verification:** {proposal.verification_query}")
                action_columns = st.columns(4)
                if action_columns[0].button("Dry run", key=f"dry:{proposal.id}"):
                    preview = triage_agent.dry_run(triage_incident_id, proposal.id)
                    (st.success if preview.allowed else st.warning)(preview.summary)
                if action_columns[1].button(
                    "Approve",
                    disabled=(
                        proposal.status is not ProposalStatus.PROPOSED
                        or triage_incident.phase.value != "awaiting_approval"
                    ),
                    key=f"approve:{proposal.id}",
                ):
                    triage_agent.approve(triage_incident_id, proposal.id, "demo-analyst")
                    st.rerun()
                if action_columns[2].button(
                    "Execute simulation",
                    disabled=proposal.status is not ProposalStatus.APPROVED or not proposal.reversible,
                    key=f"execute:{proposal.id}",
                ):
                    triage_agent.execute(triage_incident_id, proposal.id)
                    st.rerun()
                if action_columns[3].button(
                    "Verify",
                    disabled=proposal.status is not ProposalStatus.EXECUTED,
                    key=f"verify:{proposal.id}",
                ):
                    triage_agent.verify(triage_incident_id, proposal.id)
                    st.rerun()

    if triage_incident.phase.value == "monitoring":
        st.info("The verified action is in monitoring. Only an analyst can close the incident.")
        if st.button("Resolve as demo analyst", key=f"resolve:{triage_incident_id}"):
            triage_agent.resolve(triage_incident_id, "demo-analyst")
            st.rerun()

    if triage_incident.action_events:
        with st.expander("Append-only action audit"):
            st.dataframe(triage_incident.action_events, width="stretch", hide_index=True)

with supabase_tab:
    st.markdown("#### Supabase persistence")
    st.caption(
        "The Python backend uses a secret key; it is never sent to the browser or stored in the dataset."
    )
    try:
        store = store or configured_store()
    except SupabaseConfigurationError:
        st.info(
            "Not configured. Add `SUPABASE_URL` and `SUPABASE_SECRET_KEY` to "
            "`.streamlit/secrets.toml` or your environment."
        )
    else:
        st.success("Supabase credentials are configured.")
        if st.button(
            "Replace this scenario in Supabase",
            help="Deletes and recreates rows only for this scenario ID.",
        ):
            try:
                result = store.replace_graph(engine)
                st.success(
                    f"Stored {result['assets']} assets and "
                    f"{result['relationships']} relationships."
                )
            except Exception as exc:
                st.error(f"Supabase write failed: {exc}")
        if st.button(
            "Store redacted triage case",
            disabled=triage_incident.latest_assessment is None,
            help="Stores hashes, evidence pointers, beliefs, proposals, and audit events; never raw evidence.",
        ):
            try:
                result = SupabaseTriageStore(store.client).save_case(triage_incident)
                st.success(
                    f"Stored triage case {result['incident_id']} with "
                    f"{result['observations']} observation(s) and "
                    f"{result['proposals']} proposal(s)."
                )
            except Exception as exc:
                st.error(
                    "Triage persistence failed. Store the scenario first and apply the expanded "
                    f"schema. Details: {exc}"
                )
        try:
            st.dataframe(store.list_scenarios(), width="stretch", hide_index=True)
        except Exception as exc:
            st.error(f"Could not list scenarios: {exc}")

with rubric_tab:
    st.markdown(
        """
The score is **Overmind-inspired**, using live dependency and blast-radius ideas, but it is not an official Overmind formula.

| Factor | Weight | Reviewer question |
|---|---:|---|
| Business criticality | 30% | Which business function stops if this asset fails? |
| Data sensitivity | 20% | What is the confidentiality or integrity impact? |
| Availability requirement | 15% | How long can it be unavailable? |
| Dependency influence | 15% | How many important functions depend on or pass through it? |
| Irreplaceability | 10% | Is there a replica, workaround, or tested recovery path? |
| Privilege level | 10% | What authority does compromise of this node grant? |

Human-entered factors use a 0–5 scale. Dependency influence is calculated from PageRank and betweenness centrality. The weighted result is normalized to 0–100. **Importance is deliberately separate from vulnerability and compromise likelihood.**
        """
    )
