"""Streamlit dashboard for the graph containment MVP."""

import json
import os
from pathlib import Path

import streamlit as st
from pyvis.network import Network

from src import ContainmentGraph
from src.datasets import discover_datasets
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
    supabase_tab,
    rubric_tab,
) = st.tabs(
    [
        "Graph",
        "Incident paths",
        "Asset inventory",
        "Dataset debug",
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
