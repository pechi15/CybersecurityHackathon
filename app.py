"""Streamlit dashboard for the graph containment MVP."""

from pathlib import Path

import streamlit as st
from pyvis.network import Network

from src import ContainmentGraph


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
}


@st.cache_resource
def load_graph() -> ContainmentGraph:
    return ContainmentGraph.from_json(ROOT / "data" / "sample_topology.json")


def render_network(engine: ContainmentGraph, selected: str) -> None:
    importance = engine.importance_scores()
    risk = engine.risk_scores()
    network = Network(height="620px", width="100%", bgcolor="#07111f", font_color="#e2e8f0", directed=True)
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
    network.set_options('{"interaction":{"hover":true,"navigationButtons":true},"physics":{"stabilization":{"iterations":150}}}')
    st.iframe(network.generate_html(), height=640)


st.set_page_config(page_title="Containment Graph", page_icon="🛡️", layout="wide")
engine = load_graph()

st.title("Containment Graph")
st.caption("Explainable asset importance, attack paths, and low-disruption containment")

candidate_nodes = [node for node in engine.assets.values() if node.kind != "external"]
default_index = next(index for index, node in enumerate(candidate_nodes) if node.id == "dev-workstation")
selected = st.sidebar.selectbox(
    "Suspected or compromised node",
    candidate_nodes,
    index=default_index,
    format_func=lambda node: f"{node.name} · {node.status}",
).id
st.sidebar.markdown("**Legend**  \n🔴 Incident origin  \n🟡 Crown jewel  \nOrange edge: higher propagation probability")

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

graph_tab, incident_tab, inventory_tab, rubric_tab = st.tabs(
    ["Graph", "Incident paths", "Asset inventory", "Importance rubric"]
)

with graph_tab:
    render_network(engine, selected)

with incident_tab:
    if not paths:
        st.success("No modeled attack path reaches a crown jewel from this node.")
    else:
        st.error(
            f"{len(paths)} modeled path(s) reach {len(blast['reachable_crown_jewels'])} crown jewel(s)."
        )
        st.markdown("#### Dangerous paths")
        for path in paths:
            st.code("  →  ".join(engine.assets[node_id].name for node_id in path), language=None)
        st.markdown("#### Candidate containment actions")
        st.caption("Ranked by dangerous-path coverage and protected importance per disruption cost. Human approval is required.")
        st.dataframe(actions, width="stretch", hide_index=True)

with inventory_tab:
    st.dataframe(
        sorted(engine.node_rows(), key=lambda row: row["risk"], reverse=True),
        width="stretch",
        hide_index=True,
    )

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
