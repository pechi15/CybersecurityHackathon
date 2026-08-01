"""Interactive dashboard for the unified probabilistic containment model."""

import json
import os
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Any

import streamlit as st
from pyvis.network import Network
from streamlit.components.v1 import html as render_html

from src import ContainmentGraph, ContainmentPlan, ContainmentPlanner, IncidentBelief
from src.datasets import discover_datasets
from src.supabase_store import SupabaseConfigurationError, SupabaseGraphStore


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


@dataclass(frozen=True)
class DatasetContext:
    graph: ContainmentGraph
    source: str
    dataset_id: str
    label: str
    description: str
    revision: str = ""


@st.cache_resource
def load_local_graph(path: str, modified_ns: int) -> ContainmentGraph:
    """Cache a bundled graph until its file modification time changes."""
    del modified_ns
    return ContainmentGraph.from_json(path)


@st.cache_data(ttl=60, show_spinner=False)
def load_remote_catalog(url: str, key: str, workspace_id: str) -> list[dict[str, Any]]:
    return SupabaseGraphStore(url, key, workspace_id).list_scenarios()


@st.cache_resource
def load_remote_graph(
    url: str,
    key: str,
    workspace_id: str,
    scenario_id: str,
    revision: str,
) -> ContainmentGraph:
    del revision
    return SupabaseGraphStore(url, key, workspace_id).load_graph(scenario_id)


def server_configuration() -> dict[str, str]:
    """Combine server environment and Streamlit secrets without browser input."""
    names = ("SUPABASE_URL", "SUPABASE_SECRET_KEY", "SUPABASE_WORKSPACE_ID")
    values = {name: os.environ[name] for name in names if os.environ.get(name)}
    try:
        for name in names:
            if name in st.secrets and st.secrets[name]:
                values[name] = str(st.secrets[name])
    except FileNotFoundError:
        pass
    return values


def local_dataset_context() -> DatasetContext:
    datasets = discover_datasets(ROOT / "data")
    if not datasets:
        raise RuntimeError("No valid local scenario datasets were found")
    selected_name = st.sidebar.selectbox(
        "Dataset",
        list(datasets),
        key="local_dataset",
    )
    path = datasets[selected_name]
    graph = load_local_graph(str(path), path.stat().st_mtime_ns)
    return DatasetContext(
        graph=graph,
        source="bundled",
        dataset_id=str(graph.metadata.get("id", path.stem)),
        label=str(graph.metadata.get("name", selected_name)),
        description=str(graph.metadata.get("description", "")),
    )


def choose_dataset() -> DatasetContext:
    """Select a bundled or read-only remote topology with a safe fallback."""
    config = server_configuration()
    remote_configured = all(
        config.get(name)
        for name in ("SUPABASE_URL", "SUPABASE_SECRET_KEY", "SUPABASE_WORKSPACE_ID")
    )
    sources = ["Bundled datasets"]
    if remote_configured:
        sources.append("Supabase")
    source = st.sidebar.radio("Topology source", sources, key="topology_source")

    if source != "Supabase":
        if not remote_configured:
            st.sidebar.caption(
                "Optional Supabase source is disabled until server-side secrets are configured."
            )
        return local_dataset_context()

    if st.sidebar.button("Refresh Supabase catalog", key="refresh_supabase"):
        load_remote_catalog.clear()
        load_remote_graph.clear()
    try:
        url = config["SUPABASE_URL"]
        key = config["SUPABASE_SECRET_KEY"]
        workspace_id = config["SUPABASE_WORKSPACE_ID"]
        catalog = load_remote_catalog(url, key, workspace_id)
        if not catalog:
            raise SupabaseConfigurationError(
                "The configured workspace does not contain a scenario."
            )
        by_id = {str(row["id"]): row for row in catalog}
        scenario_id = st.sidebar.selectbox(
            "Supabase scenario",
            list(by_id),
            format_func=lambda value: str(by_id[value].get("name", value)),
            key="remote_dataset",
        )
        selected = by_id[scenario_id]
        revision = str(selected.get("revision", selected.get("updated_at", "")))
        graph = load_remote_graph(url, key, workspace_id, scenario_id, revision)
        return DatasetContext(
            graph=graph,
            source="Supabase (read-only)",
            dataset_id=scenario_id,
            label=str(selected.get("name", scenario_id)),
            description=str(selected.get("description", "")),
            revision=revision,
        )
    except Exception as exc:  # keep the decision model usable on remote failure
        st.sidebar.error(f"Supabase unavailable: {exc}")
        st.sidebar.warning("Using a bundled scenario for this run.")
        fallback = local_dataset_context()
        return DatasetContext(
            graph=fallback.graph,
            source="bundled fallback",
            dataset_id=fallback.dataset_id,
            label=fallback.label,
            description=fallback.description,
        )


def probability_color(probability: float, fallback: str) -> str:
    if probability >= 0.65:
        return "#ef4444"
    if probability >= 0.30:
        return "#f97316"
    if probability >= 0.10:
        return "#fb923c"
    return fallback


def render_network(
    engine: ContainmentGraph,
    planner: ContainmentPlanner,
    detected: str,
    belief: IncidentBelief,
    plan: ContainmentPlan,
    temperature: float,
) -> None:
    importance = engine.importance_scores()
    risk = engine.risk_scores()
    network = Network(
        height="620px",
        width="100%",
        bgcolor="#07111f",
        font_color="#e2e8f0",
        directed=True,
        cdn_resources="in_line",
    )
    network.barnes_hut(gravity=-3800, central_gravity=0.25, spring_length=170)

    for node in engine.assets.values():
        compromise = belief.compromise_probability[node.id]
        location = belief.location_probability[node.id]
        entry = belief.entry_probability[node.id]
        color = probability_color(
            compromise,
            KIND_COLORS.get(node.kind, "#94a3b8"),
        )
        if node.crown_jewel and compromise < 0.10:
            color = "#facc15"
        if node.id in plan.quarantined_nodes:
            color = "#a78bfa"
        if node.id == detected:
            color = "#ef4444"
        title = (
            f"<b>{escape(node.name)}</b><br>Type: {escape(node.kind)}"
            f"<br>Function: {escape(node.business_function)}"
            f"<br>Importance: {importance[node.id]:.1f}"
            f"<br>Risk: {risk[node.id]:.1f}"
            f"<br>P(entry): {entry:.1%}"
            f"<br>P(current): {location:.1%}"
            f"<br>P(compromised): {compromise:.1%}"
        )
        network.add_node(
            node.id,
            label=node.name,
            title=title,
            color=color,
            size=16 + importance[node.id] / 6,
            borderWidth=5 if node.id == detected else 4 if node.crown_jewel else 1,
            shape="box" if node.id in plan.quarantined_nodes else "dot",
        )

    for edge in engine.relationships:
        transition = planner.transition_for_relationship(
            edge,
            temperature=temperature,
        )
        is_cut = (edge.source, edge.target) in plan.cut_edges
        if transition:
            detail = (
                f"choice={transition.choice_probability:.3f} · "
                f"success={transition.success_probability:.3f} · "
                f"transition={transition.transition_probability:.3f}"
            )
            width = 1 + transition.transition_probability * 6
            color = "#ef4444" if is_cut else "#f97316"
        else:
            detail = "operational dependency"
            width = 1
            color = "#475569"
        network.add_edge(
            edge.source,
            edge.target,
            title=f"{escape(edge.relationship)} · {escape(edge.protocol)} · {detail}",
            label=("CUT · " if is_cut else "") + edge.relationship.replace("_", " "),
            color=color,
            width=width,
            dashes=is_cut or transition is None,
        )
    network.set_options(
        '{"interaction":{"hover":true,"navigationButtons":true},'
        '"physics":{"stabilization":{"iterations":150}}}'
    )
    render_html(network.generate_html(), height=640, scrolling=False)


st.set_page_config(page_title="Containment Graph", page_icon="🛡️", layout="wide")
st.sidebar.markdown("### Topology data")
dataset = choose_dataset()
engine = dataset.graph
planner = ContainmentPlanner(engine)

st.title("Containment Graph")
st.caption(
    "Infer where an attacker may already have travelled, then balance expected breach loss "
    "against the operational impact of containment."
)
st.info(
    f"**{dataset.label}** · {dataset.source} · "
    f"{len(engine.assets)} assets · {len(engine.relationships)} directed relationships"
)
if dataset.description:
    st.caption(dataset.description)

candidate_ids = [
    node.id for node in engine.assets.values() if node.kind != "external"
]
if not candidate_ids:
    st.error("The topology does not contain an internal node to analyze.")
    st.stop()
default_detected = str(
    engine.metadata.get("default_detected")
    or engine.metadata.get("default_compromised")
    or ""
)
if default_detected not in candidate_ids:
    default_detected = next(
        (
            node_id
            for node_id in candidate_ids
            if engine.assets[node_id].status in {"confirmed", "suspected"}
        ),
        candidate_ids[0],
    )
if st.session_state.get("detected_node") not in candidate_ids:
    st.session_state["detected_node"] = default_detected

st.sidebar.divider()
st.sidebar.markdown("### Incident model")
detected = st.sidebar.selectbox(
    "Alert detected at",
    candidate_ids,
    format_func=lambda node_id: (
        f"{engine.assets[node_id].name} · {engine.assets[node_id].status}"
    ),
    key="detected_node",
)
st.sidebar.caption(
    "The alert location is evidence—not an assumption about the original entry point or current location."
)
temperature = st.sidebar.slider(
    "Attacker temperature τ",
    min_value=0.05,
    max_value=1.0,
    value=0.25,
    step=0.05,
    help="Lower values make the attacker more deterministic; higher values increase exploration.",
)
max_history = st.sidebar.slider("Entry lookback (hops)", 1, 6, 4)
max_delay = st.sidebar.slider("Maximum alert delay (hops)", 0, 2, 1)
horizon = st.sidebar.slider("Planning horizon", 1, 6, 4)
operational_weight = st.sidebar.slider(
    "Operational-impact weight λ",
    min_value=0.0,
    max_value=5.0,
    value=0.5,
    step=0.1,
)
max_actions = st.sidebar.slider("Maximum containment operations", 1, 4, 3)
st.sidebar.warning("Reference decision support only. Containment actions require human approval.")

with st.spinner("Inferring intrusion histories and evaluating containment plans…"):
    belief, plan = planner.analyze(
        detected,
        max_history=max_history,
        max_detection_delay=max_delay,
        temperature=temperature,
        horizon=horizon,
        operational_weight=operational_weight,
        max_actions=max_actions,
    )

importance = engine.importance_scores()
likely_entry, likely_entry_probability = max(
    belief.entry_probability.items(),
    key=lambda item: item[1],
)
likely_entry_name = engine.assets[likely_entry].name

metric_columns = st.columns(4)
metric_columns[0].metric("Alert-node importance", f"{importance[detected]:.1f}/100")
metric_columns[1].metric(
    "Most likely entry",
    likely_entry_name,
    f"{likely_entry_probability:.1%} posterior",
)
metric_columns[2].metric(
    "Expected loss reduction",
    f"{plan.risk_reduction_percent:.1f}%",
    f"{plan.risk_reduction:.1f} value units",
)
metric_columns[3].metric(
    "Operational impact",
    f"{plan.operational_impact:.1f}",
    f"{len(plan.actions)} operation(s)",
    delta_color="inverse",
)

(
    graph_tab,
    plan_tab,
    uncertainty_tab,
    paths_tab,
    inventory_tab,
    dataset_tab,
    model_tab,
) = st.tabs(
    [
        "Graph",
        "Containment plan",
        "Inferred intrusion",
        "Worst-case paths",
        "Asset inventory",
        "Dataset",
        "Model",
    ]
)

with graph_tab:
    st.caption(
        "Node color reflects inferred compromise probability. Purple boxes are quarantined; "
        "red dashed edges are proposed cuts."
    )
    render_network(engine, planner, detected, belief, plan, temperature)

with plan_tab:
    if plan.actions:
        st.markdown("#### Selected joint action")
        st.dataframe(plan.action_rows(), use_container_width=True, hide_index=True)
    else:
        st.info("The balanced objective selected monitoring with no immediate network cut.")
    plan_metrics = st.columns(4)
    plan_metrics[0].metric("Expected loss before", f"{plan.expected_loss_before:.1f}")
    plan_metrics[1].metric("Expected loss after", f"{plan.expected_loss_after:.1f}")
    plan_metrics[2].metric("Containment coverage", f"{plan.containment_coverage:.1%}")
    plan_metrics[3].metric("Combined objective", f"{plan.objective:.4f}")
    if plan.strict_containment:
        st.success("Strict containment holds across the enumerated posterior scenarios.")
    else:
        st.warning(
            "This is a risk-balanced plan, not strict containment across every scenario. "
            "Increase the action budget or lower λ to prioritize risk reduction."
        )
    st.caption(
        f"{plan.optimality_scope}; {plan.candidates_evaluated} feasible plans evaluated."
    )

with uncertainty_tab:
    probability_rows = [
        {
            "asset": engine.assets[node_id].name,
            "P(entry)": round(belief.entry_probability[node_id], 4),
            "P(current)": round(belief.location_probability[node_id], 4),
            "P(compromised)": round(belief.compromise_probability[node_id], 4),
        }
        for node_id in engine.assets
        if max(
            belief.entry_probability[node_id],
            belief.location_probability[node_id],
            belief.compromise_probability[node_id],
        )
        >= 0.001
    ]
    st.markdown("#### Posterior node probabilities")
    st.dataframe(probability_rows, use_container_width=True, hide_index=True)
    st.markdown("#### Most likely hidden histories")
    st.dataframe(belief.scenario_rows(), use_container_width=True, hide_index=True)

with paths_tab:
    paths = engine.incident_paths(detected, max_paths=30)
    st.caption(
        "These are bounded deterministic paths from the alert node. The planner itself uses "
        "the posterior scenarios shown above rather than assuming the alert node was the entry."
    )
    if not paths:
        st.success("No modeled path reaches a crown jewel from the alert node.")
    else:
        for path in paths:
            st.code("  →  ".join(engine.assets[node_id].name for node_id in path), language=None)

with inventory_tab:
    st.dataframe(
        sorted(engine.node_rows(), key=lambda row: row["risk"], reverse=True),
        use_container_width=True,
        hide_index=True,
    )

with dataset_tab:
    st.markdown("#### Scenario metadata")
    st.json(engine.metadata)
    st.markdown("#### Directed relationships")
    st.dataframe(
        [
            {
                "source": edge.source,
                "target": edge.target,
                "relationship": edge.relationship,
                "protocol": edge.protocol,
                "success_probability": edge.success_probability,
                "blockable": edge.blockable,
                "disruption_cost": edge.disruption_cost,
            }
            for edge in engine.relationships
        ],
        use_container_width=True,
        hide_index=True,
    )
    st.download_button(
        "Download active scenario JSON",
        data=json.dumps(engine.to_dict(), indent=2) + "\n",
        file_name=f"{dataset.dataset_id}.json",
        mime="application/json",
    )
    st.caption(
        "Changing the dataset rebuilds the topology and Bayesian belief. Planner control "
        "values are retained; an invalid alert node resets to the dataset default."
    )

with model_tab:
    st.markdown(
        r"""
### One integrated model

For each available outgoing edge, the attacker chooses using an entropy-regularized softmax over values visible from its history:

$$
\pi_A(a\mid h_t)=\frac{\exp(Q_A(b_t^A,h_t,a)/\tau)}
{\sum_{a'}\exp(Q_A(b_t^A,h_t,a')/\tau)}.
$$

The topology stores a separate probability that an attempted traversal succeeds. Therefore:

$$
P(u\rightarrow v)=P(\text{choose }u\rightarrow v)\,P(\text{success}\mid\text{attempt}).
$$

The defender maintains a Bayesian belief over hidden entry node, entry time, current location, and compromised footprint. It evaluates bounded containment actions with:

$$
J_D(d)=\frac{E[\text{compromise loss}\mid d]}{\sum_v I_v}
+\lambda\frac{C_{sys}(d)}{C_{sys}^{max}}.
$$

The selected plan is the exact minimum within the displayed finite candidate/action limits. It is a quantal-response Stackelberg approximation—not an automatic enforcement system or proof of empirical risk.
        """
    )
