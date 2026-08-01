"""Interactive dashboard for the unified probabilistic containment model."""

from html import escape
from pathlib import Path

import streamlit as st
from pyvis.network import Network
from streamlit.components.v1 import html as render_html

from src import ContainmentGraph, ContainmentPlan, ContainmentPlanner, IncidentBelief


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
    transitions = planner.full_information_transitions(temperature=temperature)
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
        transition = transitions.get((edge.source, edge.target))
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
engine = load_graph()
planner = ContainmentPlanner(engine)

st.title("Containment Graph")
st.caption(
    "Infer where an attacker may already have travelled, then balance expected breach loss "
    "against the operational impact of containment."
)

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
if not candidate_nodes:
    st.error("The topology does not contain an internal node to analyze.")
    st.stop()
default_index = next(
    (index for index, node in enumerate(candidate_nodes) if node.status == "suspected"),
    0,
)
detected = st.sidebar.selectbox(
    "Alert detected at",
    candidate_nodes,
    index=default_index,
    format_func=lambda node: f"{node.name} · {node.status}",
).id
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

graph_tab, plan_tab, uncertainty_tab, paths_tab, inventory_tab, model_tab = st.tabs(
    [
        "Graph",
        "Containment plan",
        "Inferred intrusion",
        "Worst-case paths",
        "Asset inventory",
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
