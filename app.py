"""Interactive dashboard for the unified probabilistic containment model."""

import hashlib
import json
import os
from collections import Counter, defaultdict
from dataclasses import dataclass
from html import escape
from pathlib import Path
from textwrap import wrap
from typing import Any

import networkx as nx
import streamlit as st
from pyvis.network import Network

from src import ContainmentGraph, ContainmentPlan, ContainmentPlanner, IncidentBelief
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
    "external": "#e2e8f0",
    "device": "#dbeafe",
    "identity": "#ede9fe",
    "identity_service": "#ddd6fe",
    "network": "#cffafe",
    "saas": "#fef3c7",
    "compute": "#ffedd5",
    "orchestrator": "#fed7aa",
    "service": "#d1fae5",
    "database": "#fef3c7",
    "storage": "#fef9c3",
    "security_control": "#ccfbf1",
    "software_package": "#e0e7ff",
}
KIND_BORDERS = {
    "external": "#64748b",
    "device": "#2563eb",
    "identity": "#7c3aed",
    "identity_service": "#6d28d9",
    "network": "#0891b2",
    "saas": "#d97706",
    "compute": "#c2410c",
    "orchestrator": "#ea580c",
    "service": "#059669",
    "database": "#ca8a04",
    "storage": "#a16207",
    "security_control": "#0f766e",
    "software_package": "#4f46e5",
}
NODE_SHAPES = {
    "external": "triangle",
    "device": "dot",
    "identity": "ellipse",
    "identity_service": "ellipse",
    "network": "diamond",
    "saas": "box",
    "compute": "box",
    "orchestrator": "hexagon",
    "service": "box",
    "database": "database",
    "storage": "box",
    "security_control": "hexagon",
    "software_package": "box",
}
RESPONSE_POSTURES = {
    "Containment first": {
        "operational_weight": 0.15,
        "description": "Prioritize stopping modeled spread, accepting more service disruption.",
    },
    "Balanced": {
        "operational_weight": 0.50,
        "description": "Balance expected compromise loss with operational continuity.",
    },
    "Protect operations": {
        "operational_weight": 1.50,
        "description": "Avoid disruptive controls unless their modeled risk reduction is substantial.",
    },
}
NETWORK_VIEW_OPTIONS = (
    "Model decision",
    "Contained / blocked",
    "Still operational",
    "Residual attack graph",
)
CONTAINED_REACH_THRESHOLD = 0.05


def apply_styles() -> None:
    """Apply a small, stable visual system around native Streamlit components."""
    st.markdown(
        """
        <style>
        :root {
            color-scheme: light;
            --cg-bg: #f6f8fb;
            --cg-surface: #ffffff;
            --cg-surface-subtle: #f8fafc;
            --cg-border: #dbe3ec;
            --cg-border-strong: #c8d3df;
            --cg-ink: #152033;
            --cg-muted: #5f6f82;
            --cg-brand: #075f82;
            --cg-brand-soft: #edf6fa;
            --cg-success: #0f766e;
        }
        .stApp {
            background: var(--cg-bg);
            color: var(--cg-ink);
            font-family: Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont,
                "Segoe UI", sans-serif;
        }
        [data-testid="stHeader"] {
            border-bottom: 1px solid rgba(219, 227, 236, 0.82);
            background: rgba(246, 248, 251, 0.94);
        }
        .block-container {
            max-width: 1520px;
            padding-top: 1.65rem;
            padding-bottom: 3.5rem;
        }
        [data-testid="stSidebar"] {
            min-width: 20.5rem;
            border-right: 1px solid var(--cg-border);
            background: var(--cg-surface);
        }
        [data-testid="stSidebar"] > div:first-child {
            padding-top: 1.25rem;
        }
        [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {
            line-height: 1.45;
        }
        [data-testid="stSidebar"] h4 {
            margin: 1.1rem 0 0.45rem;
            color: #334155;
            font-size: 0.78rem;
            font-weight: 760;
            letter-spacing: 0.08em;
            text-transform: uppercase;
        }
        .cg-sidebar-brand {
            padding: 0.1rem 0 0.35rem;
        }
        .cg-sidebar-brand span {
            display: block;
            margin-bottom: 0.25rem;
            color: var(--cg-brand);
            font-size: 0.7rem;
            font-weight: 760;
            letter-spacing: 0.11em;
            text-transform: uppercase;
        }
        .cg-sidebar-brand strong {
            display: block;
            color: var(--cg-ink);
            font-size: 1.18rem;
            line-height: 1.25;
        }
        .cg-sidebar-brand p {
            margin: 0.35rem 0 0;
            color: var(--cg-muted);
            font-size: 0.84rem;
        }
        .cg-assurance {
            padding: 0.8rem 0.9rem;
            border: 1px solid var(--cg-border);
            border-radius: 8px;
            background: var(--cg-surface-subtle);
        }
        .cg-assurance strong,
        .cg-assurance span {
            display: block;
        }
        .cg-assurance strong {
            margin-bottom: 0.2rem;
            color: #334155;
            font-size: 0.78rem;
        }
        .cg-assurance span {
            color: var(--cg-muted);
            font-size: 0.74rem;
            line-height: 1.4;
        }
        [data-baseweb="select"] > div,
        [data-baseweb="input"] {
            border-color: var(--cg-border-strong);
            border-radius: 7px;
            background: var(--cg-surface);
        }
        .stButton button {
            min-height: 2.5rem;
            border-color: var(--cg-border-strong);
            border-radius: 7px;
            background: var(--cg-surface);
            color: #334155;
            font-weight: 650;
            box-shadow: none;
        }
        .stButton button:hover {
            border-color: #7b91a8;
            color: var(--cg-brand);
        }
        [data-testid="stVerticalBlockBorderWrapper"] {
            border-color: var(--cg-border);
            border-radius: 9px;
            background: var(--cg-surface);
        }
        [data-testid="stMetric"] {
            min-height: 92px;
            padding: 0.78rem 0.95rem;
            border: 1px solid var(--cg-border);
            border-radius: 8px;
            background: var(--cg-surface);
            box-shadow: none;
        }
        [data-testid="stMetricLabel"] {
            color: var(--cg-muted);
            font-size: 0.76rem;
            font-weight: 650;
        }
        [data-testid="stMetricValue"] {
            color: var(--cg-ink);
            font-weight: 680;
            letter-spacing: -0.02em;
        }
        .stTabs [data-baseweb="tab-list"] {
            gap: 0.15rem;
            padding: 0.2rem;
            border: 1px solid var(--cg-border);
            border-radius: 8px;
            background: var(--cg-surface);
            overflow-x: auto;
        }
        .stTabs [data-baseweb="tab"] {
            height: 2.65rem;
            padding: 0 0.82rem;
            border-radius: 6px;
            color: #526278;
            font-weight: 620;
        }
        .stTabs [data-baseweb="tab"][aria-selected="true"] {
            background: var(--cg-brand-soft);
            color: var(--cg-brand);
        }
        .stTabs [data-baseweb="tab-highlight"] {
            display: none;
        }
        .cg-hero {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 1.5rem;
            padding: 1.25rem 1.35rem;
            margin-bottom: 1rem;
            border: 1px solid var(--cg-border);
            border-radius: 10px;
            background: var(--cg-surface);
            box-shadow: none;
        }
        .cg-eyebrow {
            color: var(--cg-brand);
            font-size: 0.76rem;
            font-weight: 750;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            margin-bottom: 0.35rem;
        }
        .cg-hero h1 {
            margin: 0;
            color: var(--cg-ink);
            font-size: clamp(1.75rem, 4vw, 2.25rem);
            font-weight: 720;
            letter-spacing: -0.035em;
            line-height: 1.15;
        }
        .cg-hero p {
            max-width: 760px;
            margin: 0.55rem 0 0;
            color: var(--cg-muted);
            font-size: 0.96rem;
            line-height: 1.5;
        }
        .cg-pills {
            display: flex;
            flex-wrap: wrap;
            justify-content: flex-end;
            gap: 0.35rem 0.7rem;
        }
        .cg-pill {
            white-space: nowrap;
            padding: 0;
            border: 0;
            border-radius: 0;
            background: transparent;
            color: var(--cg-muted);
            font-size: 0.78rem;
        }
        .cg-pill-status {
            color: var(--cg-success);
            font-weight: 700;
        }
        .cg-pill-status::before {
            content: "";
            display: inline-block;
            width: 0.42rem;
            height: 0.42rem;
            margin-right: 0.35rem;
            border-radius: 50%;
            background: var(--cg-success);
            vertical-align: 0.08rem;
        }
        .cg-pill-featured {
            color: #f1d995;
            font-weight: 750;
            letter-spacing: 0.04em;
            text-transform: uppercase;
        }
        .cg-pill + .cg-pill::before {
            content: none;
        }
        .olympus-system {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 0.8rem;
            margin: 0 0 1rem;
        }
        .olympus-role {
            min-height: 138px;
            padding: 1rem 1.05rem;
            border: 1px solid #dbe3ef;
            border-radius: 10px;
            background: #ffffff;
            box-shadow: 0 8px 24px rgba(28, 43, 68, 0.06);
        }
        .olympus-role.realm {
            border-top: 3px solid #d3b15e;
        }
        .olympus-role.themis {
            border-top: 3px solid #2b7a8b;
        }
        .olympus-role.athena {
            border-top: 3px solid #375a9e;
        }
        .olympus-role-tag {
            color: #65758b;
            font-size: 0.68rem;
            font-weight: 800;
            letter-spacing: 0.12em;
            text-transform: uppercase;
        }
        .olympus-role h3 {
            margin: 0.32rem 0 0.35rem;
            color: #172033;
            font-size: 1.05rem;
        }
        .olympus-role p {
            margin: 0;
            color: #5c6c82;
            font-size: 0.86rem;
            line-height: 1.45;
        }
        .olympus-role strong {
            color: #223a63;
        }
        .olympus-flow {
            margin: 0 0 1.25rem;
            padding: 0.68rem 1rem;
            border: 1px solid #dbe3ef;
            border-radius: 8px;
            background: #f8fafc;
            color: #526278;
            font-size: 0.82rem;
            text-align: center;
            letter-spacing: 0.015em;
        }
        .olympus-flow b {
            color: #243b63;
        }
        .agent-console {
            display: grid;
            grid-template-columns: 1.25fr 1fr;
            gap: 0.8rem;
            margin: 0.4rem 0 1rem;
        }
        .agent-panel {
            padding: 0.95rem 1.05rem;
            border-radius: 9px;
            border: 1px solid #dbe3ef;
            background: #ffffff;
        }
        .agent-panel.themis {
            border-left: 4px solid #2b7a8b;
            background: linear-gradient(135deg, #f4fbfc, #ffffff);
        }
        .agent-panel.athena {
            border-left: 4px solid #375a9e;
            background: linear-gradient(135deg, #f5f7fd, #ffffff);
        }
        .agent-panel span {
            color: #68788d;
            font-size: 0.7rem;
            font-weight: 800;
            letter-spacing: 0.1em;
            text-transform: uppercase;
        }
        .agent-panel strong {
            display: block;
            margin: 0.25rem 0;
            color: #172033;
            font-size: 1rem;
        }
        .agent-panel p {
            margin: 0;
            color: #5d6c80;
            font-size: 0.82rem;
        }
        }
        .cg-recommendation {
            margin: 1rem 0 1.2rem;
            padding: 1rem 1.15rem 1.05rem;
            border: 1px solid #bfd3df;
            border-left: 4px solid var(--cg-brand);
            border-radius: 8px;
            background: var(--cg-surface);
        }
        .cg-recommendation strong {
            color: var(--cg-ink);
            font-size: 1.02rem;
        }
        .cg-recommendation span {
            color: var(--cg-muted);
        }
        .cg-recommendation-label {
            display: inline-block;
            margin-bottom: 0.28rem;
            color: var(--cg-brand) !important;
            font-size: 0.72rem;
            font-weight: 760;
            letter-spacing: 0.09em;
            text-transform: uppercase;
        }
        .cg-control-intro {
            margin-bottom: 0.2rem;
        }
        .cg-control-intro strong {
            display: block;
            margin-bottom: 0.12rem;
            color: var(--cg-ink);
            font-size: 0.92rem;
        }
        .cg-control-intro span {
            color: var(--cg-muted);
            font-size: 0.79rem;
        }
        .cg-stat-grid {
            display: grid;
            grid-template-columns: repeat(5, minmax(0, 1fr));
            gap: 0;
            margin: 0.8rem 0 0.55rem;
            border: 1px solid var(--cg-border);
            border-radius: 8px;
            background: var(--cg-surface);
            overflow: hidden;
        }
        .cg-stat {
            min-width: 0;
            padding: 0.72rem 0.85rem;
            border-right: 1px solid var(--cg-border);
        }
        .cg-stat:last-child {
            border-right: 0;
        }
        .cg-stat-value,
        .cg-stat-label {
            display: block;
        }
        .cg-stat-value {
            color: var(--cg-ink);
            font-size: 1.02rem;
            font-weight: 720;
            line-height: 1.2;
        }
        .cg-stat-label {
            margin-top: 0.18rem;
            color: var(--cg-muted);
            font-size: 0.7rem;
            font-weight: 620;
            line-height: 1.25;
        }
        .cg-legend {
            display: flex;
            flex-wrap: wrap;
            gap: 0.55rem 1rem;
            margin: 0.25rem 0 0.75rem;
            color: #526278;
            font-size: 0.8rem;
        }
        .cg-dot {
            display: inline-block;
            width: 0.62rem;
            height: 0.62rem;
            margin-right: 0.35rem;
            border-radius: 50%;
            vertical-align: 0.02rem;
        }
        .cg-footnote {
            color: #6b7c91;
            font-size: 0.78rem;
        }
        [data-testid="stIFrame"] {
            border: 1px solid var(--cg-border);
            border-radius: 9px;
            background: var(--cg-surface);
            box-shadow: none;
        }
        [data-testid="stExpander"] {
            border-color: var(--cg-border);
            border-radius: 8px;
            background: var(--cg-surface);
        }
        [data-testid="stDataFrame"] {
            border: 1px solid var(--cg-border);
            border-radius: 8px;
            overflow: hidden;
        }
        @media (max-width: 900px) {
            .cg-hero { align-items: flex-start; flex-direction: column; }
            .cg-pills { justify-content: flex-start; }
            .cg-stat-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
            .cg-stat { border-bottom: 1px solid var(--cg-border); }
            .cg-stat:nth-child(2n) { border-right: 0; }
            .cg-stat:last-child { border-bottom: 0; }
            .olympus-system, .agent-console { grid-template-columns: 1fr; }
        }
        @media (max-width: 620px) {
            .block-container { padding-left: 0.85rem; padding-right: 0.85rem; }
            .cg-hero { padding: 1rem; }
            .cg-stat-grid { grid-template-columns: 1fr; }
            .cg-stat { border-right: 0; }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


@dataclass(frozen=True)
class DatasetContext:
    graph: ContainmentGraph
    source: str
    dataset_id: str
    label: str
    description: str
    revision: str = ""


@dataclass(frozen=True)
class AttackExposure:
    """Posterior reachability remaining in one attack-graph state."""

    node_probability: dict[str, float]
    edge_probability: dict[tuple[str, str], float]

    @property
    def expected_newly_reachable_assets(self) -> float:
        return sum(self.node_probability.values())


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
        return "#dc2626"
    if probability >= 0.30:
        return "#ea580c"
    if probability >= 0.10:
        return "#f59e0b"
    return fallback


def wrap_node_label(value: str, width: int = 18, max_lines: int = 3) -> str:
    """Wrap a node name without cutting words or allowing unbounded labels."""
    lines = wrap(
        value,
        width=width,
        break_long_words=True,
        break_on_hyphens=True,
    ) or [value]
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = lines[-1].rstrip(". ") + "…"
    return "\n".join(lines)


def directed_levels(engine: ContainmentGraph) -> dict[str, int]:
    """Assign compact left-to-right levels, collapsing cycles before layering."""
    attack_graph = engine.attack_graph()
    if not attack_graph:
        return {}
    condensed = nx.condensation(attack_graph)
    levels: dict[str, int] = {}
    for level, generation in enumerate(nx.topological_generations(condensed)):
        for component in generation:
            for node_id in condensed.nodes[component]["members"]:
                levels[str(node_id)] = level

    # Observability-only sinks are absent from the attack graph. Leaving them
    # at level zero sends telemetry lines back across the entire topology.
    for node_id in sorted(engine.assets):
        if attack_graph.degree(node_id) != 0:
            continue
        incoming_sources = [
            edge.source
            for edge in engine.relationships
            if edge.target == node_id and edge.source != node_id
        ]
        if incoming_sources:
            levels[node_id] = 1 + max(
                levels.get(source, 0)
                for source in incoming_sources
            )

    # Long attack chains remain directional but are compacted into at most
    # nine visual columns so the initial fitted view remains readable.
    largest_level = max(levels.values(), default=0)
    maximum_display_level = 8
    if largest_level > maximum_display_level:
        levels = {
            node_id: round(level * maximum_display_level / largest_level)
            for node_id, level in levels.items()
        }
    return levels


def relationship_label(value: str) -> str:
    """Convert stored relationship identifiers into compact edge labels."""
    return value.replace("_", " ").strip().lower()


def attack_exposure(
    engine: ContainmentGraph,
    belief: IncidentBelief,
    *,
    quarantined_nodes: frozenset[str] = frozenset(),
    cut_edges: frozenset[tuple[str, str]] = frozenset(),
) -> AttackExposure:
    """Calculate posterior residual reachability after one defender decision."""
    residual_graph = engine.attack_graph().copy()
    residual_graph.remove_nodes_from(
        node_id for node_id in quarantined_nodes if node_id in residual_graph
    )
    residual_graph.remove_edges_from(
        edge for edge in cut_edges if residual_graph.has_edge(*edge)
    )
    node_probability = {node_id: 0.0 for node_id in engine.assets}
    edge_probability = {
        (str(source), str(target)): 0.0
        for source, target in residual_graph.edges()
    }

    for state, state_probability in belief.normalized_posterior().items():
        compromised = {
            str(node_id) for node_id in state.compromised_nodes
        }
        active_footholds = compromised.union({str(state.current_node)})
        reachable = set(active_footholds)
        for foothold in active_footholds:
            if foothold in residual_graph:
                reachable.update(nx.descendants(residual_graph, foothold))

        for node_id in reachable.difference(compromised, quarantined_nodes):
            if node_id in node_probability:
                node_probability[node_id] += state_probability

        for source, target in residual_graph.edges():
            edge = (str(source), str(target))
            if source in reachable and target not in compromised:
                edge_probability[edge] += state_probability

    return AttackExposure(
        node_probability=node_probability,
        edge_probability=edge_probability,
    )


def contained_assets(
    plan: ContainmentPlan,
    baseline_exposure: AttackExposure,
    residual_exposure: AttackExposure,
) -> set[str]:
    """Return quarantined assets and assets made fully unreachable by the plan."""
    protected = {
        node_id
        for node_id, baseline_probability in baseline_exposure.node_probability.items()
        if baseline_probability >= CONTAINED_REACH_THRESHOLD
        and residual_exposure.node_probability.get(node_id, 0.0) <= 1e-9
    }
    return protected.union(plan.quarantined_nodes)


def visible_segment_components(
    engine: ContainmentGraph,
    segment_nodes: set[str],
    visible_nodes: set[str],
    relationships: list[Any] | None = None,
) -> list[list[str]]:
    """Group visible segment assets into connected enclosure regions."""
    included_nodes = segment_nodes.intersection(visible_nodes)
    included_relationships = (
        list(engine.relationships)
        if relationships is None
        else relationships
    )
    component_graph = nx.Graph()
    component_graph.add_nodes_from(included_nodes)
    component_graph.add_edges_from(
        (edge.source, edge.target)
        for edge in included_relationships
        if edge.source in included_nodes and edge.target in included_nodes
    )
    components = [
        sorted(component)
        for component in nx.connected_components(component_graph)
    ]
    return sorted(components, key=lambda component: (-len(component), component))


def segment_backbone_edges(
    components: list[list[str]],
    relationships: list[Any],
    levels: dict[str, int],
) -> list[tuple[str, str]]:
    """Return a low-crossing spanning backbone for a visual availability mesh."""
    relationships_by_pair: dict[tuple[str, str], tuple[int, str, str]] = {}
    for edge in sorted(
        relationships,
        key=lambda item: (item.source, item.target, item.relationship),
    ):
        pair = tuple(sorted((edge.source, edge.target)))
        level_span = abs(levels.get(edge.source, 0) - levels.get(edge.target, 0))
        backward_penalty = int(
            levels.get(edge.target, 0) <= levels.get(edge.source, 0)
        )
        candidate = (level_span + backward_penalty, edge.source, edge.target)
        current = relationships_by_pair.get(pair)
        if current is None or candidate < current:
            relationships_by_pair[pair] = candidate

    backbone: set[tuple[str, str]] = set()
    for component in components:
        component_nodes = set(component)
        component_graph = nx.Graph()
        component_graph.add_nodes_from(component_nodes)
        for pair, (weight, source, target) in sorted(relationships_by_pair.items()):
            if source not in component_nodes or target not in component_nodes:
                continue
            component_graph.add_edge(
                source,
                target,
                weight=weight,
            )
        spanning_tree = nx.minimum_spanning_tree(component_graph, weight="weight")
        backbone.update(
            tuple(sorted((str(source), str(target))))
            for source, target in spanning_tree.edges()
        )
    return sorted(backbone)


def containment_boundary_overlay(
    network_html: str,
    components: list[list[str]],
) -> str:
    """Inject a vis-network canvas layer enclosing each contained component."""
    if not components:
        return network_html
    component_json = json.dumps(components).replace("</", "<\\/")
    overlay = f"""
<script id="containment-boundary-overlay">
(function () {{
    const containmentSegments = {component_json};
    const drawRoundedRectangle = function (ctx, x, y, width, height, radius) {{
        const right = x + width;
        const bottom = y + height;
        ctx.beginPath();
        ctx.moveTo(x + radius, y);
        ctx.lineTo(right - radius, y);
        ctx.quadraticCurveTo(right, y, right, y + radius);
        ctx.lineTo(right, bottom - radius);
        ctx.quadraticCurveTo(right, bottom, right - radius, bottom);
        ctx.lineTo(x + radius, bottom);
        ctx.quadraticCurveTo(x, bottom, x, bottom - radius);
        ctx.lineTo(x, y + radius);
        ctx.quadraticCurveTo(x, y, x + radius, y);
        ctx.closePath();
    }};

    network.on("beforeDrawing", function (ctx) {{
        containmentSegments.forEach(function (nodeIds, segmentIndex) {{
            const positions = network.getPositions(nodeIds);
            const points = nodeIds
                .map(function (nodeId) {{ return positions[nodeId]; }})
                .filter(Boolean);
            if (!points.length) return;

            const xValues = points.map(function (point) {{ return point.x; }});
            const yValues = points.map(function (point) {{ return point.y; }});
            const left = Math.min.apply(null, xValues) - 102;
            const right = Math.max.apply(null, xValues) + 102;
            const top = Math.min.apply(null, yValues) - 72;
            const bottom = Math.max.apply(null, yValues) + 72;

            ctx.save();
            drawRoundedRectangle(ctx, left, top, right - left, bottom - top, 18);
            ctx.fillStyle = "rgba(15, 118, 110, 0.065)";
            ctx.fill();
            ctx.strokeStyle = "rgba(15, 118, 110, 0.78)";
            ctx.lineWidth = 2;
            ctx.setLineDash([10, 7]);
            ctx.stroke();
            ctx.setLineDash([]);
            ctx.fillStyle = "#0f766e";
            ctx.font = "600 12px Arial, system-ui, sans-serif";
            ctx.textBaseline = "bottom";
            const label = containmentSegments.length > 1
                ? "CONTAINED SEGMENT " + (segmentIndex + 1)
                : "CONTAINED SEGMENT";
            ctx.fillText(label, left + 14, top - 8);
            ctx.restore();
        }});
    }});
    network.redraw();
}})();
</script>
"""
    return network_html.replace("</body>", f"{overlay}\n</body>")


def availability_mesh_overlay(
    network_html: str,
    components: list[list[str]],
    operational_edges: list[tuple[str, str]],
) -> str:
    """Inject a canvas mesh around assets and links that remain operational."""
    if not components:
        return network_html
    component_json = json.dumps(components).replace("</", "<\\/")
    edge_json = json.dumps(operational_edges).replace("</", "<\\/")
    overlay = f"""
<script id="availability-mesh-overlay">
(function () {{
    const availableMeshSegments = {component_json};
    const availableMeshEdges = {edge_json};
    const availableMeshNodeIds = availableMeshSegments.flat();
    const drawMeshRectangle = function (ctx, x, y, width, height, radius) {{
        const right = x + width;
        const bottom = y + height;
        ctx.beginPath();
        ctx.moveTo(x + radius, y);
        ctx.lineTo(right - radius, y);
        ctx.quadraticCurveTo(right, y, right, y + radius);
        ctx.lineTo(right, bottom - radius);
        ctx.quadraticCurveTo(right, bottom, right - radius, bottom);
        ctx.lineTo(x + radius, bottom);
        ctx.quadraticCurveTo(x, bottom, x, bottom - radius);
        ctx.lineTo(x, y + radius);
        ctx.quadraticCurveTo(x, y, x + radius, y);
        ctx.closePath();
    }};

    network.on("beforeDrawing", function (ctx) {{
        const positions = network.getPositions(availableMeshNodeIds);
        ctx.save();
        ctx.lineCap = "round";
        ctx.lineJoin = "round";
        ctx.strokeStyle = "rgba(3, 105, 161, 0.075)";
        ctx.lineWidth = 42;
        availableMeshEdges.forEach(function (edge) {{
            const source = positions[edge[0]];
            const target = positions[edge[1]];
            if (!source || !target) return;
            ctx.beginPath();
            ctx.moveTo(source.x, source.y);
            ctx.lineTo(target.x, target.y);
            ctx.stroke();
        }});

        availableMeshSegments.forEach(function (nodeIds, segmentIndex) {{
            const points = nodeIds
                .map(function (nodeId) {{ return positions[nodeId]; }})
                .filter(Boolean);
            if (!points.length) return;

            points.forEach(function (point) {{
                drawMeshRectangle(ctx, point.x - 96, point.y - 62, 192, 124, 22);
                ctx.fillStyle = "rgba(3, 105, 161, 0.045)";
                ctx.fill();
                ctx.strokeStyle = "rgba(3, 105, 161, 0.42)";
                ctx.lineWidth = 1.5;
                ctx.setLineDash([3, 7]);
                ctx.stroke();
            }});

            const left = Math.min.apply(
                null,
                points.map(function (point) {{ return point.x; }})
            ) - 96;
            const top = Math.min.apply(
                null,
                points.map(function (point) {{ return point.y; }})
            ) - 72;
            ctx.setLineDash([]);
            ctx.fillStyle = "#0369a1";
            ctx.font = "600 12px Arial, system-ui, sans-serif";
            ctx.textBaseline = "bottom";
            const label = availableMeshSegments.length > 1
                ? "AVAILABLE MESH " + (segmentIndex + 1)
                : "AVAILABLE MESH";
            ctx.fillText(label, left + 12, top - 8);
        }});
        ctx.restore();
    }});
    network.redraw();
}})();
</script>
"""
    return network_html.replace("</body>", f"{overlay}\n</body>")


def network_display_scope(
    engine: ContainmentGraph,
    planner: ContainmentPlanner,
    belief: IncidentBelief,
    plan: ContainmentPlan,
    temperature: float,
    view_mode: str,
    residual_exposure: AttackExposure,
    contained: set[str],
) -> tuple[set[str], list[Any]]:
    """Return the nodes and relationships visible in one response-plan view."""
    if view_mode not in NETWORK_VIEW_OPTIONS:
        raise ValueError(f"Unknown network view: {view_mode}")

    quarantined = plan.quarantined_nodes

    def is_explicit_cut(edge: Any) -> bool:
        return (
            (edge.source, edge.target) in plan.cut_edges
            and planner.transition_for_relationship(
                edge,
                temperature=temperature,
            )
            is not None
        )

    if view_mode == "Model decision":
        return set(engine.assets), list(engine.relationships)

    if view_mode == "Still operational":
        visible_nodes = set(engine.assets).difference(quarantined)
        visible_edges = [
            edge
            for edge in engine.relationships
            if edge.source in visible_nodes
            and edge.target in visible_nodes
            and not is_explicit_cut(edge)
        ]
        return visible_nodes, visible_edges

    if view_mode == "Residual attack graph":
        visible_edges = [
            edge
            for edge in engine.relationships
            if planner.transition_for_relationship(
                edge,
                temperature=temperature,
            )
            is not None
            and residual_exposure.edge_probability.get(
                (edge.source, edge.target),
                0.0,
            )
            > 1e-9
        ]
        visible_nodes = {
            node_id
            for node_id, probability in belief.compromise_probability.items()
            if probability >= 0.05 and node_id not in quarantined
        }
        for edge in visible_edges:
            visible_nodes.update((edge.source, edge.target))
        return visible_nodes, visible_edges

    visible_edges = [
        edge
        for edge in engine.relationships
        if (edge.source in contained and edge.target in contained)
        or edge.source in quarantined
        or edge.target in quarantined
        or is_explicit_cut(edge)
    ]
    visible_nodes = set(contained)
    for edge in visible_edges:
        visible_nodes.update((edge.source, edge.target))
    return visible_nodes, visible_edges


def professionalize_network_html(network_html: str) -> str:
    """Apply the dashboard's restrained visual system inside the graph iframe."""
    styles = """
<style id="network-interface-styles">
html, body {
    margin: 0;
    background: #ffffff;
    color: #152033;
    font-family: Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont,
        "Segoe UI", sans-serif;
}
#mynetwork {
    border: 0 !important;
    border-radius: 8px;
    background: #ffffff;
}
div.vis-tooltip {
    max-width: 320px;
    padding: 10px 12px;
    border: 1px solid #c8d3df;
    border-radius: 7px;
    background: rgba(255, 255, 255, 0.98);
    color: #334155;
    font-family: Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont,
        "Segoe UI", sans-serif;
    font-size: 12px;
    line-height: 1.45;
    box-shadow: 0 8px 24px rgba(30, 41, 59, 0.12);
}
div.vis-network div.vis-navigation div.vis-button {
    width: 30px;
    height: 30px;
    border: 1px solid #c8d3df;
    border-radius: 7px;
    background-color: rgba(255, 255, 255, 0.96);
    box-shadow: 0 1px 2px rgba(30, 41, 59, 0.08);
}
div.vis-network div.vis-navigation div.vis-button:hover {
    border-color: #7b91a8;
    box-shadow: 0 2px 5px rgba(30, 41, 59, 0.12);
}
</style>
"""
    return network_html.replace("</head>", f"{styles}\n</head>")


def render_network(
    engine: ContainmentGraph,
    planner: ContainmentPlanner,
    detected: str,
    belief: IncidentBelief,
    plan: ContainmentPlan,
    temperature: float,
    baseline_exposure: AttackExposure,
    residual_exposure: AttackExposure,
    view_mode: str = "Model decision",
    show_containment_boundary: bool = True,
    show_available_mesh: bool = True,
    show_full_annotations: bool = False,
) -> None:
    importance = engine.importance_scores()
    risk = engine.risk_scores()
    levels = directed_levels(engine)
    contained = contained_assets(plan, baseline_exposure, residual_exposure)
    visible_nodes, visible_edges = network_display_scope(
        engine,
        planner,
        belief,
        plan,
        temperature,
        view_mode,
        residual_exposure,
        contained,
    )
    if not visible_nodes:
        st.info(
            "This response plan does not contain a proposed edge cut or node quarantine. "
            "Choose Model decision or Still operational to inspect the network."
        )
        return
    pair_counts = Counter(
        (edge.source, edge.target) for edge in visible_edges
    )
    pair_seen: defaultdict[tuple[str, str], int] = defaultdict(int)
    node_action_number = {
        action.node: index
        for index, action in enumerate(plan.actions, start=1)
        if action.kind == "node" and action.node is not None
    }
    edge_action_number = {
        (action.source, action.target): index
        for index, action in enumerate(plan.actions, start=1)
        if action.kind == "edge"
        and action.source is not None
        and action.target is not None
    }
    graph_height = min(960, max(740, 620 + len(visible_nodes) * 8))
    network = Network(
        height=f"{graph_height - 20}px",
        width="100%",
        bgcolor="#ffffff",
        font_color="#172033",
        directed=True,
        cdn_resources="in_line",
    )

    for node in engine.assets.values():
        if node.id not in visible_nodes:
            continue
        compromise = belief.compromise_probability[node.id]
        location = belief.location_probability[node.id]
        entry = belief.entry_probability[node.id]
        baseline_reach = baseline_exposure.node_probability.get(node.id, 0.0)
        residual_reach = residual_exposure.node_probability.get(node.id, 0.0)
        reachability_removed = max(0.0, baseline_reach - residual_reach)
        is_protected = residual_reach <= 1e-9 and reachability_removed >= 0.05
        color = probability_color(
            compromise,
            KIND_COLORS.get(node.kind, "#94a3b8"),
        )
        if node.id in plan.quarantined_nodes:
            color = "#7c3aed"
        if node.id == detected:
            color = "#dc2626"
        border_color = (
            "#991b1b"
            if node.id == detected
            else "#5b21b6"
            if node.id in plan.quarantined_nodes
            else "#0f766e"
            if is_protected
            else "#b45309"
            if node.crown_jewel
            else KIND_BORDERS.get(node.kind, "#64748b")
        )
        status_lines: list[str] = []
        if node.id == detected:
            status_lines.append("ALERT")
        if node.id in plan.quarantined_nodes:
            status_lines.append(
                f"D{node_action_number[node.id]} · QUARANTINE"
            )
        elif is_protected:
            status_lines.append("PROTECTED")
        elif reachability_removed >= 0.05:
            status_lines.append(f"REACH REDUCED {reachability_removed:.0%}")
        elif show_full_annotations and residual_reach >= 0.05:
            status_lines.append(f"RESIDUAL {residual_reach:.0%}")
        if node.crown_jewel:
            status_lines.append("CROWN JEWEL")
        display_label = wrap_node_label(node.name)
        if status_lines:
            display_label += "\n" + " · ".join(status_lines)
        font_color = (
            "#ffffff"
            if compromise >= 0.30
            or node.id == detected
            or node.id in plan.quarantined_nodes
            else "#172033"
        )
        node_type = node.kind.replace("_", " ").title()
        title = (
            f"<b>{escape(node.name)}</b><br>Type: {escape(node_type)}"
            f"<br>Function: {escape(node.business_function)}"
            f"<br>Provider: {escape(node.provider)}"
            f"<br>Status: {escape(node.status.title())}"
            f"<br>Importance: {importance[node.id]:.1f}"
            f"<br>Risk: {risk[node.id]:.1f}"
            f"<br>Entry likelihood: {entry:.1%}"
            f"<br>Current-location likelihood: {location:.1%}"
            f"<br>Compromise likelihood: {compromise:.1%}"
            f"<br>Reachable before decision: {baseline_reach:.1%}"
            f"<br>Residual reachability: {residual_reach:.1%}"
            f"<br>Reachability removed: {reachability_removed:.1%}"
        )
        node_shape = NODE_SHAPES.get(node.kind, "box")
        network.add_node(
            node.id,
            label=display_label,
            title=title,
            level=levels.get(node.id, 0),
            color={
                "background": color,
                "border": border_color,
                "highlight": {"background": color, "border": "#0f172a"},
                "hover": {"background": color, "border": "#0f172a"},
            },
            size=18 + importance[node.id] / 8,
            borderWidth=(
                4
                if node.id == detected or node.id in plan.quarantined_nodes
                else 3
                if node.crown_jewel
                else 1.5
            ),
            shape=node_shape,
            margin=10,
            widthConstraint={"minimum": 112, "maximum": 158},
            font={
                "size": 13,
                "face": "Arial, system-ui, sans-serif",
                "color": font_color,
                "vadjust": 0,
            },
        )

    for edge in visible_edges:
        pair = (edge.source, edge.target)
        parallel_index = pair_seen[pair]
        pair_seen[pair] += 1
        transition = planner.transition_for_relationship(
            edge,
            temperature=temperature,
        )
        is_cut = pair in plan.cut_edges and transition is not None
        is_quarantine_boundary = (
            edge.source in plan.quarantined_nodes
            or edge.target in plan.quarantined_nodes
        )
        if transition:
            residual_route_probability = residual_exposure.edge_probability.get(
                pair,
                0.0,
            )
            detail = (
                f"Attacker choice: {transition.choice_probability:.1%}<br>"
                f"Traversal success: {transition.success_probability:.1%}<br>"
                f"Effective move: {transition.transition_probability:.1%}<br>"
                f"Residual route likelihood: {residual_route_probability:.1%}"
            )
            if is_cut:
                width = 3.2
                color = "#dc2626"
            elif is_quarantine_boundary:
                width = 2.2
                color = "#7c3aed"
            elif residual_route_probability > 1e-9:
                width = 1.2 + residual_route_probability * 4.5
                color = "#d97706"
            else:
                width = 0.8
                color = "#cbd5e1"
        else:
            residual_route_probability = 0.0
            detail = "operational dependency"
            width = 1.8 if is_quarantine_boundary else 0.7
            color = "#7c3aed" if is_quarantine_boundary else "#d8e0ea"
        if is_cut:
            detail += "<br>Status: proposed directed block"
        elif is_quarantine_boundary:
            detail += "<br>Status: removed by asset quarantine"
        edge_text = relationship_label(edge.relationship) if show_full_annotations else ""
        if is_cut:
            edge_text = f"D{edge_action_number[pair]} · BLOCK"
            if show_full_annotations:
                edge_text += f" · {relationship_label(edge.relationship)}"
        elif is_quarantine_boundary and show_full_annotations:
            edge_text = f"ISOLATE · {edge_text}"
        if pair_counts[pair] > 1:
            smooth = {
                "enabled": True,
                "type": "curvedCW" if parallel_index % 2 == 0 else "curvedCCW",
                "roundness": 0.16 + 0.08 * (parallel_index // 2),
            }
        else:
            smooth = {
                "enabled": True,
                "type": "cubicBezier",
                "forceDirection": "horizontal",
                "roundness": 0.35,
            }
        network.add_edge(
            edge.source,
            edge.target,
            title=(
                f"<b>{escape(edge.relationship.replace('_', ' ').title())}</b>"
                f"<br>{escape(edge.protocol)}<br>{detail}"
            ),
            label=edge_text,
            color=color,
            width=width,
            dashes=is_cut or is_quarantine_boundary or transition is None,
            arrows={
                "to": {
                    "enabled": True,
                    "scaleFactor": (
                        0.72
                        if is_cut
                        or is_quarantine_boundary
                        or residual_route_probability > 1e-9
                        else 0.48
                    ),
                }
            },
            smooth=smooth,
            font={
                "size": 8,
                "face": "Arial, system-ui, sans-serif",
                "color": (
                    "#991b1b"
                    if is_cut
                    else "#5b21b6"
                    if is_quarantine_boundary
                    else "#92400e"
                    if residual_route_probability > 1e-9
                    else "#475569"
                ),
                "background": "#ffffff",
                "strokeWidth": 3,
                "strokeColor": "#ffffff",
                "align": "middle",
            },
            hoverWidth=1.5,
            selectionWidth=2,
        )
    network.set_options(
        json.dumps(
            {
                "layout": {
                    "hierarchical": {
                        "enabled": True,
                        "direction": "LR",
                        "sortMethod": "directed",
                        "levelSeparation": 245,
                        "nodeSpacing": 175,
                        "treeSpacing": 230,
                        "blockShifting": True,
                        "edgeMinimization": True,
                        "parentCentralization": True,
                        "shakeTowards": "roots",
                    }
                },
                "interaction": {
                    "hover": True,
                    "tooltipDelay": 100,
                    "navigationButtons": True,
                    "keyboard": True,
                    "dragNodes": True,
                    "dragView": True,
                    "zoomView": True,
                    "hideEdgesOnDrag": True,
                },
                "nodes": {
                    "chosen": True,
                    "shadow": False,
                    "shapeProperties": {"borderRadius": 4},
                },
                "physics": {"enabled": False},
            }
        )
    )
    network_html = professionalize_network_html(network.generate_html())
    if show_available_mesh:
        operational_nodes, operational_relationships = network_display_scope(
            engine,
            planner,
            belief,
            plan,
            temperature,
            "Still operational",
            residual_exposure,
            contained,
        )
        managed_operational_nodes = {
            node_id
            for node_id in operational_nodes
            if engine.assets[node_id].kind != "external"
        }
        mesh_nodes = managed_operational_nodes.intersection(visible_nodes)
        mesh_relationships = [
            edge
            for edge in operational_relationships
            if edge.source in mesh_nodes and edge.target in mesh_nodes
        ]
        mesh_components = visible_segment_components(
            engine,
            mesh_nodes,
            visible_nodes,
            mesh_relationships,
        )
        mesh_edges = segment_backbone_edges(
            mesh_components,
            mesh_relationships,
            levels,
        )
        network_html = availability_mesh_overlay(
            network_html,
            mesh_components,
            mesh_edges,
        )
    if show_containment_boundary:
        components = visible_segment_components(
            engine,
            contained,
            visible_nodes,
        )
        network_html = containment_boundary_overlay(network_html, components)
    st.iframe(network_html, height=graph_height)


def triage_runtime(
    engine: ContainmentGraph,
    selected: str,
    belief: IncidentBelief,
    plan: ContainmentPlan,
    revision: str = "",
) -> tuple[TriageAgent, str]:
    """Return an isolated triage runtime pinned to one modeled containment state."""
    scenario_id = str(engine.metadata.get("id", "scenario"))
    context = json.dumps(
        {
            "graph": engine.to_dict(),
            "detected": selected,
            "revision": revision,
            "actions": [item.to_dict() for item in plan.actions],
            "loss": plan.expected_loss_after,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    context_hash = hashlib.sha256(context.encode("utf-8")).hexdigest()[:12]
    key = f"triage-runtime:{scenario_id}:{selected}:{context_hash}"
    if key not in st.session_state:
        incident_id = f"incident-{scenario_id}-{selected}-{context_hash}"
        incident = incident_from_graph(
            engine,
            incident_id=incident_id,
            detected_entity=selected,
            containment_belief=belief,
            containment_plan=plan,
            graph_revision=revision or context_hash,
        )
        store = InMemoryCaseStore()
        store.add(incident)
        st.session_state[key] = TriageAgent(
            store,
            executor=SimulationResponseExecutor(),
        )
    return st.session_state[key], f"incident-{scenario_id}-{selected}-{context_hash}"


st.set_page_config(
    page_title="Project Olympus",
    page_icon="🏛️",
    layout="wide",
    initial_sidebar_state="expanded",
)
apply_styles()

st.sidebar.markdown(
    """
    <div class="cg-sidebar-brand">
      <span>Incident command</span>
      <strong>Project Olympus</strong>
      <p>Configure the signal, model constraints, and defensive posture.</p>
    </div>
    """,
    unsafe_allow_html=True,
)
st.sidebar.markdown("#### 1 · Scenario")
dataset = choose_dataset()
engine = dataset.graph
planner = ContainmentPlanner(engine)
default_horizon = max(
    1,
    min(6, int(engine.metadata.get("default_horizon", 4))),
)
planner_max_scenarios = max(
    1,
    int(engine.metadata.get("planner_max_scenarios", 256)),
)
planner_max_candidates = max(
    1,
    int(engine.metadata.get("planner_max_candidates", 12)),
)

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
st.sidebar.markdown("#### 2 · Detection")
detected = st.sidebar.selectbox(
    "Alert detected at",
    candidate_ids,
    format_func=lambda node_id: engine.assets[node_id].name,
    key="detected_node",
)
st.sidebar.caption(
    "The alert location is evidence—not an assumption about the original entry point or current location."
)

st.sidebar.markdown("#### 3 · Response")
posture = st.sidebar.selectbox(
    "Response posture",
    list(RESPONSE_POSTURES),
    index=1,
    key="response_posture",
    help="Controls how strongly the planner penalizes operational disruption.",
)
operational_weight = float(RESPONSE_POSTURES[posture]["operational_weight"])
st.sidebar.caption(str(RESPONSE_POSTURES[posture]["description"]))
max_actions = st.sidebar.slider(
    "Action budget",
    min_value=1,
    max_value=4,
    value=3,
    help="Maximum number of cuts or quarantines in the joint response plan.",
)

with st.sidebar.expander("Advanced model settings"):
    temperature = st.slider(
        "Attacker unpredictability",
        min_value=0.05,
        max_value=1.0,
        value=0.25,
        step=0.05,
        help="Lower values make attacker choices more focused; higher values model more exploration.",
    )
    max_history = st.slider(
        "Entry lookback",
        min_value=1,
        max_value=6,
        value=4,
        help="Maximum number of directed hops considered before the alert.",
    )
    max_delay = st.slider(
        "Telemetry delay",
        min_value=0,
        max_value=2,
        value=1,
        help="Maximum number of hops the attacker may have moved after generating the alert.",
    )
    horizon = st.slider(
        "Planning horizon",
        min_value=1,
        max_value=6,
        value=default_horizon,
        help="Number of future attack attempts evaluated for every response plan.",
    )
    st.caption(f"Operational-impact weight λ = {operational_weight:.2f}")

st.sidebar.divider()
st.sidebar.markdown(
    """
    <div class="cg-assurance">
      <strong>Olympus safety charter</strong>
      <span>Themis advises. Athena simulates. No network action is executed automatically, and every proposed control requires human approval.</span>
    </div>
    """,
    unsafe_allow_html=True,
)

graph_fingerprint = hashlib.sha256(
    json.dumps(
        engine.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
).hexdigest()
analysis_key = (
    graph_fingerprint,
    detected,
    max_history,
    max_delay,
    planner_max_scenarios,
    temperature,
    horizon,
    operational_weight,
    max_actions,
    planner_max_candidates,
)
cached_analysis = st.session_state.get("containment_analysis")
if cached_analysis and cached_analysis[0] == analysis_key:
    belief, plan = cached_analysis[1]
else:
    with st.spinner("Inferring intrusion histories and evaluating containment plans…"):
        belief, plan = planner.analyze(
            detected,
            max_history=max_history,
            max_detection_delay=max_delay,
            max_scenarios=planner_max_scenarios,
            temperature=temperature,
            horizon=horizon,
            operational_weight=operational_weight,
            max_actions=max_actions,
            max_candidates=planner_max_candidates,
        )
    st.session_state["containment_analysis"] = (analysis_key, (belief, plan))

importance = engine.importance_scores()
likely_entry, likely_entry_probability = max(
    belief.entry_probability.items(),
    key=lambda item: item[1],
)
likely_entry_name = engine.assets[likely_entry].name
likely_current, likely_current_probability = max(
    belief.location_probability.items(),
    key=lambda item: item[1],
)
likely_current_name = engine.assets[likely_current].name
showcase_pill = (
    '<span class="cg-pill cg-pill-featured">Flagship scenario</span>'
    if engine.metadata.get("showcase")
    else ""
)
crown_jewel_count = sum(node.crown_jewel for node in engine.assets.values())
themis_priority = (
    "High"
    if plan.risk_reduction_percent >= 30
    else "Elevated"
    if plan.risk_reduction_percent >= 10
    else "Guarded"
)
athena_order_text = (
    f"{len(plan.actions)} bounded protection order"
    f"{'s' if len(plan.actions) != 1 else ''}"
    if plan.actions
    else "Monitor without disruption"
)

st.markdown(
    f"""
    <div class="cg-hero">
      <div>
        <div class="cg-eyebrow">Project Olympus · Incident command</div>
        <h1>The Realm Security Control Plane</h1>
        <p>Olympus maintains the shared operating picture. Themis weighs evidence and
        issues an impartial verdict; Athena stages the human-approved defense.</p>
      </div>
      <div class="cg-pills">
        <span class="cg-pill cg-pill-status">Analysis ready</span>
        {showcase_pill}
        <span class="cg-pill">{escape(dataset.label)}</span>
        <span class="cg-pill">Alert: {escape(engine.assets[detected].name)}</span>
        <span class="cg-pill">{len(engine.assets)} assets / {len(engine.relationships)} links</span>
        <span class="cg-pill">{crown_jewel_count} crown jewels</span>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    f"""
    <div class="olympus-system">
      <section class="olympus-role realm">
        <div class="olympus-role-tag">The Realm · Control plane</div>
        <h3>Project Olympus</h3>
        <p><strong>{len(engine.assets)} assets · {len(engine.relationships)} directed links</strong><br>
        Maintains the incident picture, system integrity, evidence gates, and human authority.</p>
      </section>
      <section class="olympus-role themis">
        <div class="olympus-role-tag">The Judge · Triage agent</div>
        <h3>Themis</h3>
        <p><strong>{themis_priority} modeled priority</strong><br>
        Weighs telemetry against the Bayesian belief and ranks threats. Signals are
        decision-support scores, not execution probabilities.</p>
      </section>
      <section class="olympus-role athena">
        <div class="olympus-role-tag">The General · Protection agent</div>
        <h3>Athena</h3>
        <p><strong>{escape(athena_order_text)}</strong><br>
        Converts Themis's verdict into reversible containment plans. Execution remains
        simulation-only until an authenticated human approves.</p>
      </section>
    </div>
    <div class="olympus-flow">
      Telemetry → <b>Themis weighs evidence</b> → Human approval gate →
      <b>Athena stages containment</b> → Verification → Monitoring
    </div>
    """,
    unsafe_allow_html=True,
)

metric_columns = st.columns(4)
metric_columns[0].metric(
    "Expected risk reduction",
    f"{plan.risk_reduction_percent:.1f}%",
    f"{plan.risk_reduction:.1f} value units avoided",
)
metric_columns[1].metric(
    "Likely entry point",
    likely_entry_name,
    f"{likely_entry_probability:.1%} posterior",
)
metric_columns[2].metric(
    "Likely current position",
    likely_current_name,
    f"{likely_current_probability:.1%} posterior",
)
metric_columns[3].metric(
    "Operational impact",
    f"{plan.operational_impact:.1f}",
    f"{len(plan.actions)} proposed action(s)",
    delta_color="inverse",
)

if plan.actions:
    primary_action = escape(plan.actions[0].description)
    extra_actions = len(plan.actions) - 1
    action_suffix = (
        f" plus {extra_actions} supporting action{'s' if extra_actions != 1 else ''}"
        if extra_actions
        else ""
    )
    coverage_text = (
        "strict across all modeled states"
        if plan.strict_containment
        else f"{plan.containment_coverage:.0%} modeled-state coverage"
    )
    st.markdown(
        f"""
        <div class="cg-recommendation" role="status" aria-label="Recommended response">
          <span class="cg-recommendation-label">Recommended response</span><br>
          <strong>{primary_action}{escape(action_suffix)}</strong><br>
          <span>{plan.risk_reduction_percent:.1f}% expected risk reduction · {coverage_text}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
else:
    st.info(
        "Monitoring is the lowest-loss response for the selected posture; the model does not "
        "recommend an immediate cut or quarantine."
    )

(
    graph_tab,
    plan_tab,
    uncertainty_tab,
    paths_tab,
    inventory_tab,
    dataset_tab,
    triage_tab,
    supabase_tab,
    model_tab,
) = st.tabs(
    [
        "Realm map",
        "Athena · Protection",
        "Themis · Belief",
        "Attack paths",
        "Assets",
        "Scenario",
        "Themis · Triage",
        "Supabase",
        "Decision model",
    ]
)

with graph_tab:
    st.markdown("### Directed network topology")
    st.caption(
        "Read from left to right along the arrows. Decision annotations stay visible; hover for "
        "relationship, probability, protocol, risk, and ownership detail."
    )
    baseline_exposure = attack_exposure(engine, belief)
    residual_exposure = attack_exposure(
        engine,
        belief,
        quarantined_nodes=plan.quarantined_nodes,
        cut_edges=plan.cut_edges,
    )
    baseline_expected_reach = baseline_exposure.expected_newly_reachable_assets
    residual_expected_reach = residual_exposure.expected_newly_reachable_assets
    expected_reach_removed = max(
        0.0,
        baseline_expected_reach - residual_expected_reach,
    )

    with st.container(border=True):
        decision_body, residual_metric, coverage_metric, impact_metric = st.columns(
            [3.2, 1, 1, 1]
        )
        decision_body.markdown("#### Model decision on the topology")
        if plan.actions:
            decision_lines = []
            for index, action in enumerate(plan.actions, start=1):
                if action.kind == "edge" and action.source and action.target:
                    decision_lines.append(
                        f"**D{index} · Block** {engine.assets[action.source].name} → "
                        f"{engine.assets[action.target].name}"
                    )
                elif action.node:
                    decision_lines.append(
                        f"**D{index} · Quarantine** {engine.assets[action.node].name}"
                    )
            decision_body.markdown("  \n".join(decision_lines))
        else:
            decision_body.markdown(
                "**No immediate segmentation action.** Monitoring has the lowest modeled loss."
            )
        decision_body.caption(
            "D-number labels on the graph map directly to the selected response operations."
        )
        residual_metric.metric(
            "Expected newly reachable assets",
            f"{residual_expected_reach:.2f}",
            f"−{expected_reach_removed:.2f} after decision",
            delta_color="inverse",
        )
        coverage_metric.metric(
            "Strict-state coverage",
            f"{plan.containment_coverage:.1%}",
        )
        impact_metric.metric(
            "Operational impact",
            f"{plan.operational_impact:.1f}",
        )

    with st.container(border=True):
        st.markdown(
            """
            <div class="cg-control-intro">
              <strong>Visualization controls</strong>
              <span>Change what is displayed without recalculating the response plan.</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
        network_view = st.radio(
            "Network view",
            NETWORK_VIEW_OPTIONS,
            horizontal=True,
            key="network_view",
            help=(
                "Filter the visualization using the selected response plan. "
                "This does not change or recalculate the recommendation."
            ),
        )
        boundary_control, mesh_control, annotation_control = st.columns(3)
        with boundary_control:
            show_containment_boundary = st.toggle(
                "Contained segment boundary",
                value=True,
                key="show_containment_boundary",
                help=(
                    "Enclose quarantined assets and connected assets whose modeled "
                    "attacker reachability falls to zero after the decision."
                ),
            )
        with mesh_control:
            show_available_mesh = st.toggle(
                "Available service mesh",
                value=True,
                key="show_available_mesh",
                help=(
                    "Enclose managed, non-quarantined assets and connect them only through "
                    "relationships that remain available after containment."
                ),
            )
        with annotation_control:
            show_full_annotations = st.toggle(
                "Full graph annotations",
                value=False,
                key="show_full_graph_annotations",
                help=(
                    "Show every relationship label and residual node percentage. "
                    "Leave off for the compact decision-focused view."
                ),
            )
    view_descriptions = {
        "Model decision": (
            "The full topology with D-numbered actions, amber residual routes, and protected assets."
        ),
        "Contained / blocked": (
            "The complete contained segment, its isolation boundary, and explicitly blocked directed routes."
        ),
        "Still operational": (
            "Only assets and relationships that remain available after the proposed response."
        ),
        "Residual attack graph": (
            "Only directed attack routes that remain reachable from a modeled attacker foothold."
        ),
    }
    contained = contained_assets(plan, baseline_exposure, residual_exposure)
    visible_nodes, visible_edges = network_display_scope(
        engine,
        planner,
        belief,
        plan,
        temperature,
        network_view,
        residual_exposure,
        contained,
    )
    available_nodes = {
        node_id
        for node_id, node in engine.assets.items()
        if node.kind != "external" and node_id not in plan.quarantined_nodes
    }
    st.markdown(
        f"""
        <div class="cg-stat-grid" role="group" aria-label="Visible network summary">
          <div class="cg-stat"><span class="cg-stat-value">{len(visible_nodes)}</span><span class="cg-stat-label">Assets shown</span></div>
          <div class="cg-stat"><span class="cg-stat-value">{len(visible_edges)}</span><span class="cg-stat-label">Relationships shown</span></div>
          <div class="cg-stat"><span class="cg-stat-value">{len(contained.intersection(visible_nodes))}</span><span class="cg-stat-label">Contained assets</span></div>
          <div class="cg-stat"><span class="cg-stat-value">{len(available_nodes.intersection(visible_nodes))}</span><span class="cg-stat-label">Available assets</span></div>
          <div class="cg-stat"><span class="cg-stat-value">{len(plan.cut_edges)}</span><span class="cg-stat-label">Blocked routes</span></div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption(
        f"{view_descriptions[network_view]} Display filter only; the response plan is unchanged. "
        "Hover for relationship and probability detail; drag to pan and use the graph controls to zoom or fit."
    )
    render_network(
        engine,
        planner,
        detected,
        belief,
        plan,
        temperature,
        baseline_exposure,
        residual_exposure,
        network_view,
        show_containment_boundary,
        show_available_mesh,
        show_full_annotations,
    )
    with st.expander("Legend and graph conventions"):
        st.markdown(
            """
            <div class="cg-legend">
              <span>△ External</span>
              <span>○ Device</span>
              <span>◇ Network</span>
              <span>▭ Service / compute</span>
              <span>⬡ Control / orchestrator</span>
              <span>▤ Database</span>
            </div>
            <div class="cg-legend">
              <span><i class="cg-dot" style="background:#dc2626"></i>Alert / high compromise probability</span>
              <span><i class="cg-dot" style="background:#f59e0b"></i>Elevated probability</span>
              <span><i class="cg-dot" style="background:#ffffff;border:2px solid #b45309"></i>Crown jewel</span>
              <span><i class="cg-dot" style="background:#7c3aed;border-radius:2px"></i>Quarantined</span>
              <span><i style="display:inline-block;width:1.35rem;height:.7rem;border:2px dashed #0f766e;border-radius:5px"></i>Contained segment boundary</span>
              <span><i style="display:inline-block;width:1.35rem;height:.7rem;border:1.5px dotted #0369a1;border-radius:5px;background:rgba(3,105,161,.05)"></i>Available service mesh</span>
              <span style="color:#d97706">━━▶ Residual attacker route</span>
              <span style="color:#0f766e">PROTECTED · Reachability removed</span>
              <span style="color:#dc2626">━━▶ Blocked relationship</span>
              <span style="color:#94a3b8">┄┄▶ Operational dependency</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

with plan_tab:
    st.markdown("### Athena · Recommended protection plan")
    st.caption(
        f"Posture: {posture}. Athena stages these orders for review; no action executes automatically."
    )
    if plan.actions:
        for index, action in enumerate(plan.actions, start=1):
            with st.container(border=True):
                action_body, action_cost = st.columns([5, 1])
                action_body.markdown(f"**{index}. {action.description}**")
                if action.kind == "edge" and action.source and action.target:
                    action_body.caption(
                        f"Block {engine.assets[action.source].name} → "
                        f"{engine.assets[action.target].name} · {action.protocol or 'logical'}"
                    )
                elif action.node:
                    action_body.caption(
                        f"Isolate {engine.assets[action.node].name} while preserving evidence and review access."
                    )
                action_cost.metric("Impact", f"{action.operational_impact:.1f}")
    else:
        st.info("No immediate network control is recommended under the selected posture.")

    plan_metrics = st.columns(3)
    plan_metrics[0].metric(
        "Expected loss after response",
        f"{plan.expected_loss_after:.1f}",
        f"−{plan.risk_reduction:.1f}",
        delta_color="inverse",
    )
    plan_metrics[1].metric("Modeled-state coverage", f"{plan.containment_coverage:.1%}")
    plan_metrics[2].metric("Plans evaluated", f"{plan.candidates_evaluated:,}")
    if plan.strict_containment:
        st.success("Strict containment holds across every enumerated attacker state.")
    else:
        st.warning(
            "This plan is risk-balanced rather than strict across every modeled state. "
            "Choose Containment first or increase the action budget to prioritize coverage."
        )
    with st.expander("Technical plan details"):
        st.dataframe(plan.action_rows(), width="stretch", hide_index=True)
        st.markdown(
            f"- Expected loss before response: **{plan.expected_loss_before:.2f}**\n"
            f"- Combined normalized objective: **{plan.objective:.4f}**\n"
            f"- Alert-node importance: **{importance[detected]:.1f}/100**\n"
            f"- Search scope: {plan.optimality_scope}."
        )

with uncertainty_tab:
    st.markdown("### What the alert implies")
    st.caption(
        "The alert is evidence about a hidden intrusion path. Entry, current position, and "
        "compromised footprint are inferred separately."
    )
    probability_rows = sorted(
        [
            {
                "Asset": engine.assets[node_id].name,
                "Entry likelihood": f"{belief.entry_probability[node_id]:.1%}",
                "Current location": f"{belief.location_probability[node_id]:.1%}",
                "Already compromised": f"{belief.compromise_probability[node_id]:.1%}",
                "_rank": belief.compromise_probability[node_id],
            }
            for node_id in engine.assets
            if max(
                belief.entry_probability[node_id],
                belief.location_probability[node_id],
                belief.compromise_probability[node_id],
            )
            >= 0.001
        ],
        key=lambda row: (-float(row["_rank"]), str(row["Asset"])),
    )
    for row in probability_rows:
        row.pop("_rank")
    st.markdown("#### Asset-level belief")
    st.dataframe(probability_rows, width="stretch", hide_index=True)

    history_rows = [
        {
            "Likelihood": f"{probability:.1%}",
            "Entry": engine.assets[str(state.entry_node)].name,
            "Current position": engine.assets[str(state.current_node)].name,
            "Compromised footprint": ", ".join(
                engine.assets[str(node_id)].name
                for node_id in sorted(state.compromised_nodes, key=str)
            ),
        }
        for state, probability in sorted(
            belief.posterior.items(),
            key=lambda item: -item[1],
        )[:12]
    ]
    st.markdown("#### Most likely hidden attacker states")
    st.dataframe(history_rows, width="stretch", hide_index=True)
    with st.expander("How to interpret these probabilities"):
        st.markdown(
            "- **Entry likelihood** estimates where this intrusion began.\n"
            "- **Current location** estimates where the attacker can act now.\n"
            "- **Already compromised** includes persistent footholds retained after movement.\n\n"
            "These are model posteriors from bounded paths and demonstration priors, not "
            "empirically calibrated confidence scores."
        )

with paths_tab:
    st.markdown("### Directed paths to crown jewels")
    paths = engine.incident_paths(detected, max_paths=12)
    st.caption(
        "A focused reachability view from the alert node. The planner also considers earlier "
        "entry points, delayed telemetry, and persistent footholds."
    )
    if not paths:
        st.success("No modeled path reaches a crown jewel from the alert node.")
    else:
        st.caption(f"Showing {len(paths)} shortest bounded path{'s' if len(paths) != 1 else ''}.")
        for index, path in enumerate(paths, start=1):
            with st.container(border=True):
                path_body, path_length = st.columns([6, 1])
                path_body.markdown(
                    f"**{index}. {engine.assets[path[-1]].name}**  \n"
                    + " → ".join(engine.assets[node_id].name for node_id in path)
                )
                path_length.metric("Hops", max(0, len(path) - 1))

with inventory_tab:
    st.markdown("### Asset risk inventory")
    inventory = sorted(engine.node_rows(), key=lambda row: row["risk"], reverse=True)
    crown_jewel_count = sum(bool(row["crown_jewel"]) for row in inventory)
    elevated_count = sum(float(row["risk"]) >= 50 for row in inventory)
    inventory_summary = st.columns(3)
    inventory_summary[0].metric("Assets", len(inventory))
    inventory_summary[1].metric("Crown jewels", crown_jewel_count)
    inventory_summary[2].metric("Risk ≥ 50", elevated_count)
    st.dataframe(
        [
            {
                "Asset": row["name"],
                "Type": str(row["type"]).replace("_", " ").title(),
                "Business function": row["business_function"],
                "Provider": row["provider"],
                "Status": str(row["status"]).title(),
                "Importance": row["importance"],
                "Likelihood": f"{float(row['likelihood']):.1%}",
                "Risk": row["risk"],
                "Crown jewel": "Yes" if row["crown_jewel"] else "",
            }
            for row in inventory
        ],
        width="stretch",
        hide_index=True,
    )

with dataset_tab:
    st.markdown("### Active scenario")
    scenario_summary = st.columns(4)
    scenario_summary[0].metric("Scenario ID", dataset.dataset_id)
    scenario_summary[1].metric("Assets", len(engine.assets))
    scenario_summary[2].metric("Directed links", len(engine.relationships))
    scenario_summary[3].metric("Crown jewels", crown_jewel_count)
    st.markdown(f"**{dataset.label}** · {dataset.source}")
    if dataset.description:
        st.caption(dataset.description)
    showcase_highlights = engine.metadata.get("showcase_highlights")
    if engine.metadata.get("showcase") and isinstance(showcase_highlights, list):
        st.markdown("#### Why this is the main example")
        st.markdown(
            "\n".join(
                f"- {escape(str(highlight))}"
                for highlight in showcase_highlights
            )
        )

    st.markdown("#### Directed relationship data")
    st.dataframe(
        [
            {
                "Source": engine.assets[edge.source].name,
                "Target": engine.assets[edge.target].name,
                "Relationship": edge.relationship.replace("_", " ").title(),
                "Protocol": edge.protocol,
                "Traversal success": f"{edge.success_probability:.1%}",
                "Blockable": "Yes" if edge.blockable else "No",
                "Disruption cost": edge.disruption_cost,
            }
            for edge in engine.relationships
        ],
        width="stretch",
        hide_index=True,
    )
    st.download_button(
        "Download active scenario JSON",
        data=json.dumps(engine.to_dict(), indent=2) + "\n",
        file_name=f"{dataset.dataset_id}.json",
        mime="application/json",
    )
    with st.expander("Raw scenario metadata"):
        st.json(engine.metadata)
        st.caption(
            "Changing scenarios rebuilds the graph and posterior. Response settings are retained; "
            "an unavailable alert node resets to the scenario default."
        )

with triage_tab:
    st.markdown("### Themis · Triage Agent")
    st.caption(
        "Themis applies the impartial sequence: preserve, verify, weigh, and judge. "
        "Athena receives only evidence-linked proposals after every safety gate passes."
    )
    triage_agent, triage_incident_id = triage_runtime(
        engine,
        detected,
        belief,
        plan,
        dataset.revision,
    )
    triage_incident = triage_agent.store.get(triage_incident_id)
    themis_phase = triage_incident.phase.value.replace("_", " ").title()
    athena_handoff = (
        f"{len(triage_incident.proposals)} protection order"
        f"{'s' if len(triage_incident.proposals) != 1 else ''} awaiting review"
        if triage_incident.proposals
        else "Blocked until Themis completes the verdict"
    )
    st.markdown(
        f"""
        <div class="agent-console">
          <section class="agent-panel themis">
            <span>Themis · Current verdict</span>
            <strong>{escape(themis_phase)}</strong>
            <p>Evidence preserved: {'yes' if triage_incident.evidence_preserved else 'no'}
            · Containment verified: {'yes' if triage_incident.containment_verified else 'no'}
            · {len(triage_incident.observations)} redacted signals weighed</p>
          </section>
          <section class="agent-panel athena">
            <span>Athena · Protection handoff</span>
            <strong>{escape(athena_handoff)}</strong>
            <p>Reversible simulation only. Human approval and post-action verification are mandatory.</p>
          </section>
        </div>
        """,
        unsafe_allow_html=True,
    )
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
        triage_agent.verify_containment(
            triage_incident_id,
            verified=True,
            verification_evidence=(
                (
                    "planner:strict-containment"
                    if plan.strict_containment
                    else "simulation:analyst-containment-attestation"
                ),
            ),
        )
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
            f"Posterior expected loss: {assessment.expected_loss:.2f}. Entity-control beliefs "
            "start from the containment posterior and update with correlated sensor evidence; "
            "knowledge exposures combine with noisy-OR."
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
        st.markdown("#### Athena · Ranked protection orders")
        st.caption(
            "Themis ranked these evidence-linked responses. Athena may dry-run them now, "
            "but execution remains disabled until a human approves."
        )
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
        "Changing the dataset rebuilds the topology and Bayesian belief. Planner control "
        "values are retained; an invalid alert node resets to the dataset default."
    )
    supabase_config = server_configuration()
    required_supabase_settings = (
        "SUPABASE_URL",
        "SUPABASE_SECRET_KEY",
        "SUPABASE_WORKSPACE_ID",
    )
    if not all(supabase_config.get(name) for name in required_supabase_settings):
        st.info(
            "Not configured. Add `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and "
            "`SUPABASE_WORKSPACE_ID` to "
            "`.streamlit/secrets.toml` or your environment."
        )
    else:
        store = SupabaseGraphStore(
            supabase_config["SUPABASE_URL"],
            supabase_config["SUPABASE_SECRET_KEY"],
            supabase_config["SUPABASE_WORKSPACE_ID"],
        )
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
                result = SupabaseTriageStore(
                    store.client,
                    store.workspace_id,
                ).save_case(triage_incident)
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

with model_tab:
    st.markdown("### Decision model documentation")
    st.caption(
        "The equations below describe the implementation used for this recommendation. "
        "Graph segmentation is treated as a bounded, impact-aware security intervention—not a classical minimum cut."
    )

    with st.container(border=True):
        st.markdown("#### Current decision trace")
        trace_columns = st.columns(5)
        trace_columns[0].metric("Posture", posture)
        trace_columns[1].metric("Temperature τ", f"{temperature:.2f}")
        trace_columns[2].metric("Horizon H", horizon)
        trace_columns[3].metric("Action budget K", max_actions)
        trace_columns[4].metric("Objective J(d*)", f"{plan.objective:.4f}")
        selected_summary = (
            "; ".join(action.description for action in plan.actions)
            if plan.actions
            else "Monitor without an immediate graph intervention"
        )
        st.markdown(f"**Selected intervention:** {selected_summary}")
        st.caption(
            f"{plan.optimality_scope}; {plan.candidates_evaluated:,} feasible plans evaluated."
        )

    with st.expander("1. Directed graph, importance, and attacker movement", expanded=True):
        st.markdown(
            r"""
The infrastructure is a directed graph $G=(V,E)$. An edge $u\rightarrow v$ permits movement only in that direction; it does not imply $v\rightarrow u$.

Each asset receives a defender importance value $I_v\in[0,100]$:

$$
I_v=20\left(0.30B_v+0.20D_v+0.15A_v+0.15S_v+0.10R_v+0.10P_v\right),
$$

where business criticality $B$, data sensitivity $D$, availability $A$, irreplaceability $R$, and privilege $P$ are scored from 0 to 5. Structural influence is:

$$
S_v=5\left(0.6\widehat{PR}_v+0.4\widehat{BC}_v\right),
$$

using normalized PageRank $\widehat{PR}$ and betweenness centrality $\widehat{BC}$.

For history $h_t$ and defender action $d$, the attacker can act from every persistent foothold $F_t$ through the feasible directed action set:

$$
\mathcal A(h_t,d)=\{(u,v):u\in F_t,\ (u,v)\in E_A,\ (u,v)\notin K_d,\ v\notin Q_d\}.
$$

$K_d$ is the set of cut edges and $Q_d$ is the set of quarantined nodes. Because unseen destinations are opaque to the attacker, each unvisited target initially receives the mean value of all unvisited assets:

$$
\widetilde I(v\mid h_t)=
\begin{cases}
0, & v\in C_t,\\
\frac{1}{|V\setminus C_t|}\sum_{z\notin C_t} I_z/100, & v\notin C_t.
\end{cases}
$$

The attacker chooses one feasible action using an entropy-regularized softmax:

$$
\pi_A(u,v\mid h_t,d)=
\frac{\exp(\widetilde I(v\mid h_t)/\tau)}
{\sum_{(x,y)\in\mathcal A(h_t,d)}\exp(\widetilde I(y\mid h_t)/\tau)}.
$$

The stored edge value $s_{uv}$ is a separate conditional traversal-success estimate. Effective movement probability is therefore:

$$
P(u\rightarrow v\mid h_t,d)=\pi_A(u,v\mid h_t,d)\,s_{uv}.
$$
            """
        )

    with st.expander("2. Uncertain entry and delayed detection", expanded=True):
        st.markdown(
            r"""
Detecting an alert at node $D$ does not mean the attacker entered at $D$ or is still there. A hidden intrusion state is:

$$
X=(e,t_0,x,C),
$$

where $e$ is the entry node, $t_0$ is entry time, $x$ is current location, and $C$ is the persistent compromised footprint. The posterior is:

$$
b(X\mid y_D)=
\frac{P(y_D\mid X)\,P(X\mid e,t_0,\pi_A)\,P(e,t_0)}
{\sum_{X'}P(y_D\mid X')\,P(X'\mid e',t'_0,\pi_A)\,P(e',t'_0)}.
$$

The default unnormalized entry evidence for asset $e$ is:

$$
w_e=0.05+0.45\frac{\mathrm{exposure}_e}{5}
+0.40\frac{\mathrm{vulnerability}_e}{10}
+0.25\,\mathbf 1[e\text{ is external}],
$$

with path-age decay $0.82^L$. For telemetry delayed by $\Delta$ hops, the default observation term is $0.9\times0.6^\Delta$. Because $0.9$ is state-independent in this convenience model, it cancels during posterior normalization; the delay term changes relative scenario weights. A deployment-specific sensor model must provide state-dependent likelihoods for sensor reliability to change the posterior. These values are model assumptions, not calibrated incident probabilities.
            """
        )

    with st.expander("3. Segmentation, expected loss, and containment choice", expanded=True):
        st.markdown(
            r"""
A defender intervention $d=(Q_d,K_d)$ segments the attack graph by removing quarantined nodes and cut directed edges:

$$
G_d=G[V\setminus Q_d]\setminus K_d.
$$

For compromised set $C$, active footholds $F$, remaining horizon $k$, and discount $\delta$, future attacker value is evaluated recursively:

$$
R(F,C,k;d)=\sum_{(u,v)\in\mathcal A}
\pi_A(u,v)\left[
s_{uv}\delta\left(\mathbf 1[v\notin C]I_v+R(F\cup\{v\},C\cup\{v\},k-1;d)\right)
+(1-s_{uv})\delta R(F,C,k-1;d)
\right].
$$

Expected compromise loss under the Bayesian belief is:

$$
L(d\mid b)=\sum_X b(X)\left[\sum_{v\in C_X}I_v+R(F_X,C_X,H;d)\right].
$$

Operational impact is kept separate from security importance:

$$
C_{sys}(d)=\sum_{v\in Q_d}c_v^{node}+\sum_{e\in K_d}c_e^{edge}.
$$

If an explicit node quarantine cost is absent, the current proxy is $c_v^{node}=0.7A_v+0.3B_v$. The defender minimizes normalized expected loss plus normalized operational impact:

$$
J_D(d)=\frac{L(d\mid b)}{\sum_{v\in V}I_v}
+\lambda\frac{C_{sys}(d)}{C_{sys}^{max}},
\qquad
d^*=\arg\min_{d:\,|Q_d|+|K_d|\le K}J_D(d).
$$

The attacker recomputes its softmax after every proposed intervention, so removing one route redistributes probability over the remaining routes. The planner exactly enumerates combinations only inside the displayed candidate set and action budget.

Strict-containment coverage is the posterior mass of hidden states from which no active foothold can reach a new asset in $G_d$:

$$
\mathrm{Coverage}(d)=\sum_X b(X)\,
\mathbf 1\!\left[
\left(\bigcup_{f\in C_X}\mathrm{Reach}_{G_d}(f)\right)\setminus C_X=\varnothing
\right].
$$

Coverage equals 1 only when strict containment holds across every enumerated posterior state. A lower value can be selected when stricter segmentation costs too much operationally under $\lambda$.

The graph's residual overlay reports the posterior probability that an uncompromised asset remains reachable after the selected decision:

$$
r_v(d)=\sum_X b(X)\,
\mathbf 1\!\left[
v\in\mathrm{Reach}_{G_d}(C_X\cup\{x_X\})\setminus C_X
\right].
$$

Amber routes participate in at least one residual path, while **PROTECTED** means the asset had baseline reachability that the selected action reduced to zero. The displayed expected newly reachable asset count is $\sum_v r_v(d)$.

The optional containment boundary encloses each connected component of the fully contained set:

$$
\mathcal Z(d)=Q_d\cup\left\{v\in V:\ r_v(\varnothing)\ge 0.05\ \land\ r_v(d)=0\right\}.
$$

This keeps quarantined assets inside the boundary and adds assets that were materially reachable before the decision but become unreachable afterward. Partially reduced residual routes stay outside it.

Service availability is shown separately from attacker reachability. The optional blue mesh contains assets that are not quarantined and connects them through relationships that remain after the selected directed cuts:

$$
V_{avail}(d)=\{v\in V:\ \operatorname{kind}(v)\ne\mathrm{external}\}\setminus Q_d,
\qquad
E_{avail}(d)=\{(u,v)\in E:\ u,v\in V_{avail}(d),\ (u,v)\notin K_d\}.
$$

Each connected component of the undirected projection of $(V_{avail},E_{avail})$ is drawn as its own available mesh, while the underlying arrows remain directed. A protected asset may therefore appear in the available mesh: it is functioning operationally even though the attacker can no longer reach it.
            """
        )

    with st.expander("Variable reference"):
        st.markdown(
            r"""
| Symbol | Meaning | Source or control |
|---|---|---|
| $G=(V,E)$ | Directed infrastructure graph | Active scenario |
| $E_A$ | Attack-capable directed edges | Relationship allowlist |
| $I_v$ | Asset compromise importance, 0–100 | Asset factors + topology |
| $s_{uv}$ | Success given an attempted traversal | Relationship data |
| $\tau$ | Attacker softmax temperature | Advanced settings |
| $X$ | Hidden entry, time, location, and footprint | Bayesian state |
| $b(X)$ | Posterior probability of hidden state $X$ | Alert inference |
| $Q_d$ | Quarantined nodes | Candidate response |
| $K_d$ | Cut directed edges | Candidate response |
| $H$ | Future attack horizon | Advanced settings |
| $K$ | Maximum containment actions | Action budget |
| $\delta$ | Future-value discount | Planner parameter |
| $\lambda$ | Operational-impact weight | Response posture |
| $C_{sys}(d)$ | Legitimate service impact | Node and edge costs |
| $J_D(d)$ | Defender objective minimized by the planner | Calculated |
            """
        )

    st.warning(
        "The result is decision support. Priors, costs, success estimates, and detection terms "
        "must be calibrated before operational use, and every proposed action requires human approval."
    )

st.divider()
st.markdown(
    "<div class='cg-footnote'>Project Olympus · Themis triage · Athena protection · "
    "Directed Bayesian decision support · No network action is executed automatically.</div>",
    unsafe_allow_html=True,
)
