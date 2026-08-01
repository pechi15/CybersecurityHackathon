"""Interactive dashboard for the unified probabilistic containment model."""

import json
import os
import hashlib
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Any

import streamlit as st
from pyvis.network import Network
from streamlit.components.v1 import html as render_html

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
from src.supabase_store import (
    SupabaseConfigurationError,
    SupabaseGraphStore,
)


ROOT = Path(__file__).parent
PRIVILEGED_MODE = os.environ.get("CONTAINMENT_DASHBOARD_MODE", "public").lower() == "privileged"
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
    "person": "#94a3b8",
    "account": "#c084fc",
    "credential": "#d8b4fe",
    "token": "#e879f9",
    "session": "#f0abfc",
    "process": "#2dd4bf",
    "workload": "#34d399",
    "resource": "#eab308",
    "logging": "#14b8a6",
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
    if not PRIVILEGED_MODE:
        # The public Streamlit process must never load a service/secret key.
        return {}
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
    if PRIVILEGED_MODE and remote_configured:
        sources.append("Supabase")
    source = st.sidebar.radio("Topology source", sources, key="topology_source")

    if source != "Supabase":
        if not PRIVILEGED_MODE:
            st.sidebar.caption("Public mode: bundled scenarios only; no Supabase secret is loaded.")
        elif not remote_configured:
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
    attack_importance = engine.attack_importance_scores()
    business_impact = engine.business_impact_scores()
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
        attack_status = (
            node.attack_likelihood_status
            if node.attack_likelihood is not None
            else str(node.metadata.get("attack_likelihood_status", "unvalidated"))
        )
        title = (
            f"<b>{escape(node.name)}</b><br>Type: {escape(node.kind)}"
            f"<br>Function: {escape(node.business_function)}"
            f"<br>Attack importance score: {attack_importance[node.id]:.1f} ({escape(attack_status)})"
            f"<br>Business impact: {business_impact[node.id]:.1f}"
            f"<br>Planning risk score: {risk[node.id]:.1f}"
            f"<br>Raw entry belief: {entry:.1%}"
            f"<br>Raw current-location belief: {location:.1%}"
            f"<br>Raw control belief: {compromise:.1%}"
        )
        network.add_node(
            node.id,
            label=node.name,
            title=title,
            color=color,
            size=16 + attack_importance[node.id] / 6,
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


def triage_runtime(engine: ContainmentGraph, selected: str) -> tuple[TriageAgent, str]:
    """Return one isolated simulation runtime per scenario and initial alert subject."""
    scenario_id = str(engine.metadata.get("id", "scenario"))
    key = f"triage-runtime:{scenario_id}:{selected}"
    if key not in st.session_state:
        incident_id = f"incident-{scenario_id}-{selected}"
        incident = incident_from_graph(engine, incident_id=incident_id)
        incident.initial_alert_entities = (selected,)
        incident.candidate_entry_entities = tuple(
            dict.fromkeys((selected, *incident.candidate_entry_entities))
        )
        store = InMemoryCaseStore()
        store.add(incident)
        st.session_state[key] = TriageAgent(
            store,
            executor=SimulationResponseExecutor(),
        )
    return st.session_state[key], f"incident-{scenario_id}-{selected}"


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

attack_importance = engine.attack_importance_scores()
detected_asset = engine.assets[detected]
attack_importance_status = (
    detected_asset.attack_likelihood_status
    if detected_asset.attack_likelihood is not None
    else str(detected_asset.metadata.get("attack_likelihood_status", "unvalidated"))
)
likely_entry, likely_entry_probability = max(
    belief.entry_probability.items(),
    key=lambda item: item[1],
)
likely_entry_name = engine.assets[likely_entry].name

metric_columns = st.columns(4)
metric_columns[0].metric(
    "Attack importance score",
    f"{attack_importance[detected]:.1f}/100",
    attack_importance_status,
    delta_color="off",
)
metric_columns[1].metric(
    "Highest entry belief",
    likely_entry_name,
    f"{likely_entry_probability:.1%} synthetic model weight",
)
metric_columns[2].metric(
    "Modeled loss reduction",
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
    triage_tab,
) = st.tabs(
    [
        "Graph",
        "Containment plan",
        "Inferred intrusion",
        "Worst-case paths",
        "Asset inventory",
        "Dataset",
        "Model",
        "Post-containment triage",
    ]
)

with graph_tab:
    st.caption(
        "Node color reflects an unvalidated synthetic control-belief score, not a calibrated probability. Purple boxes are quarantined; "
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
    plan_metrics[0].metric("Modeled loss before", f"{plan.expected_loss_before:.1f}")
    plan_metrics[1].metric("Modeled loss after", f"{plan.expected_loss_after:.1f}")
    plan_metrics[2].metric("Containment coverage", f"{plan.containment_coverage:.1%}")
    plan_metrics[3].metric("Combined objective", f"{plan.objective:.4f}")
    if plan.strict_containment:
        st.success("Strict containment holds across the enumerated synthetic hypotheses.")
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
            "entry belief": round(belief.entry_probability[node_id], 4),
            "current-location belief": round(belief.location_probability[node_id], 4),
            "control belief": round(belief.compromise_probability[node_id], 4),
        }
        for node_id in engine.assets
        if max(
            belief.entry_probability[node_id],
            belief.location_probability[node_id],
            belief.compromise_probability[node_id],
        )
        >= 0.001
    ]
    st.markdown("#### Synthetic hidden-state beliefs")
    st.caption("These normalized model weights are useful for scenario ranking but are not calibrated incident probabilities.")
    st.dataframe(probability_rows, use_container_width=True, hide_index=True)
    st.markdown("#### Most likely hidden histories")
    st.dataframe(belief.scenario_rows(), use_container_width=True, hide_index=True)

with paths_tab:
    paths = engine.incident_paths(detected, max_paths=30)
    st.caption(
        "These are bounded deterministic paths from the alert subject. The legacy planner uses "
        "synthetic hidden-state weights rather than assuming that subject was the entry point."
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
        "Changing the dataset rebuilds the topology and incident beliefs. Legacy planner "
        "weights are retained for scenario comparison; an invalid alert subject resets to the default."
    )

with triage_tab:
    st.markdown("#### Deny · deceive · devalue · recover")
    st.caption(
        "Assessment may precede containment. Evidence preservation, authenticated approval, "
        "dry run, rollback, and verification remain execution gates; no external system is changed."
    )
    if PRIVILEGED_MODE:
        st.warning(
            "Privileged demonstration mode is simulation-only. The environment flag is not analyst "
            "authentication and never enables a live response connector."
        )
    else:
        st.info(
            "Public read-only mode: inspect beliefs, hypotheses, recommendations, and dry runs. "
            "Approval and execution controls are available only in the separate privileged process."
        )
    triage_agent, triage_incident_id = triage_runtime(engine, detected)
    triage_incident = triage_agent.store.get(triage_incident_id)
    status_columns = st.columns(4)
    status_columns[0].metric("Phase", triage_incident.phase.value.replace("_", " ").title())
    status_columns[1].metric("Evidence preserved", "Yes" if triage_incident.evidence_preserved else "No")
    status_columns[2].metric("Containment verified", "Yes" if triage_incident.containment_verified else "No")
    status_columns[3].metric("Observations", len(triage_incident.observations))

    workflow_columns = st.columns(3)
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
    replay_events = list((engine.metadata.get("triage") or {}).get("observations", ()))
    if workflow_columns[1].button(
        "2. Ingest replay signals",
        disabled=not replay_events,
        key=f"signals:{triage_incident_id}",
    ):
        source = FixtureSignalSource(triage_incident_id, replay_events)
        accepted = triage_agent.ingest(triage_incident_id, source.fetch())
        st.success(f"Accepted {accepted} new redacted observation(s).")
    if workflow_columns[2].button(
        "3. Assess and propose",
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
        st.markdown("##### Entity control beliefs")
        loss_label = (
            f"Expected asset loss: {assessment.expected_loss:.2f}"
            if assessment.expected_loss is not None
            else f"Uncalibrated risk-loss score: {assessment.risk_loss_score:.2f}"
        )
        st.caption(
            f"{loss_label} · calibration: {assessment.calibration_status.value}. "
            "Attack importance, business impact, and current control belief are separate quantities."
        )
        st.dataframe(
            [
                {
                    "entity": engine.assets[entity_id].name,
                    "type": engine.assets[entity_id].resolved_entity_type,
                    "raw belief score": round(item.raw_belief_score, 2),
                    "posterior mean": (
                        round(item.posterior_mean, 4)
                        if item.posterior_mean is not None
                        else "hidden"
                    ),
                    "90% range": (
                        f"{item.lower_90:.3f}–{item.upper_90:.3f}"
                        if item.lower_90 is not None and item.upper_90 is not None
                        else "not available"
                    ),
                    "state": item.control_state.value,
                    "calibration": item.calibration_status.value,
                    "evidence for": ", ".join(item.supporting_evidence) or "none",
                    "evidence against": ", ".join(item.contradicting_evidence) or "none",
                }
                for entity_id, item in sorted(
                    assessment.entity_control_beliefs.items(),
                    key=lambda value: value[1].raw_belief_score,
                    reverse=True,
                )
            ],
            width="stretch",
            hide_index=True,
        )

        st.markdown("##### Competing incident hypotheses")
        st.caption(
            "Control of a person-owned account, token, or session does not attribute intent to the owner."
        )
        st.dataframe(
            [
                {
                    "hypothesis": item.label,
                    "entities": ", ".join(item.target_entities),
                    "raw belief score": round(item.raw_belief_score, 2),
                    "posterior mean": (
                        round(item.posterior_mean, 4)
                        if item.posterior_mean is not None
                        else "hidden"
                    ),
                    "calibration": item.calibration_status.value,
                    "attribution": item.attribution,
                    "evidence for": ", ".join(item.supporting_evidence) or "none",
                    "evidence against": ", ".join(item.contradicting_evidence) or "none",
                }
                for item in assessment.incident_hypotheses
            ],
            width="stretch",
            hide_index=True,
        )

        st.markdown("##### Attacker-knowledge belief")
        st.caption(
            "Knowledge exposure is tracked separately from entity control to avoid counting the "
            "same asset loss and overlapping knowledge items as one probability."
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
        if triage_incident.recommended_bundle:
            st.success(
                "Recommended bundle (maximum three, within operational budget): "
                + ", ".join(
                    triage_incident.proposals[item].action_type
                    for item in triage_incident.recommended_bundle
                    if item in triage_incident.proposals
                )
            )
        st.dataframe(
            [
                {
                    "action": item.action_type,
                    "target": item.target,
                    "expected risk reduction": item.expected_risk_reduction,
                    "risk reduction score": item.risk_reduction_score,
                    "expected loss after": item.expected_loss_after,
                    "risk score after": item.risk_score_after,
                    "information gain": item.information_gain,
                    "operational impact": item.operational_impact,
                    "lower control bound": item.lower_control_bound,
                    "uncertainty width": item.uncertainty_width,
                    "calibration": item.calibration_status.value,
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
                st.write(
                    "**Evidence for:** "
                    + (", ".join(proposal.supporting_evidence) or "none")
                )
                st.write(
                    "**Evidence against:** "
                    + (", ".join(proposal.contradicting_evidence) or "none")
                )
                interval = (
                    f"lower bound {proposal.lower_control_bound:.3f}; width {proposal.uncertainty_width:.3f}"
                    if proposal.lower_control_bound is not None
                    and proposal.uncertainty_width is not None
                    else "uncalibrated; probability interval hidden"
                )
                st.write(f"**Uncertainty:** {interval}")
                st.write(
                    "**Affected services:** "
                    + (", ".join(proposal.affected_dependencies) or "target only")
                )
                st.code("\n".join(f"✓ {item}" for item in proposal.preconditions), language=None)
                st.write(f"**Rollback:** {proposal.rollback}")
                st.write(f"**Verification:** {proposal.verification_query}")
                if st.button("Dry run", key=f"dry:{proposal.id}"):
                    preview = triage_agent.dry_run(triage_incident_id, proposal.id)
                    (st.success if preview.allowed else st.warning)(preview.summary)
                if PRIVILEGED_MODE:
                    action_columns = st.columns(3)
                    if action_columns[0].button(
                        "Approve simulation",
                        disabled=(
                            proposal.status is not ProposalStatus.PROPOSED
                            or triage_incident.phase.value != "awaiting_approval"
                        ),
                        key=f"approve:{proposal.id}",
                    ):
                        triage_agent.approve(triage_incident_id, proposal.id, "demo-analyst")
                        st.rerun()
                    if action_columns[1].button(
                        "Execute simulation",
                        disabled=(
                            proposal.status is not ProposalStatus.APPROVED
                            or not proposal.reversible
                            or not triage_incident.evidence_preserved
                        ),
                        key=f"execute:{proposal.id}",
                    ):
                        triage_agent.execute(triage_incident_id, proposal.id)
                        st.rerun()
                    if action_columns[2].button(
                        "Verify simulated action",
                        disabled=proposal.status is not ProposalStatus.EXECUTED,
                        key=f"verify:{proposal.id}",
                    ):
                        triage_agent.verify(triage_incident_id, proposal.id)
                        st.rerun()

    if triage_incident.phase.value == "monitoring":
        st.info("The verified action is in monitoring. Only an analyst can close the incident.")
        if PRIVILEGED_MODE and st.button(
            "Resolve simulated incident", key=f"resolve:{triage_incident_id}"
        ):
            triage_agent.resolve(triage_incident_id, "demo-analyst")
            st.rerun()

    if triage_incident.action_events:
        with st.expander("Append-only action audit"):
            st.dataframe(triage_incident.action_events, width="stretch", hide_index=True)

with model_tab:
    st.markdown(
        r"""
### Hybrid evidence and decision model

Attack importance means how likely or attractive an area is to be attacked. The fallback is a transparent **score**, not a probability:

$$
S_e=.35\,CVSS_e/10+.35\,Exposure_e/5+.20\,Attractiveness_e/5
 +.10\,\mathbf{1}(e\text{ externally reachable}).
$$

It excludes business impact and live evidence. A true attack probability requires a declared time horizon and independent calibration.

Current attacker control is inferred separately. Labelled sensor profiles provide positive or negative likelihood ratios, and evidence updates entity log odds:

$$
\operatorname{logit}P(C_e\mid E)=\operatorname{logit}P(C_e)+\sum_i w_i\log LR_i.
$$

Correlated observations are deduplicated; behavioural evidence has a six-hour half-life. Fixed-seed live-edge Monte Carlo then propagates control without independently counting overlapping paths. If a prior, sensor, or attack edge is unvalidated, the dashboard hides probability and reports only a raw belief/risk score.

Action bundles of at most three optimize:

$$
U(A)=E[\Delta Risk(A)]-\lambda\,OperationalLoss(A)+\mu\,InformationGain(A).
$$

Disruptive gates use the lower 90% bound, and wide intervals favor authentication challenges, telemetry, or canaries.

### Legacy hidden-state game model

For each available outgoing edge, the attacker chooses using an entropy-regularized softmax over values visible from its history:

$$
\pi_A(a\mid h_t)=\frac{\exp(Q_A(b_t^A,h_t,a)/\tau)}
{\sum_{a'}\exp(Q_A(b_t^A,h_t,a')/\tau)}.
$$

The topology stores a separate probability that an attempted traversal succeeds. Therefore:

$$
P(u\rightarrow v)=P(\text{choose }u\rightarrow v)\,P(\text{success}\mid\text{attempt}).
$$

The legacy planner maintains synthetic weights over hidden entry node, entry time, current location, and compromised footprint. It evaluates bounded containment actions with:

$$
J_D(d)=\frac{E[\text{compromise loss}\mid d]}{\sum_v I_v}
+\lambda\frac{C_{sys}(d)}{C_{sys}^{max}}.
$$

The selected plan is the exact minimum within the displayed finite candidate/action limits. It is a quantal-response Stackelberg approximation—not an automatic enforcement system or proof of empirical risk. Full assumptions and references are in `docs/methodology.md`.
        """
    )
