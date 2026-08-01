import json
import re
from pathlib import Path

import pytest


ROOT = Path(__file__).parents[1]


def visible_network_summary(app: object) -> dict[str, int]:
    markup = next(
        markdown.value
        for markdown in app.markdown
        if 'class="cg-stat-grid"' in markdown.value
    )
    return {
        label: int(value)
        for value, label in re.findall(
            r'class="cg-stat-value">(\d+)</span><span class="cg-stat-label">([^<]+)',
            markup,
        )
    }


def test_streamlit_dashboard_smoke() -> None:
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(str(ROOT / "app.py")).run(timeout=30)
    assert not app.exception


def test_dashboard_switches_every_bundled_scenario() -> None:
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    expected_defaults = {
        "Flagship enterprise compromise": "ci-orchestrator",
        "Cloud privilege escalation": "contractor-account",
        "Branch-office ransomware": "finance-laptop",
        "Malicious open-source dependency": "oss-package",
    }
    app = AppTest.from_file(str(ROOT / "app.py")).run(timeout=30)

    assert app.selectbox(key="local_dataset").value == "Flagship enterprise compromise"
    assert all(
        " · " not in option
        for option in app.selectbox(key="detected_node").options
    )

    for dataset_name, expected_detected in expected_defaults.items():
        app.selectbox(key="local_dataset").select(dataset_name)
        app = app.run(timeout=30)
        assert not app.exception
        assert app.selectbox(key="detected_node").value == expected_detected


def test_dashboard_exposes_guided_response_workflow() -> None:
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(str(ROOT / "app.py")).run(timeout=30)

    posture = app.selectbox(key="response_posture")
    assert posture.value == "Balanced"
    assert posture.options == [
        "Containment first",
        "Balanced",
        "Protect operations",
    ]
    assert [tab.label for tab in app.tabs] == [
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
    olympus_markup = "\n".join(markdown.value for markdown in app.markdown)
    for narrative_label in (
        "Project Olympus",
        "The Realm · Control plane",
        "The Judge · Triage agent",
        "The General · Protection agent",
        "Themis weighs evidence",
        "Athena stages containment",
    ):
        assert narrative_label in olympus_markup
    assert any(
        "Recommended response" in markdown.value for markdown in app.markdown
    )
    assert any(
        "cg-sidebar-brand" in markdown.value for markdown in app.markdown
    )
    assert any(
        "cg-stat-grid" in markdown.value for markdown in app.markdown
    )
    assert any(
        "Decision model documentation" in markdown.value
        for markdown in app.markdown
    )
    assert any(
        "D1 · Block" in markdown.value or "D1 · Quarantine" in markdown.value
        for markdown in app.markdown
    )
    decision_graph_html = app.get("iframe")[0].proto.srcdoc
    assert "D1 \\u00b7" in decision_graph_html or "D1 ·" in decision_graph_html
    assert "Residual route likelihood" in decision_graph_html
    assert "PROTECTED" in decision_graph_html
    assert "containment-boundary-overlay" in decision_graph_html
    assert "CONTAINED SEGMENT" in decision_graph_html
    assert "availability-mesh-overlay" in decision_graph_html
    assert "AVAILABLE MESH" in decision_graph_html
    assert "network-interface-styles" in decision_graph_html
    compact_nodes = json.loads(
        re.search(
            r"nodes = new vis.DataSet\((\[.*?\])\);",
            decision_graph_html,
            re.S,
        ).group(1)
    )
    compact_edges = json.loads(
        re.search(
            r"edges = new vis.DataSet\((\[.*?\])\);",
            decision_graph_html,
            re.S,
        ).group(1)
    )
    mesh_edges = json.loads(
        re.search(
            r"const availableMeshEdges = (\[.*?\]);",
            decision_graph_html,
            re.S,
        ).group(1)
    )
    assert len({node["level"] for node in compact_nodes}) <= 9
    assert sum(bool(edge.get("label")) for edge in compact_edges) <= 4
    assert not any("\nRESIDUAL " in node["label"] for node in compact_nodes)
    assert len(mesh_edges) < len(compact_edges) / 2
    available_mesh_script = decision_graph_html.split(
        '<script id="availability-mesh-overlay">',
        maxsplit=1,
    )[1].split("</script>", maxsplit=1)[0]
    assert '"internet"' not in available_mesh_script
    assert '"package-registry"' not in available_mesh_script
    assert '"partner-network"' not in available_mesh_script
    documentation_sections = {
        "1. Directed graph, importance, and attacker movement",
        "2. Uncertain entry and delayed detection",
        "3. Segmentation, expected loss, and containment choice",
        "Variable reference",
    }
    assert documentation_sections.issubset(
        {expander.label for expander in app.expander}
    )

    containment_boundary = app.toggle(key="show_containment_boundary")
    assert containment_boundary.value is True
    containment_boundary.set_value(False)
    app = app.run(timeout=30)
    assert not app.exception
    assert "containment-boundary-overlay" not in app.get("iframe")[0].proto.srcdoc

    app.toggle(key="show_containment_boundary").set_value(True)
    app = app.run(timeout=30)
    assert not app.exception
    assert "containment-boundary-overlay" in app.get("iframe")[0].proto.srcdoc

    available_mesh = app.toggle(key="show_available_mesh")
    assert available_mesh.value is True
    available_mesh.set_value(False)
    app = app.run(timeout=30)
    assert not app.exception
    graph_without_mesh = app.get("iframe")[0].proto.srcdoc
    assert "availability-mesh-overlay" not in graph_without_mesh
    assert "containment-boundary-overlay" in graph_without_mesh

    app.toggle(key="show_available_mesh").set_value(True)
    app = app.run(timeout=30)
    assert not app.exception
    assert "availability-mesh-overlay" in app.get("iframe")[0].proto.srcdoc

    full_annotations = app.toggle(key="show_full_graph_annotations")
    assert full_annotations.value is False
    full_annotations.set_value(True)
    app = app.run(timeout=30)
    assert not app.exception
    annotated_graph_html = app.get("iframe")[0].proto.srcdoc
    annotated_edges = json.loads(
        re.search(
            r"edges = new vis.DataSet\((\[.*?\])\);",
            annotated_graph_html,
            re.S,
        ).group(1)
    )
    assert sum(bool(edge.get("label")) for edge in annotated_edges) > 50

    app.toggle(key="show_full_graph_annotations").set_value(False)
    app = app.run(timeout=30)
    assert not app.exception

    network_view = app.radio(key="network_view")
    assert network_view.value == "Model decision"
    assert network_view.options == [
        "Model decision",
        "Contained / blocked",
        "Still operational",
        "Residual attack graph",
    ]
    full_counts = visible_network_summary(app)

    network_view.set_value("Contained / blocked")
    app = app.run(timeout=30)
    assert not app.exception
    contained_counts = visible_network_summary(app)
    assert contained_counts["Assets shown"] < full_counts["Assets shown"]
    assert contained_counts["Relationships shown"] < full_counts["Relationships shown"]
    assert contained_counts["Contained assets"] > 0
    assert contained_counts["Available assets"] > 0

    app.radio(key="network_view").set_value("Still operational")
    app = app.run(timeout=30)
    assert not app.exception
    assert app.radio(key="network_view").value == "Still operational"
    operational_relationships = visible_network_summary(app)["Relationships shown"]

    app.radio(key="network_view").set_value("Residual attack graph")
    app = app.run(timeout=30)
    assert not app.exception
    assert app.radio(key="network_view").value == "Residual attack graph"
    residual_relationships = visible_network_summary(app)["Relationships shown"]
    assert residual_relationships <= operational_relationships
    assert any(
        metric.label == "Expected newly reachable assets"
        for metric in app.metric
    )

    posture = app.selectbox(key="response_posture")
    posture.select("Protect operations")
    app = app.run(timeout=30)
    assert not app.exception
    assert app.selectbox(key="response_posture").value == "Protect operations"
