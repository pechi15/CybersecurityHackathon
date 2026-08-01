from pathlib import Path

import pytest


ROOT = Path(__file__).parents[1]


def test_streamlit_dashboard_smoke() -> None:
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(str(ROOT / "app.py")).run(timeout=30)
    assert not app.exception


def test_dashboard_switches_every_bundled_scenario() -> None:
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    expected_defaults = {
        "Cross-cloud developer compromise": "dev-workstation",
        "Cloud privilege escalation": "contractor-account",
        "Branch-office ransomware": "finance-laptop",
        "Malicious open-source dependency": "oss-package",
    }
    app = AppTest.from_file(str(ROOT / "app.py")).run(timeout=30)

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
        "Network",
        "Response plan",
        "Attacker belief",
        "Attack paths",
        "Assets",
        "Scenario",
        "Post-containment triage",
        "Supabase",
        "Decision model",
    ]
    assert any(
        "Recommended response" in markdown.value for markdown in app.markdown
    )
    assert any(
        "Decision model documentation" in markdown.value
        for markdown in app.markdown
    )
    documentation_sections = {
        "1. Directed graph, importance, and attacker movement",
        "2. Uncertain entry and delayed detection",
        "3. Segmentation, expected loss, and containment choice",
        "Variable reference",
    }
    assert documentation_sections.issubset(
        {expander.label for expander in app.expander}
    )

    posture.select("Protect operations")
    app = app.run(timeout=30)
    assert not app.exception
    assert app.selectbox(key="response_posture").value == "Protect operations"
