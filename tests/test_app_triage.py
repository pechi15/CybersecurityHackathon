from pathlib import Path

from streamlit.testing.v1 import AppTest


ROOT = Path(__file__).parents[1]


def test_public_streamlit_enforces_secure_triage_workflow_without_privileged_controls() -> None:
    app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
    assert not app.exception
    tab_labels = [tab.label for tab in app.tabs]
    assert "Post-containment triage" in tab_labels
    assert "Supabase" in tab_labels
    assert "Decision model" in tab_labels

    next(
        button for button in app.button if button.label == "4. Assess and propose"
    ).click().run()
    assert not app.exception

    phase = next(metric for metric in app.metric if metric.label == "Phase")
    assert phase.value == "Awaiting Approval"
    evidence = next(metric for metric in app.metric if metric.label == "Evidence preserved")
    assert evidence.value == "No"
    containment = next(metric for metric in app.metric if metric.label == "Containment verified")
    assert containment.value == "No"
    assert any("deploy_internal_canary" in expander.label for expander in app.expander)
    labels = [button.label for button in app.button]
    assert "Approve simulation" not in labels
    assert "Execute simulation" not in labels
    assert "Verify simulated action" not in labels
    assert "Resolve simulated incident" not in labels
    assert "Replace this scenario in Supabase" not in labels
    assert "Store redacted triage case" not in labels
