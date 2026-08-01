from pathlib import Path

from streamlit.testing.v1 import AppTest


ROOT = Path(__file__).parents[1]


def test_public_streamlit_assesses_before_containment_without_privileged_controls() -> None:
    app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
    assert not app.exception
    assert "Post-containment triage" in [tab.label for tab in app.tabs]

    for label in ("2. Ingest replay signals", "3. Assess and propose"):
        next(button for button in app.button if button.label == label).click().run()
        assert not app.exception

    phase = next(metric for metric in app.metric if metric.label == "Phase")
    assert phase.value == "Awaiting Approval"
    evidence = next(metric for metric in app.metric if metric.label == "Evidence preserved")
    assert evidence.value == "No"
    assert any("deploy_internal_canary" in expander.label for expander in app.expander)
    labels = [button.label for button in app.button]
    assert "Approve simulation" not in labels
    assert "Execute simulation" not in labels
