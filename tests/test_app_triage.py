from pathlib import Path

from streamlit.testing.v1 import AppTest


ROOT = Path(__file__).parents[1]


def test_streamlit_triage_workflow_reaches_approval_without_exceptions() -> None:
    app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()
    assert not app.exception
    assert "Themis · Triage" in [tab.label for tab in app.tabs]
    assert any(
        "Themis · Current verdict" in markdown.value
        and "Athena · Protection handoff" in markdown.value
        for markdown in app.markdown
    )

    for label in ("1. Preserve evidence", "2. Verify containment", "4. Assess and propose"):
        next(button for button in app.button if button.label == label).click().run()
        assert not app.exception

    phase = next(metric for metric in app.metric if metric.label == "Phase")
    assert phase.value == "Awaiting Approval"
    assert any("deploy_internal_canary" in expander.label for expander in app.expander)
    assert any(
        "Athena · Ranked protection orders" in markdown.value
        for markdown in app.markdown
    )
