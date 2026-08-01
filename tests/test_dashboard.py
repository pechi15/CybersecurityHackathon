from pathlib import Path

import pytest


ROOT = Path(__file__).parents[1]


def test_streamlit_dashboard_smoke() -> None:
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(str(ROOT / "app.py")).run(timeout=30)
    assert not app.exception
