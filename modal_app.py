"""Protected Modal deployment wrapper for the Streamlit dashboard.

The default deployment uses local fixtures and requires Modal proxy
authentication. To enable the optional Supabase workspace, set
``TRIAGE_MODAL_UI_WITH_SUPABASE=1`` while deploying and create a separate
Modal secret named ``triage-supabase-dashboard``. The current dashboard has
trusted control-plane write controls, so enable this mode only for operators
allowed through Modal proxy authentication. Never reuse the queue worker key.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import modal


PROJECT_ROOT = Path(__file__).resolve().parent
DASHBOARD_LOCAL_PATH = PROJECT_ROOT / "app.py"
DASHBOARD_REMOTE_PATH = "/root/app.py"

if not DASHBOARD_LOCAL_PATH.exists():
    raise RuntimeError("app.py must be next to modal_app.py")

dashboard_image = (
    modal.Image.debian_slim(python_version="3.12")
    .uv_pip_install(
        "networkx>=3.2.1,<4",
        "pyvis>=0.3.2,<1",
        "streamlit>=1.50,<2",
        "supabase>=2,<3",
    )
    .add_local_python_source("src", "graph_agent")
    .add_local_dir(PROJECT_ROOT / "data", remote_path="/root/data")
    .add_local_file(DASHBOARD_LOCAL_PATH, DASHBOARD_REMOTE_PATH)
)

dashboard_secrets: list[modal.Secret] = []
if os.environ.get("TRIAGE_MODAL_UI_WITH_SUPABASE") == "1":
    dashboard_secrets.append(
        modal.Secret.from_name(
            "triage-supabase-dashboard",
            required_keys=[
                "SUPABASE_URL",
                "SUPABASE_SECRET_KEY",
                "SUPABASE_WORKSPACE_ID",
            ],
        )
    )

app = modal.App("post-containment-triage-dashboard", include_source=False)


@app.function(
    image=dashboard_image,
    secrets=dashboard_secrets,
    timeout=900,
    memory=1024,
    max_containers=2,
    scaledown_window=300,
)
@modal.concurrent(max_inputs=20)
@modal.web_server(8000, startup_timeout=120, requires_proxy_auth=True)
def triage_dashboard() -> None:
    """Start Streamlit without a shell inside Modal's authenticated proxy."""
    environment = os.environ.copy()
    environment["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] = "false"
    subprocess.Popen(
        [
            "streamlit",
            "run",
            DASHBOARD_REMOTE_PATH,
            "--server.address=0.0.0.0",
            "--server.port=8000",
            "--server.headless=true",
            "--server.fileWatcherType=none",
            "--server.enableCORS=false",
            "--server.enableXsrfProtection=true",
        ],
        cwd="/root",
        env=environment,
        start_new_session=True,
    )
