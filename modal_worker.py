"""Modal schedule for the trusted Supabase triage analysis queue.

Create a Modal secret named ``triage-supabase-worker`` containing
``SUPABASE_URL`` and ``SUPABASE_WORKER_KEY``. The key can call only the queue
RPC contract; this deployment contains no cloud-response credentials.
"""

from __future__ import annotations

import os

import modal


app = modal.App("post-containment-triage-worker", include_source=False)
worker_image = (
    modal.Image.debian_slim(python_version="3.12")
    .uv_pip_install("networkx>=3.2.1,<4", "supabase>=2,<3")
    .add_local_python_source("src")
)
worker_secret = modal.Secret.from_name(
    "triage-supabase-worker",
    required_keys=["SUPABASE_URL", "SUPABASE_WORKER_KEY"],
)


@app.function(
    image=worker_image,
    secrets=[worker_secret],
    schedule=modal.Cron("* * * * *"),
    timeout=50,
    max_containers=1,
    restrict_modal_access=True,
)
def drain_triage_queue() -> dict[str, int]:
    """Drain one bounded batch; PGMQ visibility handles retry scheduling."""
    from src.triage_worker import SupabaseTriageQueue, run_worker_once

    worker_id = f"modal:{os.environ.get('MODAL_TASK_ID', 'scheduled-worker')}"
    queue = SupabaseTriageQueue.from_environment(worker_id)
    outcomes = run_worker_once(
        queue,
        batch_size=8,
        visibility_timeout_seconds=45,
    )
    return {
        "claimed": len(outcomes),
        "completed": sum(item.status == "completed" for item in outcomes),
        "failed": sum(item.status == "failed" for item in outcomes),
    }
