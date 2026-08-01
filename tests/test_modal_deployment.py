from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).parents[1]


def _source(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_streamlit_modal_wrapper_is_private_and_shell_free() -> None:
    source = _source("modal_app.py")
    tree = ast.parse(source)
    assert "requires_proxy_auth=True" in source
    assert "--server.enableXsrfProtection=true" in source
    assert '.add_local_python_source("src", "graph_agent")' in source
    assert "triage-supabase-dashboard" in source
    assert "triage-supabase-worker" not in source

    popen_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "Popen"
    ]
    assert len(popen_calls) == 1
    assert isinstance(popen_calls[0].args[0], ast.List)
    assert all(keyword.arg != "shell" for keyword in popen_calls[0].keywords)


def test_modal_worker_uses_separate_secret_and_closed_worker_module() -> None:
    deployment = _source("modal_worker.py")
    worker = _source("src/triage_worker.py")
    assert "triage-supabase-worker" in deployment
    assert "triage-supabase-dashboard" not in deployment
    assert 'modal.Cron("* * * * *")' in deployment
    assert "SUPPORTED_JOB_TYPES" in worker
    assert "importlib" not in worker
    assert "eval(" not in worker
    assert "exec(" not in worker

    tree = ast.parse(deployment)
    imported_modules = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    imported_modules |= {
        node.module or ""
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    }
    assert not any(name.startswith("azure") for name in imported_modules)
