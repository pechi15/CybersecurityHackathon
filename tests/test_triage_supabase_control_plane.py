from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.triage_store import SupabaseTriageStore


ROOT = Path(__file__).parents[1]
SCHEMA = (ROOT / "supabase" / "schema.sql").read_text(encoding="utf-8").lower()
WORKSPACE_ID = "00000000-0000-0000-0000-000000000001"


class RpcRequest:
    def __init__(self, call: dict[str, object]):
        self.call = call

    def execute(self) -> SimpleNamespace:
        self.call["executed"] = True
        return SimpleNamespace(data=17)


class RpcClient:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def rpc(self, name: str, params: dict[str, object]) -> RpcRequest:
        call: dict[str, object] = {"name": name, "params": params}
        self.calls.append(call)
        return RpcRequest(call)


def test_triage_schema_does_not_redeclare_main_control_plane_tables() -> None:
    assert SCHEMA.count("create table if not exists public.incidents (") == 1
    assert SCHEMA.count("create table if not exists public.observations (") == 1
    assert SCHEMA.count("create table if not exists public.belief_snapshots (") == 1
    assert "primary key (scenario_id, id)" not in SCHEMA
    for name in (
        "triage_cases",
        "triage_observations",
        "triage_knowledge_items",
        "triage_belief_snapshots",
        "triage_action_proposals",
        "triage_action_events",
    ):
        assert f"create table if not exists public.{name} (" in SCHEMA
        assert f"alter table public.{name} enable row level security" in SCHEMA


def test_analyst_and_approver_capabilities_are_separate() -> None:
    assert "('owner', 'analyst', 'approver', 'viewer')" in SCHEMA
    assert "in ('owner', 'analyst')" in SCHEMA
    assert "in ('owner', 'approver')" in SCHEMA
    assert "create or replace function public.approve_triage_proposal" in SCHEMA
    assert "proposal.created_by <> auth.uid()" in SCHEMA
    assert "approval_authenticated = true" in SCHEMA
    assert (
        "grant execute on function public.approve_triage_proposal(uuid, text, text)\n"
        "to authenticated;"
    ) in SCHEMA
    assert (
        "grant execute on function public.approve_triage_proposal(uuid, text, text)\n"
        "to service_role;"
    ) not in SCHEMA


def test_queue_rpc_surface_is_analysis_only_and_service_role_only() -> None:
    for signature in (
        "public.enqueue_triage_job(",
        "public.claim_triage_jobs(",
        "public.complete_triage_job(",
        "public.fail_triage_job(",
    ):
        assert f"create or replace function {signature}" in SCHEMA
    assert SCHEMA.count("coalesce(auth.role(), '') <> 'service_role'") >= 4
    assert "grant execute on function public.claim_triage_jobs" in SCHEMA
    assert "grant execute on function public.complete_triage_job" in SCHEMA
    assert "grant execute on function public.fail_triage_job" in SCHEMA
    assert "to service_role;" in SCHEMA
    assert "execute immediate" not in SCHEMA


def test_store_enqueues_canonical_redacted_payload() -> None:
    client = RpcClient()
    store = SupabaseTriageStore(client, WORKSPACE_ID)
    payload = {"seed": 7, "entities": ["api", "database"]}

    assert store.enqueue_analysis_job(
        "incident-1",
        "graph_rollout",
        payload,
        "incident-1:graph-rollout:v1",
    ) == 17

    call = client.calls[0]
    assert call["name"] == "enqueue_triage_job"
    params = call["params"]
    assert isinstance(params, dict)
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    assert params == {
        "p_workspace_id": WORKSPACE_ID,
        "p_incident_id": "incident-1",
        "p_job_type": "graph_rollout",
        "p_payload": payload,
        "p_payload_sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
        "p_idempotency_key": "incident-1:graph-rollout:v1",
    }
    assert call["executed"] is True


def test_store_rejects_nested_secret_material_before_rpc() -> None:
    client = RpcClient()
    store = SupabaseTriageStore(client, WORKSPACE_ID)
    with pytest.raises(ValueError, match="prohibited field"):
        store.enqueue_analysis_job(
            "incident-1",
            "integrity_check",
            {"artifact": {"access_token": "do-not-store"}},
            "incident-1:integrity:v1",
        )
    assert client.calls == []


def test_store_requires_workspace_scope() -> None:
    with pytest.raises(ValueError, match="workspace_id"):
        SupabaseTriageStore(RpcClient(), " ")
