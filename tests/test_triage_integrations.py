from __future__ import annotations

from pathlib import Path

import pytest

from src import ContainmentGraph
from src.triage import (
    InMemoryCaseStore,
    ProposalStatus,
    TriageAgent,
    TriagePolicy,
    TriageSafetyError,
    incident_from_graph,
)
from src.triage_integrations import (
    AzureManagedIdentityExecutor,
    AzureDefenderSignalSource,
    FixtureSignalSource,
)
from src.triage_store import SupabaseTriageStore


ROOT = Path(__file__).parents[1]


class RecordingQuery:
    def __init__(self, client: "RecordingClient", table: str):
        self.client = client
        self.table = table

    def upsert(self, payload, **kwargs):
        self.client.calls.append((self.table, payload, kwargs))
        return self

    def execute(self):
        return type("Response", (), {"data": []})()


class RecordingClient:
    def __init__(self):
        self.calls = []

    def table(self, name: str) -> RecordingQuery:
        return RecordingQuery(self, name)


def ready_replay(path: Path):
    graph = ContainmentGraph.from_json(path)
    incident = incident_from_graph(graph)
    store = InMemoryCaseStore()
    store.add(incident)
    agent = TriageAgent(store)
    agent.preserve_evidence(incident.id, "fixture://evidence/replay", "a" * 64)
    agent.verify_containment(incident.id, verified=True)
    events = graph.metadata["triage"]["observations"]
    agent.ingest(incident.id, FixtureSignalSource(incident.id, events).fetch())
    agent.assess(incident.id)
    agent.propose(incident.id, TriagePolicy(max_actions=8))
    return graph, incident, agent


def test_all_enriched_scenarios_surface_ground_truth_without_forced_certainty() -> None:
    for path in sorted((ROOT / "data" / "scenarios").glob("*.json")):
        graph = ContainmentGraph.from_json(path)
        if "triage" not in graph.metadata:
            continue
        graph, incident, _agent = ready_replay(path)
        beliefs = {
            item.item_id: item.learned_probability
            for item in incident.latest_assessment.beliefs
        }
        ground_truth = graph.metadata["triage"]["ground_truth"]["learned_items"]
        other_probabilities = [
            probability
            for item_id, probability in beliefs.items()
            if item_id not in ground_truth
        ]
        # Calibrated evidence fusion should rank every planted learned item above
        # all non-ground-truth items without manufacturing >= 0.8 certainty.
        assert min(beliefs[item_id] for item_id in ground_truth) >= 0.5, path.name
        assert min(beliefs[item_id] for item_id in ground_truth) > max(
            other_probabilities,
            default=0.0,
        ), path.name
        if graph.metadata["triage"].get("integrity_findings"):
            assert incident.integrity_findings
        assert incident.proposals


def test_supabase_store_writes_only_redacted_control_plane_rows() -> None:
    _graph, incident, _agent = ready_replay(
        ROOT / "data" / "scenarios" / "supply_chain_compromise.json"
    )
    client = RecordingClient()
    workspace_id = "00000000-0000-0000-0000-000000000001"
    result = SupabaseTriageStore(client, workspace_id).save_case(incident)
    assert result["workspace_id"] == workspace_id
    assert result["observations"] == 3
    tables = {table for table, _payload, _kwargs in client.calls}
    assert {
        "triage_cases",
        "triage_observations",
        "triage_knowledge_items",
        "triage_belief_snapshots",
        "triage_action_proposals",
        "triage_action_events",
    } <= tables
    for _table, payload, _kwargs in client.calls:
        rows = payload if isinstance(payload, list) else [payload]
        assert all(row["workspace_id"] == workspace_id for row in rows)
    serialized = repr(client.calls).lower()
    assert "access_token" not in serialized
    assert "password" not in serialized


def test_optional_azure_executor_is_disabled_and_allowlisted_by_default() -> None:
    _graph, incident, _agent = ready_replay(
        ROOT / "data" / "scenarios" / "ransomware_branch_office.json"
    )
    # Azure is not part of the active deployment. Exercise its optional adapter
    # with a synthetic allowlisted action instead of constraining triage ranking.
    proposal = next(item for item in incident.proposals.values() if item.reversible)
    approved = proposal.__class__(
        **{
            **proposal.__dict__,
            "action_type": "revoke_session",
            "status": ProposalStatus.APPROVED,
            "approved_by": "analyst@example.com",
        }
    )
    calls = []
    executor = AzureManagedIdentityExecutor(
        preview_action=lambda payload: {
            "allowed": True,
            "summary": "Azure what-if passed",
            "affected_entities": [payload["target"]],
        },
        submit_action=lambda payload: calls.append(payload) or {"execution_id": "az-1", "success": True},
        verify_action=lambda _execution_id: {"success": True},
    )
    assert executor.dry_run(approved).allowed
    with pytest.raises(TriageSafetyError, match="disabled"):
        executor.execute(approved)
    assert calls == []


def test_vendor_source_requires_hash_instead_of_storing_raw_event() -> None:
    source = AzureDefenderSignalSource(
        "inc-1",
        lambda: [
            {
                "id": "vendor-1",
                "observed_at": "2026-08-01T10:00:00Z",
                "event_type": "session_use",
                "entity_ids": ["workstation"],
                "confidence": 0.8,
                "severity": 3,
                "evidence_uri": "azure://evidence/vendor-1",
            }
        ],
    )
    with pytest.raises(ValueError, match="payload SHA-256"):
        source.fetch()


def test_supabase_schema_contains_rls_queue_and_append_only_audit() -> None:
    schema = (ROOT / "supabase" / "schema.sql").read_text(encoding="utf-8").lower()
    for table in (
        "triage_cases",
        "triage_observations",
        "triage_knowledge_items",
        "triage_belief_snapshots",
        "triage_action_proposals",
        "triage_action_events",
    ):
        assert f"create table if not exists public.{table}" in schema
        assert f"alter table public.{table} enable row level security" in schema
    assert "triage_action_events is append-only" in schema
    assert "pgmq.create('triage_jobs')" in schema
