from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any

import pytest

from src import ContainmentGraph
from src import supabase_store as store_module
from src.supabase_store import (
    SupabaseConfigurationError,
    SupabaseGraphStore,
    normalize_supabase_url,
    scenario_ids,
    supabase_credentials,
    supabase_workspace_id,
)


class FakeQuery:
    def __init__(self, client: "FakeClient", table: str):
        self.client = client
        self.table = table
        self.columns = "*"
        self.filters: list[tuple[str, Any]] = []
        self.order_by: str | None = None
        self.bounds = (0, 999)

    def select(self, columns: str) -> "FakeQuery":
        self.columns = columns
        return self

    def eq(self, column: str, value: Any) -> "FakeQuery":
        self.filters.append((column, value))
        return self

    def order(self, column: str) -> "FakeQuery":
        self.order_by = column
        return self

    def range(self, start: int, end: int) -> "FakeQuery":
        self.bounds = (start, end)
        return self

    def execute(self) -> SimpleNamespace:
        rows = [
            dict(row)
            for row in self.client.tables.get(self.table, [])
            if all(row.get(column) == value for column, value in self.filters)
        ]
        if self.order_by:
            rows.sort(key=lambda row: row[self.order_by])
        start, end = self.bounds
        self.client.query_calls.append(
            {
                "table": self.table,
                "columns": self.columns,
                "filters": tuple(self.filters),
                "order": self.order_by,
                "range": self.bounds,
            }
        )
        return SimpleNamespace(data=rows[start : end + 1])


class FakeRpcRequest:
    def __init__(self, call: dict[str, Any]):
        self.call = call

    def execute(self) -> SimpleNamespace:
        self.call["executed"] = True
        return SimpleNamespace(data=None)


class FakeClient:
    def __init__(self, tables: dict[str, list[dict[str, Any]]] | None = None):
        self.tables = tables or {}
        self.query_calls: list[dict[str, Any]] = []
        self.rpc_calls: list[dict[str, Any]] = []
        self.table_calls: list[str] = []

    def table(self, name: str) -> FakeQuery:
        self.table_calls.append(name)
        return FakeQuery(self, name)

    def rpc(self, name: str, parameters: dict[str, Any]) -> FakeRpcRequest:
        call = {
            "name": name,
            "parameters": parameters,
            "executed": False,
        }
        self.rpc_calls.append(call)
        return FakeRpcRequest(call)


@pytest.fixture
def sample_graph() -> ContainmentGraph:
    return ContainmentGraph.from_dict(
        {
            "scenario": {
                "id": "test-scenario",
                "name": "Test scenario",
                "description": "Supabase adapter fixture",
                "default_compromised": "a",
                "source": "test-suite",
            },
            "nodes": [
                {
                    "id": "a",
                    "name": "A",
                    "kind": "device",
                    "business_function": "Test",
                    "business_criticality": 2,
                    "data_sensitivity": 3,
                    "availability_requirement": 4,
                    "irreplaceability": 2,
                    "privilege_level": 3,
                    "vulnerability_score": 6.5,
                    "exposure": 2,
                    "quarantine_cost": 2.75,
                    "metadata": {"owner": "blue-team"},
                },
                {
                    "id": "b",
                    "name": "B",
                    "kind": "database",
                    "business_function": "Test",
                    "business_criticality": 5,
                    "data_sensitivity": 5,
                    "availability_requirement": 5,
                    "irreplaceability": 5,
                    "privilege_level": 4,
                    "crown_jewel": True,
                },
            ],
            "edges": [
                {
                    "source": "a",
                    "target": "b",
                    "relationship": "can_connect_to",
                    "attack_probability": 0.73,
                    "blockable": True,
                    "disruption_cost": 1.5,
                    "protocol": "TLS",
                    "description": "Fixture attack edge",
                },
                {
                    "source": "a",
                    "target": "b",
                    "relationship": "depends_on",
                    "attack_probability": 0,
                    "blockable": False,
                    "disruption_cost": 4,
                    "protocol": "logical",
                    "description": "Parallel operational edge",
                },
            ],
        }
    )


def test_credentials_and_workspace_configuration_are_trimmed_and_required(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: dict[str, str] = {}
    fake_client = FakeClient()

    def create_client(url: str, key: str) -> FakeClient:
        created.update(url=url, key=key)
        return fake_client

    monkeypatch.setitem(
        sys.modules,
        "supabase",
        SimpleNamespace(create_client=create_client),
    )
    values = {
        "SUPABASE_URL": " https://example.supabase.co/rest/v1/ ",
        "SUPABASE_SECRET_KEY": " sb_secret_current ",
        "SUPABASE_SERVICE_ROLE_KEY": "legacy-ignored",
        "SUPABASE_WORKSPACE_ID": " workspace-a ",
    }

    assert supabase_credentials(values) == (
        "https://example.supabase.co",
        "sb_secret_current",
    )
    assert supabase_workspace_id(values) == "workspace-a"
    store = SupabaseGraphStore.from_environment(values)
    assert created == {
        "url": "https://example.supabase.co",
        "key": "sb_secret_current",
    }
    assert store.client is fake_client
    assert store.workspace_id == "workspace-a"

    with pytest.raises(SupabaseConfigurationError, match="SUPABASE_URL"):
        supabase_credentials({"SUPABASE_WORKSPACE_ID": "workspace-a"})
    with pytest.raises(SupabaseConfigurationError, match="SUPABASE_WORKSPACE_ID"):
        supabase_workspace_id({"SUPABASE_URL": "url", "SUPABASE_SECRET_KEY": "key"})
    with pytest.raises(SupabaseConfigurationError, match="must not be empty"):
        SupabaseGraphStore("url", "key", "   ", client=fake_client)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("https://db.example.supabase.co", "database host"),
        ("https://example.supabase.co/auth/v1", "without an API path"),
        ("example.supabase.co", "project URL"),
    ],
)
def test_supabase_url_rejects_non_project_origins(
    value: str,
    message: str,
) -> None:
    with pytest.raises(SupabaseConfigurationError, match=message):
        normalize_supabase_url(value)


def test_asset_and_relationship_rows_round_trip_model_fields(
    sample_graph: ContainmentGraph,
) -> None:
    node = sample_graph.assets["a"]
    edge = sample_graph.relationships[0]

    node_row = SupabaseGraphStore._asset_row(
        "test-scenario",
        node,
        "workspace-a",
    )
    edge_row = SupabaseGraphStore._relationship_row(
        "test-scenario",
        edge,
        "workspace-a",
        edge_index=7,
    )

    assert node_row["workspace_id"] == "workspace-a"
    assert node_row["quarantine_cost"] == 2.75
    assert "quarantine_cost" not in node_row["attributes"]
    assert SupabaseGraphStore._asset_from_row(node_row) == node

    assert edge_row["workspace_id"] == "workspace-a"
    assert edge_row["success_probability"] == pytest.approx(0.73)
    assert "attack_probability" not in edge_row
    assert edge_row["edge_key"].startswith("000007|")
    edge_row["attributes"].update(
        {
            "edge_key": edge_row["edge_key"],
            "workspace_id": "workspace-a",
            "scenario_id": "test-scenario",
        }
    )
    assert SupabaseGraphStore._relationship_from_row(edge_row) == edge


def test_replace_graph_uses_one_atomic_rpc_call(
    sample_graph: ContainmentGraph,
) -> None:
    client = FakeClient()
    store = SupabaseGraphStore(
        "https://example.supabase.co",
        "secret",
        "workspace-a",
        client=client,
    )

    result = store.replace_graph(sample_graph)

    assert result == {
        "scenario_id": "test-scenario",
        "assets": 2,
        "relationships": 2,
    }
    assert client.table_calls == []
    assert len(client.rpc_calls) == 1
    call = client.rpc_calls[0]
    assert call["name"] == "replace_graph_scenario"
    assert call["executed"] is True
    parameters = call["parameters"]
    assert parameters["p_workspace_id"] == "workspace-a"
    assert parameters["p_scenario"]["workspace_id"] == "workspace-a"
    assert all(
        row["workspace_id"] == "workspace-a" for row in parameters["p_assets"]
    )
    assert all(
        row["workspace_id"] == "workspace-a"
        for row in parameters["p_relationships"]
    )
    assert {
        row["success_probability"] for row in parameters["p_relationships"]
    } == {0, 0.73}
    edge_keys = [row["edge_key"] for row in parameters["p_relationships"]]
    assert len(edge_keys) == len(set(edge_keys))


def test_replace_graph_can_enforce_optimistic_revision(
    sample_graph: ContainmentGraph,
) -> None:
    client = FakeClient()
    store = SupabaseGraphStore("url", "key", "workspace-a", client=client)

    store.replace_graph(sample_graph, expected_revision=3)

    assert client.rpc_calls[0]["parameters"]["p_expected_revision"] == 3
    with pytest.raises(ValueError, match="non-negative"):
        store.replace_graph(sample_graph, expected_revision=-1)
    assert len(client.rpc_calls) == 1


def test_list_scenarios_filters_workspace_and_reads_every_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(store_module, "PAGE_SIZE", 2)
    client = FakeClient(
        {
            "scenarios": [
                {"workspace_id": "workspace-a", "id": "c", "name": "Charlie"},
                {"workspace_id": "workspace-b", "id": "x", "name": "Excluded"},
                {"workspace_id": "workspace-a", "id": "a", "name": "Alpha"},
                {"workspace_id": "workspace-a", "id": "b", "name": "Bravo"},
            ]
        }
    )
    store = SupabaseGraphStore("url", "key", "workspace-a", client=client)

    rows = store.list_scenarios()

    assert [row["id"] for row in rows] == ["a", "b", "c"]
    assert scenario_ids(rows) == {"a", "b", "c"}
    assert [call["range"] for call in client.query_calls] == [
        (0, 1),
        (2, 3),
    ]
    assert all(
        call["filters"] == (("workspace_id", "workspace-a"),)
        for call in client.query_calls
    )


def test_load_graph_scopes_every_table_to_workspace_and_scenario(
    sample_graph: ContainmentGraph,
) -> None:
    workspace_a = "workspace-a"
    workspace_b = "workspace-b"
    scenario_id = sample_graph.metadata["id"]
    scenario_a = SupabaseGraphStore._scenario_row(sample_graph, workspace_a)
    asset_rows_a = [
        SupabaseGraphStore._asset_row(scenario_id, node, workspace_a)
        for node in sample_graph.assets.values()
    ]
    relationship_rows_a = [
        SupabaseGraphStore._relationship_row(
            scenario_id,
            edge,
            workspace_a,
            edge_index=index,
        )
        for index, edge in enumerate(sample_graph.relationships)
    ]

    scenario_b = dict(scenario_a, workspace_id=workspace_b, name="Wrong workspace")
    asset_rows_b = [dict(row, workspace_id=workspace_b) for row in asset_rows_a]
    asset_rows_b[0] = dict(asset_rows_b[0], name="Leaked asset")
    relationship_rows_b = [
        dict(row, workspace_id=workspace_b) for row in relationship_rows_a
    ]
    client = FakeClient(
        {
            "scenarios": [scenario_b, scenario_a],
            "assets": [*asset_rows_b, *asset_rows_a],
            "relationships": [*relationship_rows_b, *relationship_rows_a],
        }
    )
    store = SupabaseGraphStore("url", "key", workspace_a, client=client)

    restored = store.load_graph(scenario_id)

    assert restored.metadata == sample_graph.metadata
    assert restored.assets == sample_graph.assets
    assert restored.relationships == sample_graph.relationships
    assert {call["table"] for call in client.query_calls} == {
        "scenarios",
        "assets",
        "relationships",
    }
    for call in client.query_calls:
        assert ("workspace_id", workspace_a) in call["filters"]
        scenario_filter = (
            ("id", scenario_id)
            if call["table"] == "scenarios"
            else ("scenario_id", scenario_id)
        )
        assert scenario_filter in call["filters"]


def test_scenario_ids_reject_empty_or_duplicate_values() -> None:
    with pytest.raises(ValueError, match="non-empty and unique"):
        scenario_ids([{"id": "same"}, {"id": "same"}])
    with pytest.raises(ValueError, match="non-empty and unique"):
        scenario_ids([{"id": ""}])
