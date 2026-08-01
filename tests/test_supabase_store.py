import pytest

from src import ContainmentGraph
from src.supabase_store import (
    SupabaseConfigurationError,
    SupabaseGraphStore,
    supabase_credentials,
)


def test_credentials_accept_current_secret_key() -> None:
    assert supabase_credentials(
        {
            "SUPABASE_URL": "https://example.supabase.co",
            "SUPABASE_SECRET_KEY": "sb_secret_example",
        }
    ) == ("https://example.supabase.co", "sb_secret_example")


def test_credentials_reject_missing_secret() -> None:
    with pytest.raises(SupabaseConfigurationError):
        supabase_credentials({"SUPABASE_URL": "https://example.supabase.co"})


def test_supabase_rows_round_trip(sample_graph: ContainmentGraph) -> None:
    scenario_id = sample_graph.metadata["id"]
    node = next(iter(sample_graph.assets.values()))
    edge = sample_graph.relationships[0]

    node_row = SupabaseGraphStore._asset_row(scenario_id, node)
    edge_row = SupabaseGraphStore._relationship_row(scenario_id, edge)

    assert SupabaseGraphStore._asset_from_row(node_row) == node
    assert SupabaseGraphStore._relationship_from_row(edge_row) == edge


@pytest.fixture
def sample_graph() -> ContainmentGraph:
    return ContainmentGraph.from_dict(
        {
            "scenario": {"id": "test", "name": "Test", "default_compromised": "a"},
            "nodes": [
                {
                    "id": "a",
                    "name": "A",
                    "kind": "device",
                    "business_function": "Test",
                    "business_criticality": 1,
                    "data_sensitivity": 1,
                    "availability_requirement": 1,
                    "irreplaceability": 1,
                    "privilege_level": 1,
                    "metadata": {"owner": "security"},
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
                    "attack_probability": 0.5,
                    "description": "test edge",
                }
            ],
        }
    )
