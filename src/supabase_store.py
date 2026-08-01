"""Scenario-aware persistence using the official Supabase Python client."""

from __future__ import annotations

import os
from dataclasses import asdict
from typing import Any, Mapping

from .graph_engine import ContainmentGraph
from .models import AssetNode, Relationship


class SupabaseConfigurationError(RuntimeError):
    """Raised when the optional Supabase integration is not configured."""


def supabase_credentials(
    values: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    source = values if values is not None else os.environ
    url = source.get("SUPABASE_URL", "").strip()
    key = (
        source.get("SUPABASE_SECRET_KEY", "").strip()
        or source.get("SUPABASE_KEY", "").strip()
        or source.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    )
    if not url or not key:
        raise SupabaseConfigurationError(
            "Set SUPABASE_URL and SUPABASE_SECRET_KEY (or legacy SUPABASE_SERVICE_ROLE_KEY)."
        )
    return url, key


class SupabaseGraphStore:
    """Load and replace complete graph scenarios in Supabase."""

    def __init__(self, url: str, key: str, client: Any | None = None):
        if client is None:
            try:
                from supabase import create_client
            except ImportError as exc:  # pragma: no cover - depends on optional install
                raise SupabaseConfigurationError(
                    "Install the Supabase integration with `pip install -r requirements.txt`."
                ) from exc
            client = create_client(url, key)
        self.client = client

    @classmethod
    def from_environment(
        cls, values: Mapping[str, str] | None = None
    ) -> "SupabaseGraphStore":
        return cls(*supabase_credentials(values))

    def list_scenarios(self) -> list[dict[str, Any]]:
        response = (
            self.client.table("scenarios")
            .select("id,name,description,source,updated_at")
            .order("name")
            .execute()
        )
        return list(response.data or [])

    def replace_graph(self, graph: ContainmentGraph) -> dict[str, int | str]:
        """Replace one explicitly identified scenario.

        This intentionally deletes only rows scoped to the scenario ID before
        inserting the current snapshot. It does not touch other scenarios.
        """
        scenario_id = str(graph.metadata.get("id", "")).strip()
        if not scenario_id:
            raise ValueError("Graph metadata requires a non-empty scenario id")

        scenario_row = self._scenario_row(graph)
        asset_rows = [self._asset_row(scenario_id, node) for node in graph.assets.values()]
        relationship_rows = [
            self._relationship_row(scenario_id, edge) for edge in graph.relationships
        ]

        self.client.table("scenarios").upsert(
            scenario_row, on_conflict="id"
        ).execute()
        self.client.table("relationships").delete().eq(
            "scenario_id", scenario_id
        ).execute()
        self.client.table("assets").delete().eq("scenario_id", scenario_id).execute()
        if asset_rows:
            self.client.table("assets").insert(asset_rows).execute()
        if relationship_rows:
            self.client.table("relationships").insert(relationship_rows).execute()
        return {
            "scenario_id": scenario_id,
            "assets": len(asset_rows),
            "relationships": len(relationship_rows),
        }

    def load_graph(self, scenario_id: str) -> ContainmentGraph:
        scenario_rows = (
            self.client.table("scenarios")
            .select("*")
            .eq("id", scenario_id)
            .limit(1)
            .execute()
            .data
            or []
        )
        if not scenario_rows:
            raise KeyError(f"Unknown Supabase scenario: {scenario_id}")
        asset_rows = (
            self.client.table("assets")
            .select("*")
            .eq("scenario_id", scenario_id)
            .execute()
            .data
            or []
        )
        relationship_rows = (
            self.client.table("relationships")
            .select("*")
            .eq("scenario_id", scenario_id)
            .execute()
            .data
            or []
        )

        scenario = scenario_rows[0]
        metadata = dict(scenario.get("metadata") or {})
        metadata.update(
            {
                "id": scenario["id"],
                "name": scenario["name"],
                "description": scenario.get("description", ""),
                "source": scenario.get("source", "supabase"),
            }
        )
        return ContainmentGraph(
            (self._asset_from_row(row) for row in asset_rows),
            (self._relationship_from_row(row) for row in relationship_rows),
            metadata=metadata,
        )

    @staticmethod
    def _scenario_row(graph: ContainmentGraph) -> dict[str, Any]:
        metadata = dict(graph.metadata)
        return {
            "id": metadata["id"],
            "name": metadata.get("name", metadata["id"]),
            "description": metadata.get("description", ""),
            "source": metadata.get("source", "local-dataset"),
            "metadata": metadata,
        }

    @staticmethod
    def _asset_row(scenario_id: str, node: AssetNode) -> dict[str, Any]:
        value = asdict(node)
        attributes = {
            key: value.pop(key)
            for key in list(value)
            if key not in {"id", "name", "kind", "business_function", "provider"}
        }
        return {
            "scenario_id": scenario_id,
            **value,
            "attributes": attributes,
        }

    @staticmethod
    def _relationship_row(
        scenario_id: str, edge: Relationship
    ) -> dict[str, Any]:
        value = asdict(edge)
        return {
            "scenario_id": scenario_id,
            "source_id": value.pop("source"),
            "target_id": value.pop("target"),
            "relationship": value.pop("relationship"),
            "protocol": value.pop("protocol"),
            "attack_probability": value.pop("attack_probability"),
            "blockable": value.pop("blockable"),
            "disruption_cost": value.pop("disruption_cost"),
            "attributes": value,
        }

    @staticmethod
    def _asset_from_row(row: Mapping[str, Any]) -> AssetNode:
        attributes = dict(row.get("attributes") or {})
        return AssetNode.from_dict(
            {
                "id": row["id"],
                "name": row["name"],
                "kind": row["kind"],
                "business_function": row["business_function"],
                "provider": row.get("provider", "on-prem"),
                **attributes,
            }
        )

    @staticmethod
    def _relationship_from_row(row: Mapping[str, Any]) -> Relationship:
        attributes = dict(row.get("attributes") or {})
        return Relationship.from_dict(
            {
                "source": row["source_id"],
                "target": row["target_id"],
                "relationship": row["relationship"],
                "protocol": row.get("protocol", "logical"),
                "attack_probability": row.get("attack_probability", 0),
                "blockable": row.get("blockable", True),
                "disruption_cost": row.get("disruption_cost", 1),
                **attributes,
            }
        )
