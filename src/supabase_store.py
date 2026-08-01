"""Workspace-scoped, scenario-aware Supabase persistence.

The dashboard only reads through this adapter. Administrative replacement uses
the ``replace_graph_scenario`` database function from ``supabase/schema.sql`` so
that a failed refresh rolls back instead of leaving a half-written topology.
"""

from __future__ import annotations

import os
from dataclasses import asdict
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

from .graph_engine import ContainmentGraph
from .models import AssetNode, Relationship


PAGE_SIZE = 1_000


class SupabaseConfigurationError(RuntimeError):
    """Raised when the optional Supabase integration is not configured."""


def _setting(values: Mapping[str, Any], name: str) -> str:
    value = values.get(name, "")
    return str(value).strip() if value is not None else ""


def normalize_supabase_url(value: str) -> str:
    """Return a project origin, accepting a pasted ``/rest/v1`` endpoint."""
    parsed = urlsplit(str(value).strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise SupabaseConfigurationError(
            "SUPABASE_URL must be a project URL such as "
            "https://YOUR_PROJECT_REF.supabase.co."
        )
    if (parsed.hostname or "").lower().startswith("db."):
        raise SupabaseConfigurationError(
            "SUPABASE_URL must use the project API host, not the db.* database host."
        )
    path = parsed.path.rstrip("/")
    if path not in {"", "/rest/v1"} or parsed.query or parsed.fragment:
        raise SupabaseConfigurationError(
            "SUPABASE_URL must be the project base URL, without an API path, "
            "query, or fragment."
        )
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


def supabase_credentials(
    values: Mapping[str, Any] | None = None,
) -> tuple[str, str]:
    """Return server-side URL/key configuration without importing Supabase."""
    source: Mapping[str, Any] = values if values is not None else os.environ
    url = _setting(source, "SUPABASE_URL")
    key = (
        _setting(source, "SUPABASE_SECRET_KEY")
        or _setting(source, "SUPABASE_SERVICE_ROLE_KEY")
    )
    if not url or not key:
        raise SupabaseConfigurationError(
            "Set SUPABASE_URL and SUPABASE_SECRET_KEY "
            "(or legacy SUPABASE_SERVICE_ROLE_KEY)."
        )
    return normalize_supabase_url(url), key


def supabase_workspace_id(values: Mapping[str, Any] | None = None) -> str:
    """Return the workspace that bounds every remote graph operation."""
    source: Mapping[str, Any] = values if values is not None else os.environ
    workspace_id = _setting(source, "SUPABASE_WORKSPACE_ID")
    if not workspace_id:
        raise SupabaseConfigurationError("Set SUPABASE_WORKSPACE_ID.")
    return workspace_id


class SupabaseGraphStore:
    """Load and atomically replace graph scenarios inside one workspace."""

    def __init__(
        self,
        url: str,
        key: str,
        workspace_id: str,
        client: Any | None = None,
    ):
        if not workspace_id.strip():
            raise SupabaseConfigurationError("workspace_id must not be empty")
        if client is None:
            try:
                from supabase import create_client
            except ImportError as exc:  # pragma: no cover - optional installation
                raise SupabaseConfigurationError(
                    "Install persistence support with `pip install -e '.[supabase]'`."
                ) from exc
            client = create_client(normalize_supabase_url(url), key)
        self.client = client
        self.workspace_id = workspace_id.strip()

    @classmethod
    def from_environment(
        cls, values: Mapping[str, Any] | None = None
    ) -> "SupabaseGraphStore":
        url, key = supabase_credentials(values)
        return cls(url, key, supabase_workspace_id(values))

    def _select_all(
        self,
        table: str,
        columns: str,
        filters: Mapping[str, Any],
        *,
        order: str | None = None,
    ) -> list[dict[str, Any]]:
        """Read every page rather than silently truncating large topologies."""
        rows: list[dict[str, Any]] = []
        offset = 0
        while True:
            query = self.client.table(table).select(columns)
            for column, value in filters.items():
                query = query.eq(column, value)
            if order:
                query = query.order(order)
            response = query.range(offset, offset + PAGE_SIZE - 1).execute()
            page = list(response.data or [])
            rows.extend(page)
            if len(page) < PAGE_SIZE:
                return rows
            offset += PAGE_SIZE

    def list_scenarios(self) -> list[dict[str, Any]]:
        """List only scenarios belonging to the configured workspace."""
        return self._select_all(
            "scenarios",
            "id,name,description,source,metadata,revision,updated_at",
            {"workspace_id": self.workspace_id},
            order="name",
        )

    def replace_graph(
        self,
        graph: ContainmentGraph,
        *,
        expected_revision: int | None = None,
    ) -> dict[str, int | str]:
        """Atomically replace one topology through the schema's RPC function.

        This is intended for trusted CLI/admin use. The Streamlit application is
        deliberately read-only, because a backend secret key bypasses RLS.
        """
        scenario_id = str(graph.metadata.get("id", "")).strip()
        if not scenario_id:
            raise ValueError("Graph metadata requires a non-empty scenario id")

        scenario_row = self._scenario_row(graph, self.workspace_id)
        asset_rows = [
            self._asset_row(scenario_id, node, self.workspace_id)
            for node in graph.assets.values()
        ]
        relationship_rows = [
            self._relationship_row(
                scenario_id,
                edge,
                self.workspace_id,
                edge_index=index,
            )
            for index, edge in enumerate(graph.relationships)
        ]
        parameters: dict[str, Any] = {
            "p_workspace_id": self.workspace_id,
            "p_scenario": scenario_row,
            "p_assets": asset_rows,
            "p_relationships": relationship_rows,
        }
        if expected_revision is not None:
            if expected_revision < 0:
                raise ValueError("expected_revision must be non-negative")
            parameters["p_expected_revision"] = expected_revision
        response = self.client.rpc(
            "replace_graph_scenario",
            parameters,
        ).execute()
        result: dict[str, int | str] = {
            "scenario_id": scenario_id,
            "assets": len(asset_rows),
            "relationships": len(relationship_rows),
        }
        if isinstance(response.data, Mapping) and "revision" in response.data:
            result["revision"] = int(response.data["revision"])
        return result

    def load_graph(self, scenario_id: str) -> ContainmentGraph:
        scenario_id = scenario_id.strip()
        if not scenario_id:
            raise ValueError("scenario_id must not be empty")
        scenario_rows = self._select_all(
            "scenarios",
            "*",
            {"workspace_id": self.workspace_id, "id": scenario_id},
        )
        if not scenario_rows:
            raise KeyError(f"Unknown Supabase scenario: {scenario_id}")
        if len(scenario_rows) > 1:  # protected by the composite primary key
            raise RuntimeError(f"Supabase returned duplicate scenario: {scenario_id}")

        asset_rows = self._select_all(
            "assets",
            "*",
            {"workspace_id": self.workspace_id, "scenario_id": scenario_id},
            order="id",
        )
        relationship_rows = self._select_all(
            "relationships",
            "*",
            {"workspace_id": self.workspace_id, "scenario_id": scenario_id},
            order="edge_key",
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
    def _scenario_row(
        graph: ContainmentGraph,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        metadata = dict(graph.metadata)
        row: dict[str, Any] = {
            "id": metadata["id"],
            "name": metadata.get("name", metadata["id"]),
            "description": metadata.get("description", ""),
            "source": metadata.get("source", "local-dataset"),
            "metadata": metadata,
        }
        if workspace_id is not None:
            row["workspace_id"] = workspace_id
        return row

    @staticmethod
    def _asset_row(
        scenario_id: str,
        node: AssetNode,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        value = asdict(node)
        quarantine_cost = value.pop("quarantine_cost")
        attributes = {
            key: value.pop(key)
            for key in list(value)
            if key not in {"id", "name", "kind", "business_function", "provider"}
        }
        row: dict[str, Any] = {
            "scenario_id": scenario_id,
            **value,
            "quarantine_cost": quarantine_cost,
            "attributes": attributes,
        }
        if workspace_id is not None:
            row["workspace_id"] = workspace_id
        return row

    @staticmethod
    def _relationship_row(
        scenario_id: str,
        edge: Relationship,
        workspace_id: str | None = None,
        *,
        edge_index: int = 0,
    ) -> dict[str, Any]:
        value = asdict(edge)
        row: dict[str, Any] = {
            "scenario_id": scenario_id,
            "edge_key": SupabaseGraphStore._edge_key(edge, edge_index),
            "source_id": value.pop("source"),
            "target_id": value.pop("target"),
            "relationship": value.pop("relationship"),
            "protocol": value.pop("protocol"),
            # Stored topology data is conditional traversal success. Softmax
            # choice and effective transition probabilities remain model output.
            "success_probability": value.pop("attack_probability"),
            "blockable": value.pop("blockable"),
            "disruption_cost": value.pop("disruption_cost"),
            "attributes": value,
        }
        if workspace_id is not None:
            row["workspace_id"] = workspace_id
        return row

    @staticmethod
    def _edge_key(edge: Relationship, edge_index: int) -> str:
        """Build a stable per-snapshot key while preserving parallel edges."""
        return "|".join(
            (
                f"{edge_index:06d}",
                edge.source,
                edge.target,
                edge.relationship,
                edge.protocol,
            )
        )

    @staticmethod
    def _asset_from_row(row: Mapping[str, Any]) -> AssetNode:
        attributes = dict(row.get("attributes") or {})
        value = {
            "id": row["id"],
            "name": row["name"],
            "kind": row["kind"],
            "business_function": row["business_function"],
            "provider": row.get("provider", "on-prem"),
            **attributes,
        }
        if row.get("quarantine_cost") is not None:
            value["quarantine_cost"] = row["quarantine_cost"]
        return AssetNode.from_dict(value)

    @staticmethod
    def _relationship_from_row(row: Mapping[str, Any]) -> Relationship:
        attributes = dict(row.get("attributes") or {})
        # Ignore persistence-only fields if an older writer placed them inside
        # attributes; Relationship.from_dict intentionally accepts model fields only.
        for key in ("edge_key", "workspace_id", "scenario_id"):
            attributes.pop(key, None)
        return Relationship.from_dict(
            {
                "source": row["source_id"],
                "target": row["target_id"],
                "relationship": row["relationship"],
                "protocol": row.get("protocol", "logical"),
                "attack_probability": row.get(
                    "success_probability",
                    row.get("attack_probability", 0),
                ),
                "blockable": row.get("blockable", True),
                "disruption_cost": row.get("disruption_cost", 1),
                **attributes,
            }
        )


def scenario_ids(rows: Sequence[Mapping[str, Any]]) -> set[str]:
    """Return validated unique IDs from a remote scenario catalog."""
    result = {str(row.get("id", "")).strip() for row in rows}
    if "" in result or len(result) != len(rows):
        raise ValueError("Supabase scenario IDs must be non-empty and unique")
    return result
