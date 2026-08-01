"""Domain models used by the containment graph."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from numbers import Real
from typing import Any


def _bounded_number(value: Any, label: str, lower: float, upper: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, Real)
        or not math.isfinite(float(value))
        or not lower <= float(value) <= upper
    ):
        raise ValueError(f"{label} must be a finite number between {lower:g} and {upper:g}")
    return float(value)


def _positive_number(value: Any, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, Real)
        or not math.isfinite(float(value))
        or value <= 0
    ):
        raise ValueError(f"{label} must be a positive finite number")
    return float(value)


def _required_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


@dataclass(frozen=True)
class AssetNode:
    id: str
    name: str
    kind: str
    business_function: str
    business_criticality: float
    data_sensitivity: float
    availability_requirement: float
    irreplaceability: float
    privilege_level: float
    vulnerability_score: float = 0.0
    exposure: float = 0.0
    compromise_confidence: float = 0.0
    quarantine_cost: float | None = None
    crown_jewel: bool = False
    status: str = "healthy"
    provider: str = "on-prem"
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "AssetNode":
        required = {
            "id",
            "name",
            "kind",
            "business_function",
            "business_criticality",
            "data_sensitivity",
            "availability_requirement",
            "irreplaceability",
            "privilege_level",
        }
        missing = sorted(required - value.keys())
        if missing:
            raise ValueError(f"Node is missing required fields: {', '.join(missing)}")

        node = cls(**value)
        for field_name in ("id", "name", "kind", "business_function"):
            _required_text(getattr(node, field_name), f"node {field_name}")
        for field_name in (
            "business_criticality",
            "data_sensitivity",
            "availability_requirement",
            "irreplaceability",
            "privilege_level",
            "exposure",
        ):
            _bounded_number(getattr(node, field_name), f"{node.id}.{field_name}", 0, 5)
        _bounded_number(
            node.vulnerability_score,
            f"{node.id}.vulnerability_score",
            0,
            10,
        )
        _bounded_number(
            node.compromise_confidence,
            f"{node.id}.compromise_confidence",
            0,
            1,
        )
        if node.quarantine_cost is not None:
            _bounded_number(node.quarantine_cost, f"{node.id}.quarantine_cost", 0, 5)
        if not isinstance(node.crown_jewel, bool):
            raise ValueError(f"{node.id}.crown_jewel must be a boolean")
        return node

    @property
    def operational_quarantine_cost(self) -> float:
        """Return explicit outage cost or a documented 0-5 availability proxy."""
        if self.quarantine_cost is not None:
            return self.quarantine_cost
        return 0.7 * self.availability_requirement + 0.3 * self.business_criticality


@dataclass(frozen=True)
class Relationship:
    source: str
    target: str
    relationship: str
    attack_probability: float = 0.0
    blockable: bool = True
    disruption_cost: float = 1.0
    protocol: str = "logical"
    description: str = ""

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Relationship":
        edge = cls(**value)
        for field_name in ("source", "target", "relationship"):
            _required_text(getattr(edge, field_name), f"relationship {field_name}")
        _bounded_number(edge.attack_probability, "attack_probability", 0, 1)
        _positive_number(edge.disruption_cost, "disruption_cost")
        if not isinstance(edge.blockable, bool):
            raise ValueError("blockable must be a boolean")
        return edge

    @property
    def success_probability(self) -> float:
        """Probability an attempted traversal succeeds; not a choice probability."""
        return self.attack_probability
