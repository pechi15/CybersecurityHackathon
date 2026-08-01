"""Domain models used by the containment graph."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from numbers import Real
from typing import Any


def _bounded_number(
    value: object,
    field_name: str,
    minimum: float,
    maximum: float,
) -> float:
    """Validate a finite real number without accepting booleans as integers."""
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError(f"{field_name} must be a number")
    numeric = float(value)
    if not math.isfinite(numeric) or not minimum <= numeric <= maximum:
        raise ValueError(f"{field_name} must be between {minimum:g} and {maximum:g}")
    return numeric


def _positive_number(value: object, field_name: str) -> float:
    """Validate a finite strictly positive real number."""
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError(f"{field_name} must be a number")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric <= 0:
        raise ValueError(f"{field_name} must be greater than zero")
    return numeric


def _required_text(value: object, field_name: str) -> str:
    """Validate an identifier or required display field."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


class EntityType(str, Enum):
    """Explicit subjects used for control inference and attribution-safe reporting."""

    PERSON = "person"
    ACCOUNT = "account"
    CREDENTIAL = "credential"
    TOKEN = "token"
    SESSION = "session"
    DEVICE = "device"
    PROCESS = "process"
    WORKLOAD = "workload"
    RESOURCE = "resource"
    PACKAGE = "package"
    EXTERNAL = "external"


LEGACY_ENTITY_TYPES = {
    "identity": EntityType.ACCOUNT.value,
    "identity_service": EntityType.RESOURCE.value,
    "compute": EntityType.WORKLOAD.value,
    "orchestrator": EntityType.WORKLOAD.value,
    "service": EntityType.WORKLOAD.value,
    "database": EntityType.RESOURCE.value,
    "storage": EntityType.RESOURCE.value,
    "network": EntityType.RESOURCE.value,
    "saas": EntityType.RESOURCE.value,
    "security_control": EntityType.RESOURCE.value,
    "software_package": EntityType.PACKAGE.value,
}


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
    entity_type: str | None = None
    # Pre-incident targeting/exposure estimate.  This is deliberately not
    # evidence that the entity is currently controlled.
    attack_likelihood: float | None = None
    attack_likelihood_status: str = "unvalidated"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def resolved_entity_type(self) -> str:
        return self.entity_type or LEGACY_ENTITY_TYPES.get(self.kind, self.kind)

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
            _required_text(getattr(node, field_name), field_name)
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
        if node.attack_likelihood is not None:
            _bounded_number(node.attack_likelihood, f"{node.id}.attack_likelihood", 0, 1)
        valid_statuses = {"empirical", "synthetic", "synthetic-calibrated", "unvalidated"}
        if node.attack_likelihood_status not in valid_statuses:
            raise ValueError(
                f"{node.id}.attack_likelihood_status must be one of {sorted(valid_statuses)}"
            )
        if node.entity_type is not None:
            valid_types = {item.value for item in EntityType}
            if node.entity_type not in valid_types:
                raise ValueError(f"{node.id}.entity_type must be one of {sorted(valid_types)}")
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
    calibration_status: str = "unvalidated"
    model_version: str = "edge-v1"
    calibration_successes: int | None = None
    calibration_failures: int | None = None

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Relationship":
        edge = cls(**value)
        for field_name in ("source", "target", "relationship"):
            _required_text(getattr(edge, field_name), field_name)
        _bounded_number(edge.attack_probability, "attack_probability", 0, 1)
        _positive_number(edge.disruption_cost, "disruption_cost")
        if not isinstance(edge.blockable, bool):
            raise ValueError("blockable must be a boolean")
        if edge.calibration_status not in {
            "empirical",
            "synthetic",
            "synthetic-calibrated",
            "unvalidated",
        }:
            raise ValueError("unsupported relationship calibration_status")
        for label in ("calibration_successes", "calibration_failures"):
            count = getattr(edge, label)
            if count is not None and count < 0:
                raise ValueError(f"{label} must be non-negative")
        return edge

    @property
    def success_probability(self) -> float:
        """Probability an attempted traversal succeeds; not a choice probability."""
        return self.attack_probability
