"""Domain models used by the containment graph."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EntityType(str, Enum):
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
    "identity": "account",
    "identity_service": "resource",
    "compute": "workload",
    "orchestrator": "workload",
    "service": "workload",
    "database": "resource",
    "storage": "resource",
    "network": "resource",
    "saas": "resource",
    "security_control": "resource",
    "software_package": "package",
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
        for field_name in (
            "business_criticality",
            "data_sensitivity",
            "availability_requirement",
            "irreplaceability",
            "privilege_level",
            "exposure",
        ):
            score = getattr(node, field_name)
            if not 0 <= score <= 5:
                raise ValueError(f"{node.id}.{field_name} must be between 0 and 5")
        if not 0 <= node.vulnerability_score <= 10:
            raise ValueError(f"{node.id}.vulnerability_score must be between 0 and 10")
        if not 0 <= node.compromise_confidence <= 1:
            raise ValueError(f"{node.id}.compromise_confidence must be between 0 and 1")
        if node.quarantine_cost is not None and not 0 <= node.quarantine_cost <= 5:
            raise ValueError(f"{node.id}.quarantine_cost must be between 0 and 5")
        if node.attack_likelihood is not None and not 0 <= node.attack_likelihood <= 1:
            raise ValueError(f"{node.id}.attack_likelihood must be between 0 and 1")
        if node.attack_likelihood_status not in {
            "empirical", "synthetic", "synthetic-calibrated", "unvalidated"
        }:
            raise ValueError(f"{node.id}.attack_likelihood_status is unsupported")
        if node.entity_type is not None and node.entity_type not in {item.value for item in EntityType}:
            raise ValueError(f"{node.id}.entity_type is unsupported")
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
        if not 0 <= edge.attack_probability <= 1:
            raise ValueError("attack_probability must be between 0 and 1")
        if edge.disruption_cost <= 0:
            raise ValueError("disruption_cost must be greater than zero")
        if edge.calibration_status not in {
            "empirical", "synthetic", "synthetic-calibrated", "unvalidated"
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
