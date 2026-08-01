"""Deterministic post-containment triage, response planning, and simulation.

The module deliberately separates assessment from execution.  It does not
contain network clients or production credentials; live response connectors
must implement ``ResponseExecutor`` and are still gated by incident state and
explicit analyst approval.
"""

from __future__ import annotations

import hashlib
import json
import itertools
import math
import re
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Mapping, Protocol, Sequence
from urllib.parse import urlparse

import networkx as nx

from .compromise_inference import (
    AttackEdge,
    CalibrationStatus,
    ControlState,
    EntityBelief,
    EvidencePolarity,
    EvidenceRecord,
    SensorProfile,
    infer_entity_beliefs,
    propagate_control_beliefs,
)
from .containment_planner import ContainmentPlan, ContainmentPlanner, IncidentBelief
from .graph_engine import ContainmentGraph


HEX_256 = re.compile(r"^[0-9a-f]{64}$")
SENSITIVE_KEYS = (
    "password",
    "secret",
    "token",
    "credential",
    "private_key",
    "authorization",
    "api_key",
    "apikey",
    "sas_",
    "raw_data",
    "raw_event",
    "raw_payload",
)


class TriageSafetyError(RuntimeError):
    """Raised when state, approval, or data-handling safety gates fail."""


class IncidentPhase(str, Enum):
    CONTAINED_PENDING_EVIDENCE = "contained_pending_evidence"
    ASSESSING = "assessing"
    AWAITING_APPROVAL = "awaiting_approval"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    MONITORING = "monitoring"
    RESOLVED = "resolved"
    ESCALATED = "escalated"


class KnowledgeKind(str, Enum):
    CREDENTIAL = "credential"
    SESSION = "session"
    PRIVILEGE = "privilege"
    ROUTE = "route"
    ENDPOINT = "endpoint"
    SCHEMA = "schema"
    DATA_OBJECT = "data_object"
    SOURCE_CODE = "source_code"
    PACKAGE = "package"
    DEFENSIVE_CONTROL = "defensive_control"


class ValidityState(str, Enum):
    VALID = "valid"
    ROTATING = "rotating"
    INVALIDATED = "invalidated"
    UNKNOWN = "unknown"


class ProposalStatus(str, Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    EXECUTED = "executed"
    VERIFIED = "verified"
    FAILED = "failed"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _validate_probability(value: float, label: str) -> float:
    number = float(value)
    if not math.isfinite(number) or not 0 <= number <= 1:
        raise ValueError(f"{label} must be between zero and one")
    return number


def _reject_sensitive_metadata(value: Mapping[str, Any]) -> None:
    for key, item in value.items():
        lowered = str(key).lower()
        if any(marker in lowered for marker in SENSITIVE_KEYS):
            raise ValueError(f"metadata field {key!r} may contain sensitive material")
        if isinstance(item, Mapping):
            _reject_sensitive_metadata(item)


def _validate_evidence_uri(value: str) -> str:
    parsed = urlparse(value)
    if parsed.query or parsed.fragment:
        raise ValueError("evidence_uri must not contain query credentials or fragments")
    allowed_schemes = {
        "azure",
        "evidence",
        "fixture",
        "gs",
        "https",
        "r2",
        "s3",
        "supabase",
    }
    if parsed.scheme not in allowed_schemes:
        raise ValueError(
            "evidence_uri must use a supported immutable evidence-reference scheme"
        )
    if not parsed.netloc or (
        parsed.scheme != "fixture" and not parsed.path.strip("/")
    ):
        raise ValueError("evidence_uri must identify a store and immutable object path")
    if parsed.username or parsed.password or ".." in parsed.path.split("/"):
        raise ValueError("evidence_uri must not contain credentials or path traversal")
    return value


@dataclass(frozen=True)
class Observation:
    id: str
    incident_id: str
    observed_at: datetime
    source: str
    event_type: str
    entity_ids: tuple[str, ...]
    confidence: float
    severity: int
    evidence_uri: str
    payload_sha256: str
    metadata: dict[str, Any] = field(default_factory=dict)
    correlation_id: str | None = None
    polarity: EvidencePolarity = EvidencePolarity.SUPPORTING
    quality: float = 1.0
    behavioral: bool = True
    deterministic: bool = False
    explicit_clear: bool = False
    signature_verified: bool = True

    def __post_init__(self) -> None:
        _validate_probability(self.confidence, "confidence")
        if not 0 <= self.severity <= 5:
            raise ValueError("severity must be between zero and five")
        if self.observed_at.tzinfo is None:
            raise ValueError("observed_at must be timezone-aware")
        if not self.entity_ids:
            raise ValueError("an observation requires at least one entity")
        if not HEX_256.fullmatch(self.payload_sha256):
            raise ValueError("payload_sha256 must be a lowercase SHA-256 digest")
        _validate_evidence_uri(self.evidence_uri)
        _reject_sensitive_metadata(self.metadata)
        _validate_probability(self.quality, "quality")
        if not isinstance(self.polarity, EvidencePolarity):
            object.__setattr__(self, "polarity", EvidencePolarity(str(self.polarity)))

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], *, incident_id: str | None = None) -> "Observation":
        observed_at = value.get("observed_at")
        if isinstance(observed_at, str):
            observed_at = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        payload_hash = str(value.get("payload_sha256") or "")
        if not payload_hash:
            stable = "|".join(
                [str(value.get("source", "replay")), str(value.get("event_type", "event"))]
                + [str(item) for item in value.get("entity_ids", ())]
            )
            payload_hash = hashlib.sha256(stable.encode("utf-8")).hexdigest()
        return cls(
            id=str(value["id"]),
            incident_id=str(incident_id or value["incident_id"]),
            observed_at=observed_at or _utcnow(),
            source=str(value.get("source", "replay")),
            event_type=str(value["event_type"]),
            entity_ids=tuple(str(item) for item in value["entity_ids"]),
            confidence=float(value.get("confidence", 0.5)),
            severity=int(value.get("severity", 2)),
            evidence_uri=str(value.get("evidence_uri", f"fixture://{value['id']}")),
            payload_sha256=payload_hash,
            metadata=dict(value.get("metadata") or {}),
            correlation_id=(str(value["correlation_id"]) if value.get("correlation_id") else None),
            polarity=EvidencePolarity(str(value.get("polarity", "supporting"))),
            quality=float(value.get("quality", 1.0)),
            behavioral=bool(value.get("behavioral", True)),
            deterministic=bool(value.get("deterministic", False)),
            explicit_clear=bool(value.get("explicit_clear", False)),
            signature_verified=bool(value.get("signature_verified", True)),
        )


@dataclass(frozen=True)
class KnowledgeItem:
    id: str
    kind: KnowledgeKind
    subject: str
    exposed_by: tuple[str, ...]
    discoverability: float = 0.5
    sensitivity: float = 0.5

    def __post_init__(self) -> None:
        _validate_probability(self.discoverability, "discoverability")
        _validate_probability(self.sensitivity, "sensitivity")
        if not self.exposed_by:
            raise ValueError("a knowledge item requires at least one exposure asset")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "KnowledgeItem":
        return cls(
            id=str(value["id"]),
            kind=KnowledgeKind(str(value["kind"])),
            subject=str(value["subject"]),
            exposed_by=tuple(str(item) for item in value.get("exposed_by", [value["subject"]])),
            discoverability=float(value.get("discoverability", 0.5)),
            sensitivity=float(value.get("sensitivity", 0.5)),
        )


@dataclass(frozen=True)
class AttackerKnowledgeBelief:
    item_id: str
    kind: KnowledgeKind
    subject: str
    learned_probability: float
    validity: ValidityState
    evidence_ids: tuple[str, ...]
    exposed_by: tuple[str, ...]


@dataclass(frozen=True)
class DataIntegrityFinding:
    id: str
    subject: str
    path: str
    status: str
    expected_sha256: str | None
    actual_sha256: str | None
    evidence_uri: str
    clean_version_uri: str | None = None
    evidence_copy_preserved: bool = False

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DataIntegrityFinding":
        expected = value.get("expected_sha256")
        actual = value.get("actual_sha256")
        for label, digest in (("expected_sha256", expected), ("actual_sha256", actual)):
            if digest is not None and not HEX_256.fullmatch(str(digest)):
                raise ValueError(f"{label} must be a lowercase SHA-256 digest")
        return cls(
            id=str(value["id"]),
            subject=str(value["subject"]),
            path=str(value["path"]),
            status=str(value["status"]),
            expected_sha256=str(expected) if expected is not None else None,
            actual_sha256=str(actual) if actual is not None else None,
            evidence_uri=_validate_evidence_uri(str(value["evidence_uri"])),
            clean_version_uri=(
                _validate_evidence_uri(str(value["clean_version_uri"]))
                if value.get("clean_version_uri")
                else None
            ),
            evidence_copy_preserved=bool(value.get("evidence_copy_preserved", False)),
        )


@dataclass(frozen=True)
class TimelineEvent:
    observed_at: datetime
    observation_id: str
    summary: str
    mitre_tactic: str


@dataclass(frozen=True)
class IncidentHypothesis:
    """A control hypothesis without claiming a human is the attacker."""

    id: str
    label: str
    target_entities: tuple[str, ...]
    raw_belief_score: float
    posterior_mean: float | None
    calibration_status: CalibrationStatus
    supporting_evidence: tuple[str, ...] = ()
    contradicting_evidence: tuple[str, ...] = ()
    attribution: str = "unknown"


@dataclass(frozen=True)
class AnalystPrincipal:
    """Authenticated identity supplied by a privileged response backend."""

    subject: str
    roles: frozenset[str]
    authenticated: bool = True

    @property
    def can_approve(self) -> bool:
        return self.authenticated and bool(
            self.roles & {"incident_responder", "incident_commander"}
        )


@dataclass(frozen=True)
class Assessment:
    incident_id: str
    phase: IncidentPhase
    beliefs: tuple[AttackerKnowledgeBelief, ...]
    entity_control_beliefs: dict[str, EntityBelief]
    incident_hypotheses: tuple[IncidentHypothesis, ...]
    timeline: tuple[TimelineEvent, ...]
    integrity_findings: tuple[DataIntegrityFinding, ...]
    expected_loss: float | None
    risk_loss_score: float
    calibration_status: CalibrationStatus
    model_version: str = "hybrid-belief-v1"

    @property
    def raw_belief_scores(self) -> dict[str, float]:
        return {
            entity_id: belief.raw_belief_score
            for entity_id, belief in self.entity_control_beliefs.items()
        }

    @property
    def calibrated_control_probabilities(self) -> dict[str, float]:
        return {
            entity_id: belief.posterior_mean
            for entity_id, belief in self.entity_control_beliefs.items()
            if belief.posterior_mean is not None
        }


@dataclass(frozen=True)
class ActionProposal:
    id: str
    incident_id: str
    action_type: str
    target: str
    explanation: str
    evidence_ids: tuple[str, ...]
    expected_risk_reduction: float | None
    expected_loss_after: float | None
    risk_reduction_score: float
    risk_score_after: float
    information_gain: float
    operational_impact: float
    affected_dependencies: tuple[str, ...]
    preconditions: tuple[str, ...]
    dry_run_summary: str
    reversible: bool
    ttl_seconds: int | None
    rollback: str
    verification_query: str
    required_approval: str
    idempotency_key: str
    status: ProposalStatus = ProposalStatus.PROPOSED
    approved_by: str | None = None
    supporting_evidence: tuple[str, ...] = ()
    contradicting_evidence: tuple[str, ...] = ()
    uncertainty_width: float | None = None
    lower_control_bound: float | None = None
    calibration_status: CalibrationStatus = CalibrationStatus.UNVALIDATED
    utility: float = 0.0
    disruptive: bool = False
    approval_authenticated: bool = False


@dataclass(frozen=True)
class ExecutionPreview:
    proposal_id: str
    allowed: bool
    summary: str
    affected_entities: tuple[str, ...]


@dataclass(frozen=True)
class ActionResult:
    proposal_id: str
    execution_id: str
    simulated: bool
    success: bool
    summary: str


@dataclass(frozen=True)
class VerificationResult:
    proposal_id: str
    success: bool
    summary: str


class SignalSource(Protocol):
    def fetch(self) -> list[Observation]: ...


class ResponseExecutor(Protocol):
    def dry_run(self, proposal: ActionProposal) -> ExecutionPreview: ...
    def execute(self, approved_proposal: ActionProposal) -> ActionResult: ...
    def verify(self, action_result: ActionResult) -> VerificationResult: ...


@dataclass(frozen=True)
class TriagePolicy:
    simulation_only: bool = True
    max_actions: int = 5
    bundle_size: int = 3
    operational_weight: float = 1.0
    information_weight: float = 0.2
    operational_budget: float = 1.5
    min_knowledge_probability: float = 0.25
    allow_internal_decoys: bool = True
    decoy_ttl_seconds: int = 3600
    wide_interval_threshold: float = 0.40
    session_lower_bound_gate: float = 0.50
    host_lower_bound_gate: float = 0.75


@dataclass
class IncidentCase:
    id: str
    graph: ContainmentGraph
    knowledge_items: tuple[KnowledgeItem, ...]
    initial_alert_entities: tuple[str, ...]
    candidate_entry_entities: tuple[str, ...] = ()
    entity_control_beliefs: dict[str, EntityBelief] = field(default_factory=dict)
    incident_hypotheses: list[IncidentHypothesis] = field(default_factory=list)
    sensor_profiles: tuple[SensorProfile, ...] = ()
    containment_belief: IncidentBelief | None = None
    containment_plan: ContainmentPlan | None = None
    graph_revision: str = ""
    graph_snapshot_sha256: str | None = None
    active_cut_edges: frozenset[tuple[str, str]] = frozenset()
    active_quarantined_nodes: frozenset[str] = frozenset()
    containment_verification_evidence: tuple[str, ...] = ()
    knowledge_validity: dict[str, ValidityState] = field(default_factory=dict)
    phase: IncidentPhase = IncidentPhase.CONTAINED_PENDING_EVIDENCE
    evidence_preserved: bool = False
    containment_verified: bool = False
    evidence_checkpoint_uri: str | None = None
    evidence_checkpoint_sha256: str | None = None
    graph_snapshot_at: datetime = field(default_factory=_utcnow)
    graph_snapshot_max_age_seconds: int = 3600
    simulation_only: bool = True
    observations: list[Observation] = field(default_factory=list)
    integrity_findings: list[DataIntegrityFinding] = field(default_factory=list)
    latest_assessment: Assessment | None = None
    proposals: dict[str, ActionProposal] = field(default_factory=dict)
    recommended_bundle: tuple[str, ...] = ()
    results: dict[str, ActionResult] = field(default_factory=dict)
    action_events: list[dict[str, Any]] = field(default_factory=list)

class InMemoryCaseStore:
    def __init__(self) -> None:
        self._cases: dict[str, IncidentCase] = {}

    def add(self, incident: IncidentCase) -> None:
        if incident.id in self._cases:
            raise ValueError(f"incident {incident.id!r} already exists")
        self._cases[incident.id] = incident

    def get(self, incident_id: str) -> IncidentCase:
        try:
            return self._cases[incident_id]
        except KeyError as exc:
            raise KeyError(f"unknown incident {incident_id!r}") from exc


class SimulationResponseExecutor:
    """Safe executor that records results without external side effects."""

    simulation_only = True

    def __init__(self) -> None:
        self.executed_keys: set[str] = set()

    def dry_run(self, proposal: ActionProposal) -> ExecutionPreview:
        return ExecutionPreview(
            proposal_id=proposal.id,
            allowed=proposal.reversible,
            summary=f"Simulation preview: {proposal.dry_run_summary}",
            affected_entities=(proposal.target, *proposal.affected_dependencies),
        )

    def execute(self, approved_proposal: ActionProposal) -> ActionResult:
        if approved_proposal.status is not ProposalStatus.APPROVED:
            raise TriageSafetyError("only an approved proposal may be executed")
        if approved_proposal.idempotency_key in self.executed_keys:
            return ActionResult(
                approved_proposal.id,
                f"sim-{approved_proposal.idempotency_key[:12]}",
                True,
                True,
                "Duplicate request returned the existing simulated result.",
            )
        self.executed_keys.add(approved_proposal.idempotency_key)
        return ActionResult(
            approved_proposal.id,
            f"sim-{uuid.uuid4().hex[:12]}",
            True,
            True,
            "Approved action executed in simulation; no external system was changed.",
        )

    def verify(self, action_result: ActionResult) -> VerificationResult:
        return VerificationResult(
            action_result.proposal_id,
            action_result.success,
            "Simulation state and expected graph delta verified."
            if action_result.success
            else "Simulation reported a failed action.",
        )


EVENT_TACTICS = {
    "credential_access": "Credential Access",
    "session_use": "Lateral Movement",
    "privilege_use": "Privilege Escalation",
    "route_discovery": "Discovery",
    "endpoint_probe": "Reconnaissance",
    "schema_read": "Collection",
    "data_access": "Collection",
    "data_modified": "Impact",
    "source_access": "Collection",
    "package_execution": "Execution",
    "defense_discovery": "Discovery",
    "decoy_access": "Discovery",
    "containment_escape": "Lateral Movement",
    "credential_use_after_revocation": "Credential Access",
    "trusted_device_verified": "Initial Access",
    "analyst_clear": "Incident Response",
}

EVENT_KNOWLEDGE_KINDS = {
    "credential_access": {KnowledgeKind.CREDENTIAL},
    "session_use": {KnowledgeKind.SESSION, KnowledgeKind.CREDENTIAL},
    "privilege_use": {KnowledgeKind.PRIVILEGE},
    "route_discovery": {KnowledgeKind.ROUTE},
    "endpoint_probe": {KnowledgeKind.ENDPOINT},
    "schema_read": {KnowledgeKind.SCHEMA},
    "data_access": {KnowledgeKind.DATA_OBJECT},
    "data_modified": {KnowledgeKind.DATA_OBJECT},
    "source_access": {KnowledgeKind.SOURCE_CODE},
    "package_execution": {KnowledgeKind.PACKAGE, KnowledgeKind.SOURCE_CODE},
    "defense_discovery": {KnowledgeKind.DEFENSIVE_CONTROL},
    "credential_use_after_revocation": {KnowledgeKind.CREDENTIAL, KnowledgeKind.SESSION},
}

ACTION_BY_KIND = {
    KnowledgeKind.CREDENTIAL: ("rotate_secret", 0.90, "Rotate with two-phase cutover; verify the new version before revoking the old one."),
    KnowledgeKind.SESSION: ("revoke_session", 0.85, "Revoke the scoped session and require fresh, policy-compliant authentication."),
    KnowledgeKind.PRIVILEGE: ("reduce_privilege", 0.82, "Remove the exposed privilege edge and preserve independent emergency access."),
    KnowledgeKind.ROUTE: ("microsegment", 0.72, "Apply a temporary scoped deny rule while preserving security telemetry."),
    KnowledgeKind.ENDPOINT: ("rotate_backend_endpoint", 0.62, "Move the backend behind the stable gateway and retire the learned route after validation."),
    KnowledgeKind.SCHEMA: ("harden_schema_access", 0.45, "Restrict data-plane permissions; do not rely on renaming the schema as a boundary."),
    KnowledgeKind.DATA_OBJECT: ("restrict_data_access", 0.68, "Quarantine affected partitions and reissue least-privilege access."),
    KnowledgeKind.SOURCE_CODE: ("rebuild_trusted_artifact", 0.70, "Rebuild from reviewed source and rotate associated CI/CD material."),
    KnowledgeKind.PACKAGE: ("pin_known_good_package", 0.88, "Pin the last known-good digest and rebuild all downstream artifacts."),
    KnowledgeKind.DEFENSIVE_CONTROL: ("protect_monitoring", 0.58, "Move monitoring authority out of the exposed trust path and increase alerting."),
}


class TriageAgent:
    def __init__(
        self,
        store: InMemoryCaseStore,
        *,
        executor: ResponseExecutor | None = None,
    ) -> None:
        self.store = store
        self.executor = executor or SimulationResponseExecutor()

    def preserve_evidence(self, incident_id: str, evidence_uri: str, sha256: str) -> None:
        incident = self.store.get(incident_id)
        if not HEX_256.fullmatch(sha256):
            raise ValueError("evidence checkpoint requires a SHA-256 digest")
        incident.evidence_checkpoint_uri = _validate_evidence_uri(evidence_uri)
        incident.evidence_checkpoint_sha256 = sha256
        incident.evidence_preserved = True
        self._event(incident, "evidence_preserved", evidence_uri=evidence_uri)

    def verify_containment(
        self,
        incident_id: str,
        *,
        verified: bool,
        verification_evidence: Sequence[str] = (),
    ) -> None:
        incident = self.store.get(incident_id)
        if not incident.evidence_preserved:
            raise TriageSafetyError("preserve evidence before verifying containment")

        evidence = tuple(sorted({str(item).strip() for item in verification_evidence if str(item).strip()}))
        if verified and incident.containment_plan is not None:
            plan = incident.containment_plan
            if plan.strict_containment:
                evidence = tuple(sorted({*evidence, "planner:strict-containment"}))
            elif not evidence:
                raise TriageSafetyError(
                    "a risk-balanced containment plan needs independent verification evidence"
                )
            incident.active_cut_edges = plan.cut_edges
            incident.active_quarantined_nodes = plan.quarantined_nodes
        elif verified and not evidence and not incident.simulation_only:
            raise TriageSafetyError("live containment needs verification evidence")

        incident.containment_verified = verified
        incident.containment_verification_evidence = evidence if verified else ()
        if not verified:
            incident.active_cut_edges = frozenset()
            incident.active_quarantined_nodes = frozenset()
        incident.phase = (
            IncidentPhase.ASSESSING
            if verified
            else IncidentPhase.CONTAINED_PENDING_EVIDENCE
        )
        self._event(
            incident,
            "containment_verified" if verified else "containment_unverified",
            evidence=list(incident.containment_verification_evidence),
            cuts=sorted(incident.active_cut_edges),
            quarantined=sorted(incident.active_quarantined_nodes),
        )
    def refresh_graph_snapshot(
        self,
        incident_id: str,
        observed_at: datetime | None = None,
    ) -> None:
        incident = self.store.get(incident_id)
        timestamp = observed_at or _utcnow()
        if timestamp.tzinfo is None:
            raise ValueError("graph snapshot timestamp must be timezone-aware")
        incident.graph_snapshot_at = timestamp
        self._event(incident, "graph_snapshot_refreshed", observed_at=timestamp.isoformat())

    def ingest(self, incident_id: str, observations: Iterable[Observation]) -> int:
        incident = self.store.get(incident_id)
        known = {item.id for item in incident.observations}
        accepted = 0
        for observation in observations:
            if observation.incident_id != incident_id:
                raise ValueError("observation incident_id does not match the target incident")
            unknown_entities = set(observation.entity_ids) - set(incident.graph.assets)
            if unknown_entities:
                raise ValueError(f"observation references unknown entities: {sorted(unknown_entities)}")
            if not observation.signature_verified:
                raise TriageSafetyError(
                    f"unsigned or unverifiable evidence {observation.id!r} was rejected"
                )
            if observation.id in known:
                continue
            incident.observations.append(observation)
            known.add(observation.id)
            accepted += 1
            if observation.event_type == "containment_escape":
                incident.containment_verified = False
                incident.phase = IncidentPhase.CONTAINED_PENDING_EVIDENCE
                self._event(incident, "containment_escape", observation_id=observation.id)
            if observation.event_type == "credential_use_after_revocation":
                self._event(
                    incident,
                    "deterministic_compromise_evidence",
                    observation_id=observation.id,
                    entities=list(observation.entity_ids),
                )
        incident.observations.sort(key=lambda item: (item.observed_at, item.id))
        return accepted

    def assess(self, incident_id: str) -> Assessment:
        incident = self.store.get(incident_id)
        self._require_assessable(incident)
        incident.phase = IncidentPhase.ASSESSING

        evidence = self._evidence_records(incident)
        planner_priors = (
            dict(incident.containment_belief.compromise_probability)
            if incident.containment_belief is not None
            else {}
        )
        direct = infer_entity_beliefs(
            incident.graph.assets,
            evidence,
            incident.sensor_profiles,
            prior=0.01,
            priors=planner_priors or None,
            prior_calibration_status=self._prior_status(incident),
            model_version=(
                "containment-posterior+direct-evidence-v1"
                if planner_priors
                else "direct-evidence-v1"
            ),
            interval_samples=5000,
            seed=7,
        )

        # Main's IncidentBelief already contains path/choice propagation.  Do
        # not propagate those marginals through the graph a second time.
        if incident.containment_belief is not None:
            control_beliefs = direct
        else:
            planner = ContainmentPlanner(incident.graph)
            attack_edges: list[AttackEdge] = []
            for relationship in incident.graph.relationships:
                edge = (relationship.source, relationship.target)
                if (
                    edge in incident.active_cut_edges
                    or relationship.source in incident.active_quarantined_nodes
                    or relationship.target in incident.active_quarantined_nodes
                ):
                    continue
                transition = planner.transition_for_relationship(relationship)
                if transition is None or transition.transition_probability <= 0:
                    continue
                attack_edges.append(
                    AttackEdge(
                        relationship.source,
                        relationship.target,
                        transition.transition_probability,
                        self._calibration_status(relationship.calibration_status),
                        relationship.model_version,
                        (
                            f"{relationship.source}->{relationship.target}:"
                            f"{relationship.relationship}"
                        ),
                    )
                )
            control_beliefs = propagate_control_beliefs(
                direct,
                attack_edges,
                trials=5000,
                seed=7,
                max_steps=8,
                model_version="graph-control-v1",
            )

        incident.entity_control_beliefs = control_beliefs
        compromise = {
            entity_id: self._belief_estimate(belief)
            for entity_id, belief in control_beliefs.items()
        }
        beliefs = tuple(
            self._knowledge_belief(item, incident, compromise)
            for item in incident.knowledge_items
        )
        timeline = tuple(
            TimelineEvent(
                item.observed_at,
                item.id,
                (
                    f"{item.event_type.replace('_', ' ').title()} on "
                    f"{', '.join(item.entity_ids)}"
                ),
                EVENT_TACTICS.get(item.event_type, "Unknown"),
            )
            for item in incident.observations
        )
        business_impact = (
            incident.graph.business_impact_scores()
            if hasattr(incident.graph, "business_impact_scores")
            else incident.graph.importance_scores()
        )
        risk_loss_score = sum(
            belief.raw_belief_score / 100 * business_impact.get(entity_id, 0.0)
            for entity_id, belief in control_beliefs.items()
        )
        statuses = {belief.calibration_status for belief in control_beliefs.values()}
        calibration_status = (
            CalibrationStatus.UNVALIDATED
            if CalibrationStatus.UNVALIDATED in statuses
            else CalibrationStatus.SYNTHETIC_CALIBRATED
            if CalibrationStatus.SYNTHETIC_CALIBRATED in statuses
            else CalibrationStatus.EMPIRICAL
        )
        expected_loss = (
            sum(
                (belief.posterior_mean or 0.0) * business_impact.get(entity_id, 0.0)
                for entity_id, belief in control_beliefs.items()
            )
            if calibration_status is not CalibrationStatus.UNVALIDATED
            else None
        )
        hypotheses = self._build_hypotheses(incident, control_beliefs)
        incident.incident_hypotheses = list(hypotheses)
        assessment = Assessment(
            incident.id,
            IncidentPhase.ASSESSING,
            beliefs,
            control_beliefs,
            hypotheses,
            timeline,
            tuple(incident.integrity_findings),
            round(expected_loss, 4) if expected_loss is not None else None,
            round(risk_loss_score, 4),
            calibration_status,
        )
        incident.latest_assessment = assessment
        self._event(
            incident,
            "assessment_completed",
            expected_loss=assessment.expected_loss,
            risk_loss_score=assessment.risk_loss_score,
            calibration_status=assessment.calibration_status.value,
            seeded_from_containment=incident.containment_belief is not None,
        )
        return assessment
    def propose(
        self,
        incident_id: str,
        policy: TriagePolicy | None = None,
    ) -> list[ActionProposal]:
        incident = self.store.get(incident_id)
        self._require_assessable(incident)
        policy = policy or TriagePolicy()
        assessment = incident.latest_assessment or self.assess(incident_id)
        incident.simulation_only = (
            policy.simulation_only
            or assessment.calibration_status is CalibrationStatus.UNVALIDATED
        )
        candidates: list[ActionProposal] = []
        for belief in assessment.beliefs:
            if belief.learned_probability < policy.min_knowledge_probability:
                continue
            candidates.append(self._proposal_for_belief(incident, assessment, belief, policy))
        for finding in assessment.integrity_findings:
            candidates.append(self._restore_proposal(incident, assessment, finding))
        candidates.extend(self._containment_edge_proposals(incident, assessment))
        candidates.extend(self._information_proposals(incident, assessment, policy))
        if policy.allow_internal_decoys:
            decoy = self._decoy_proposal(incident, assessment, policy)
            if decoy:
                candidates.append(decoy)

        unique: dict[tuple[str, str], ActionProposal] = {}
        for proposal in candidates:
            key = (proposal.action_type, proposal.target)
            current = unique.get(key)
            if current is None or proposal.risk_score_after < current.risk_score_after:
                unique[key] = proposal
        all_ranked = self._rank(
            [
                proposal
                for proposal in unique.values()
                if self._passes_disruption_gate(incident, proposal, policy)
            ]
        )
        ranked = all_ranked[: policy.max_actions]
        if policy.allow_internal_decoys and policy.max_actions > 0:
            decoy = next(
                (item for item in all_ranked if item.action_type == "deploy_internal_canary"),
                None,
            )
            if decoy is not None and decoy not in ranked:
                ranked = [*ranked[:-1], decoy]
        incident.proposals = {item.id: item for item in ranked}
        incident.recommended_bundle = tuple(
            item.id
            for item in self.greedy_bundle(
                ranked,
                max_actions=min(3, policy.bundle_size),
                operational_budget=policy.operational_budget,
                operational_weight=policy.operational_weight,
                information_weight=policy.information_weight,
            )
        )
        incident.phase = IncidentPhase.AWAITING_APPROVAL
        self._event(
            incident,
            "proposals_created",
            count=len(ranked),
            recommended_bundle=list(incident.recommended_bundle),
            simulation_only=incident.simulation_only,
        )
        return ranked

    def approve(
        self,
        incident_id: str,
        proposal_id: str,
        analyst: AnalystPrincipal | str,
    ) -> ActionProposal:
        incident = self.store.get(incident_id)
        self._require_assessable(incident)
        if incident.phase is not IncidentPhase.AWAITING_APPROVAL:
            raise TriageSafetyError("incident is not awaiting approval")
        if isinstance(analyst, AnalystPrincipal):
            if not analyst.can_approve:
                raise TriageSafetyError("authenticated incident-responder RBAC is required")
            analyst_id = analyst.subject.strip()
            authenticated = True
        else:
            analyst_id = analyst.strip()
            authenticated = False
            if not incident.simulation_only:
                raise TriageSafetyError("free-text approval is forbidden for live execution")
        if not analyst_id:
            raise ValueError("analyst identity is required")
        proposal = incident.proposals[proposal_id]
        approved = replace(
            proposal,
            status=ProposalStatus.APPROVED,
            approved_by=analyst_id,
            approval_authenticated=authenticated,
        )
        incident.proposals[proposal_id] = approved
        self._event(
            incident,
            "action_approved",
            proposal_id=proposal_id,
            analyst=analyst_id,
            authenticated=authenticated,
        )
        return approved

    def dry_run(self, incident_id: str, proposal_id: str) -> ExecutionPreview:
        incident = self.store.get(incident_id)
        self._require_assessable(incident)
        return self.executor.dry_run(incident.proposals[proposal_id])

    def execute(self, incident_id: str, proposal_id: str) -> ActionResult:
        incident = self.store.get(incident_id)
        self._require_execution_ready(incident)
        proposal = incident.proposals[proposal_id]
        if proposal.status is not ProposalStatus.APPROVED:
            raise TriageSafetyError("explicit analyst approval is required")
        if not proposal.reversible:
            raise TriageSafetyError("non-reversible or blocked actions are recommendation-only in v1")
        if incident.simulation_only and not getattr(self.executor, "simulation_only", False):
            raise TriageSafetyError("incident policy permits simulation execution only")
        if not getattr(self.executor, "simulation_only", False) and not proposal.approval_authenticated:
            raise TriageSafetyError("live execution requires authenticated RBAC approval")
        if (
            proposal.calibration_status is CalibrationStatus.UNVALIDATED
            and not getattr(self.executor, "simulation_only", False)
        ):
            raise TriageSafetyError("unvalidated beliefs may only be executed in simulation")
        incident.phase = IncidentPhase.EXECUTING
        if proposal.action_type in {"rotate_secret", "revoke_session"}:
            self._set_belief_validity(incident, proposal.target, ValidityState.ROTATING)
        result = self.executor.execute(proposal)
        incident.results[proposal_id] = result
        incident.proposals[proposal_id] = replace(
            proposal,
            status=ProposalStatus.EXECUTED if result.success else ProposalStatus.FAILED,
        )
        if not result.success:
            incident.phase = IncidentPhase.ESCALATED
        self._event(incident, "action_executed", proposal_id=proposal_id, simulated=result.simulated)
        return result

    def verify(self, incident_id: str, proposal_id: str) -> VerificationResult:
        incident = self.store.get(incident_id)
        self._require_execution_ready(incident)
        if proposal_id not in incident.results:
            raise TriageSafetyError("execute the action before verification")
        incident.phase = IncidentPhase.VERIFYING
        verification = self.executor.verify(incident.results[proposal_id])
        proposal = incident.proposals[proposal_id]
        incident.proposals[proposal_id] = replace(
            proposal,
            status=ProposalStatus.VERIFIED if verification.success else ProposalStatus.FAILED,
        )
        loss_before = (
            incident.latest_assessment.expected_loss
            if incident.latest_assessment is not None
            else None
        )
        if verification.success:
            self._apply_verified_effect(incident, proposal)
            incident.containment_verified = True
        incident.phase = IncidentPhase.MONITORING if verification.success else IncidentPhase.ESCALATED
        self._event(
            incident,
            "action_verified",
            proposal_id=proposal_id,
            success=verification.success,
            expected_loss_before=loss_before,
            expected_loss_after=(
                incident.latest_assessment.expected_loss
                if incident.latest_assessment is not None
                else None
            ),
        )
        return verification

    def resolve(self, incident_id: str, analyst: AnalystPrincipal | str) -> None:
        incident = self.store.get(incident_id)
        if incident.phase is not IncidentPhase.MONITORING:
            raise TriageSafetyError("an incident can only be resolved from monitoring")
        analyst_id = analyst.subject.strip() if isinstance(analyst, AnalystPrincipal) else analyst.strip()
        if not incident.simulation_only and (
            not isinstance(analyst, AnalystPrincipal) or not analyst.can_approve
        ):
            raise TriageSafetyError("live incident resolution requires authenticated responder RBAC")
        if not analyst_id:
            raise ValueError("analyst identity is required")
        incident.phase = IncidentPhase.RESOLVED
        self._event(incident, "incident_resolved", analyst=analyst_id)

    @staticmethod
    def greedy_bundle(
        proposals: Sequence[ActionProposal],
        *,
        max_actions: int = 3,
        operational_budget: float = 1.5,
        operational_weight: float = 1.0,
        information_weight: float = 0.2,
    ) -> tuple[ActionProposal, ...]:
        """Maximize expected utility over bundles of at most three actions.

        The search is exhaustive because the competition bundle is deliberately
        small.  Shared affected dependencies are discounted so overlapping
        actions cannot claim the same risk reduction independently.
        """
        candidates = tuple(proposals)
        best: tuple[ActionProposal, ...] = ()
        best_key = (0.0, 0.0, ())
        limit = max(0, min(3, max_actions))
        for size in range(1, limit + 1):
            for bundle in itertools.combinations(candidates, size):
                impact = sum(item.operational_impact for item in bundle)
                if impact > operational_budget:
                    continue
                if len({item.target for item in bundle}) != len(bundle):
                    continue
                reduction = sum(
                    item.expected_risk_reduction
                    if item.expected_risk_reduction is not None
                    else item.risk_reduction_score
                    for item in bundle
                )
                seen_dependencies: set[str] = set()
                overlap = 0
                for item in bundle:
                    dependencies = set(item.affected_dependencies)
                    overlap += len(dependencies & seen_dependencies)
                    seen_dependencies.update(dependencies)
                reduction *= 1 / (1 + 0.15 * overlap)
                information = sum(item.information_gain for item in bundle)
                utility = reduction - operational_weight * impact + information_weight * information
                stable = tuple(sorted(item.id for item in bundle))
                key = (utility, -impact, stable)
                if key > best_key:
                    best_key = key
                    best = bundle
        return tuple(sorted(best, key=lambda item: item.id))

    @staticmethod
    def _calibration_status(value: str | CalibrationStatus) -> CalibrationStatus:
        if isinstance(value, CalibrationStatus):
            return value
        if str(value) == "synthetic":
            return CalibrationStatus.SYNTHETIC_CALIBRATED
        try:
            return CalibrationStatus(str(value))
        except ValueError:
            return CalibrationStatus.UNVALIDATED

    @classmethod
    def _prior_status(cls, incident: IncidentCase) -> CalibrationStatus:
        triage = dict(incident.graph.metadata.get("triage") or {})
        return cls._calibration_status(str(triage.get("prior_calibration_status", "unvalidated")))

    @staticmethod
    def _belief_estimate(belief: EntityBelief) -> float:
        return (
            belief.posterior_mean
            if belief.posterior_mean is not None
            else belief.raw_belief_score / 100
        )

    @staticmethod
    def _evidence_records(incident: IncidentCase) -> tuple[EvidenceRecord, ...]:
        non_decaying_events = {
            "verified_malware",
            "decoy_access",
            "credential_use_after_revocation",
            "cryptographic_integrity_failure",
        }
        records: list[EvidenceRecord] = []
        for observation in incident.observations:
            for entity_id in observation.entity_ids:
                records.append(
                    EvidenceRecord(
                        id=observation.id,
                        entity_id=entity_id,
                        source=observation.source,
                        event_type=observation.event_type,
                        observed_at=observation.observed_at,
                        correlation_id=observation.correlation_id,
                        polarity=observation.polarity,
                        confidence=observation.confidence,
                        quality=observation.quality,
                        behavioral=(
                            observation.behavioral
                            and observation.event_type not in non_decaying_events
                        ),
                        deterministic=(
                            observation.deterministic
                            or observation.event_type
                            in {"credential_use_after_revocation", "cryptographic_integrity_failure"}
                        ),
                        explicit_clear=observation.explicit_clear,
                        description=(
                            f"{observation.source}:{observation.event_type}"
                        ),
                    )
                )
        return tuple(records)

    def _build_hypotheses(
        self,
        incident: IncidentCase,
        beliefs: Mapping[str, EntityBelief],
    ) -> tuple[IncidentHypothesis, ...]:
        candidates = set(incident.initial_alert_entities) | set(incident.candidate_entry_entities)
        candidates.update(entity for item in incident.observations for entity in item.entity_ids)
        hypotheses: list[IncidentHypothesis] = []
        strongest = max((self._belief_estimate(item) for item in beliefs.values()), default=0.0)
        calibrated = all(
            beliefs[entity].posterior_mean is not None
            for entity in candidates
            if entity in beliefs
        )
        hypotheses.append(
            IncidentHypothesis(
                "hyp-benign",
                "Benign or misconfigured activity",
                tuple(sorted(candidates)),
                round(100 * (1 - strongest), 2),
                round(1 - strongest, 6) if calibrated else None,
                (
                    CalibrationStatus.EMPIRICAL
                    if calibrated
                    and all(
                        beliefs[entity].calibration_status is CalibrationStatus.EMPIRICAL
                        for entity in candidates
                        if entity in beliefs
                    )
                    else CalibrationStatus.SYNTHETIC_CALIBRATED
                    if calibrated
                    else CalibrationStatus.UNVALIDATED
                ),
                contradicting_evidence=tuple(
                    sorted(
                        {
                            evidence
                            for entity in candidates
                            if entity in beliefs
                            for evidence in beliefs[entity].supporting_evidence
                        }
                    )
                ),
            )
        )
        label_by_type = {
            "session": "Session likely hijacked; account-owner attribution unknown",
            "token": "Token may be controlled by an unknown actor",
            "credential": "Credential may be abused; owner attribution unknown",
            "device": "Device/process foothold",
            "process": "Process foothold",
            "workload": "Workload identity or runtime foothold",
            "package": "Malicious package or derived-artifact foothold",
            "account": "Account abuse; owner intent unknown",
            "person": "Person-associated alert; actor attribution unknown",
        }
        for entity_id in sorted(candidates):
            belief = beliefs.get(entity_id)
            if belief is None:
                continue
            node = incident.graph.assets[entity_id]
            entity_type = getattr(node, "resolved_entity_type", node.kind)
            # Ownership is not attribution.  Do not promote a person from an
            # account/session alert without direct person-targeted evidence.
            direct_person_evidence = any(
                entity_id in item.entity_ids and len(item.entity_ids) == 1
                for item in incident.observations
            )
            if entity_type == "person" and not direct_person_evidence:
                continue
            hypotheses.append(
                IncidentHypothesis(
                    f"hyp-control-{entity_id}",
                    label_by_type.get(entity_type, f"Control of {node.name}"),
                    (entity_id,),
                    belief.raw_belief_score,
                    belief.posterior_mean,
                    belief.calibration_status,
                    belief.supporting_evidence,
                    belief.contradicting_evidence,
                    "unknown",
                )
            )
        return tuple(hypotheses)

    def _knowledge_belief(
        self,
        item: KnowledgeItem,
        incident: IncidentCase,
        compromise: Mapping[str, float],
    ) -> AttackerKnowledgeBelief:
        candidates = [compromise.get(asset, 0.0) * item.discoverability for asset in item.exposed_by]
        observed_exposures: dict[tuple[str, str, str], tuple[float, str]] = {}
        for observation in incident.observations:
            if not set(observation.entity_ids).intersection(item.exposed_by):
                continue
            kinds = EVENT_KNOWLEDGE_KINDS.get(observation.event_type, set())
            if item.kind not in kinds:
                continue
            duration = max(0.0, float(observation.metadata.get("duration_seconds", 300)))
            duration_factor = 1 - math.exp(-duration / 300)
            exposure = observation.confidence * observation.quality * duration_factor
            window = int(observation.observed_at.timestamp()) // (5 * 60)
            correlation_group = (
                f"correlation:{observation.correlation_id}"
                if observation.correlation_id
                else f"window:{window}"
            )
            group = (observation.source, observation.event_type, correlation_group)
            previous = observed_exposures.get(group)
            if previous is None or exposure > previous[0]:
                observed_exposures[group] = (exposure, observation.id)
        candidates.extend(value for value, _ in observed_exposures.values())
        evidence = sorted(observation_id for _, observation_id in observed_exposures.values())
        return AttackerKnowledgeBelief(
            item.id,
            item.kind,
            item.subject,
            round(self._noisy_or(candidates), 6),
            incident.knowledge_validity.get(item.id, ValidityState.VALID),
            tuple(evidence),
            item.exposed_by,
        )

    @staticmethod
    def _noisy_or(probabilities: Iterable[float]) -> float:
        remainder = 1.0
        found = False
        for probability in probabilities:
            found = True
            remainder *= 1 - _validate_probability(probability, "noisy-OR input")
        return 0.0 if not found else 1 - remainder

    def _proposal_for_belief(
        self,
        incident: IncidentCase,
        assessment: Assessment,
        belief: AttackerKnowledgeBelief,
        policy: TriagePolicy,
    ) -> ActionProposal:
        action_type, effectiveness, explanation = ACTION_BY_KIND[belief.kind]
        business_impact = (
            incident.graph.business_impact_scores()
            if hasattr(incident.graph, "business_impact_scores")
            else incident.graph.importance_scores()
        )
        belief_entity_id = max(
            belief.exposed_by,
            key=lambda entity_id: self._belief_estimate(
                assessment.entity_control_beliefs[entity_id]
            )
            if entity_id in assessment.entity_control_beliefs
            else 0.0,
        )
        control = assessment.entity_control_beliefs.get(belief_entity_id)
        control_estimate = self._belief_estimate(control) if control else 0.0
        importance = business_impact.get(belief.subject, 50.0) / 100
        planning_loss = (
            assessment.expected_loss
            if assessment.expected_loss is not None
            else assessment.risk_loss_score
        )
        reduction = min(
            planning_loss,
            control_estimate * belief.learned_probability * importance * effectiveness * 100,
        )
        impact = self._operational_impact(incident.graph, belief.subject)
        dependencies = self._affected_dependencies(incident.graph, belief.subject)
        return self._make_proposal(
            incident,
            assessment,
            action_type=action_type,
            target=belief.subject,
            explanation=explanation,
            evidence_ids=belief.evidence_ids,
            reduction=reduction,
            information_gain=0.05 * belief.learned_probability,
            operational_impact=impact * policy.operational_weight,
            dependencies=dependencies,
            preconditions=(
                "evidence preserved before execution",
                "authenticated analyst approval",
                "scoped target exists",
            ),
            dry_run=f"Model {action_type} on {belief.subject}; preserve monitoring and test rollback.",
            reversible=True,
            ttl_seconds=None,
            rollback=f"Restore the prior validated configuration for {belief.subject}.",
            verification_query=f"confirm {action_type} status and no use of the invalidated access for {belief.subject}",
            belief_entity_id=belief_entity_id,
        )

    def _restore_proposal(
        self,
        incident: IncidentCase,
        assessment: Assessment,
        finding: DataIntegrityFinding,
    ) -> ActionProposal:
        ready = bool(finding.clean_version_uri and finding.evidence_copy_preserved)
        planning_loss = assessment.expected_loss or assessment.risk_loss_score
        reduction = planning_loss * (0.35 if ready else 0.05)
        return self._make_proposal(
            incident,
            assessment,
            action_type="restore_clean_version",
            target=finding.subject,
            explanation="Restore into a new namespace, validate consumers, then switch traffic; never overwrite the evidence-bearing copy.",
            evidence_ids=(finding.id,),
            reduction=reduction,
            information_gain=0.02,
            operational_impact=self._operational_impact(incident.graph, finding.subject),
            dependencies=self._affected_dependencies(incident.graph, finding.subject),
            preconditions=(
                "evidence preserved before execution",
                "authenticated analyst approval",
                "clean version available" if ready else "BLOCKED: clean version or evidence copy missing",
            ),
            dry_run=f"Compare {finding.path} against the trusted digest and create a new restore namespace.",
            reversible=ready,
            ttl_seconds=None,
            rollback="Switch consumers back to the preserved pre-restore namespace.",
            verification_query=f"verify manifest root and application reads for {finding.subject}",
            belief_entity_id=finding.subject,
        )

    def _containment_edge_proposals(
        self, incident: IncidentCase, assessment: Assessment
    ) -> list[ActionProposal]:
        proposals: dict[tuple[str, str], ActionProposal] = {}
        origins = set(incident.initial_alert_entities) | set(
            incident.candidate_entry_entities
        )
        origins.update(
            entity_id
            for entity_id, belief in assessment.entity_control_beliefs.items()
            if belief.control_state
            in {
                ControlState.SUSPICIOUS,
                ControlState.LIKELY_COMPROMISED,
                ControlState.CONFIRMED_COMPROMISED,
            }
        )
        planning_loss = (
            assessment.expected_loss
            if assessment.expected_loss is not None
            else assessment.risk_loss_score
        )
        for origin in sorted(origins):
            if origin not in incident.graph.assets:
                continue
            control = assessment.entity_control_beliefs.get(origin)
            control_estimate = self._belief_estimate(control) if control else 0.0
            for action in incident.graph.path_coverage_actions(origin, limit=3):
                target = str(action["target"])
                edge = (str(action["source"]), target)
                if edge in incident.active_cut_edges:
                    continue
                reduction = (
                    planning_loss
                    * float(action["coverage_percent"])
                    / 100
                    * control_estimate
                )
                proposal = self._make_proposal(
                    incident,
                    assessment,
                    action_type="microsegment_edge",
                    target=f"{action['source']}->{target}",
                    explanation=str(
                        action.get("reason")
                        or action.get("action")
                        or f"Block the directed edge {action['source']}->{target}."
                    ),
                    evidence_ids=tuple(
                        item.id
                        for item in incident.observations
                        if set(item.entity_ids) & {action["source"], target}
                    ),
                    reduction=reduction,
                    information_gain=0.01,
                    operational_impact=min(
                        1.0,
                        float(action["disruption_cost"]) / 5,
                    ),
                    dependencies=self._affected_dependencies(incident.graph, target),
                    preconditions=(
                        "evidence preserved before execution",
                        "authenticated analyst approval",
                        "telemetry route preserved",
                    ),
                    dry_run=(
                        f"Remove only the modeled {action['source']} to {target} "
                        "attack edge."
                    ),
                    reversible=True,
                    ttl_seconds=3600,
                    rollback="Remove the temporary deny rule after verification.",
                    verification_query=(
                        f"confirm blocked attempts from {action['source']} to {target}"
                    ),
                    belief_entity_id=origin,
                )
                key = (str(action["source"]), target)
                current = proposals.get(key)
                if (
                    current is None
                    or proposal.risk_reduction_score
                    > current.risk_reduction_score
                ):
                    proposals[key] = proposal
        return list(proposals.values())
    def _information_proposals(
        self,
        incident: IncidentCase,
        assessment: Assessment,
        policy: TriagePolicy,
    ) -> list[ActionProposal]:
        proposals: list[ActionProposal] = []
        relevant = set(incident.initial_alert_entities) | set(incident.candidate_entry_entities)
        relevant.update(entity for event in incident.observations for entity in event.entity_ids)
        for entity_id in sorted(relevant):
            belief = assessment.entity_control_beliefs.get(entity_id)
            if belief is None or entity_id not in incident.graph.assets:
                continue
            width = (
                belief.upper_90 - belief.lower_90
                if belief.upper_90 is not None and belief.lower_90 is not None
                else 1.0
            )
            if width <= policy.wide_interval_threshold and belief.calibration_status is not CalibrationStatus.UNVALIDATED:
                continue
            node = incident.graph.assets[entity_id]
            entity_type = getattr(node, "resolved_entity_type", node.kind)
            action_type = (
                "step_up_authentication"
                if entity_type in {"account", "credential", "session", "token"}
                else "collect_additional_telemetry"
            )
            proposals.append(
                self._make_proposal(
                    incident,
                    assessment,
                    action_type=action_type,
                    target=entity_id,
                    explanation=(
                        "Reduce uncertainty before disruptive containment; retain both benign and malicious hypotheses."
                    ),
                    evidence_ids=belief.supporting_evidence,
                    reduction=0.0,
                    information_gain=self._binary_entropy(self._belief_estimate(belief)),
                    operational_impact=0.03,
                    dependencies=(),
                    preconditions=("read-only telemetry", "preserve evidence provenance"),
                    dry_run=f"Model a scoped {action_type.replace('_', ' ')} for {entity_id}.",
                    reversible=True,
                    ttl_seconds=1800,
                    rollback="Remove the temporary challenge or telemetry rule.",
                    verification_query=f"confirm new evidence was linked to {entity_id} with source provenance",
                    belief_entity_id=entity_id,
                )
            )
        return proposals

    def _decoy_proposal(
        self,
        incident: IncidentCase,
        assessment: Assessment,
        policy: TriagePolicy,
    ) -> ActionProposal | None:
        candidates = []
        for node_id, belief in assessment.entity_control_beliefs.items():
            node = incident.graph.assets[node_id]
            if node.crown_jewel or node.kind in {"external", "security_control", "person"}:
                continue
            probability = self._belief_estimate(belief)
            entropy = self._binary_entropy(probability)
            candidates.append((entropy, node_id))
        if not candidates:
            return None
        information_gain, host = max(candidates)
        return self._make_proposal(
            incident,
            assessment,
            action_type="deploy_internal_canary",
            target=f"decoy@{host}",
            explanation="Deploy a non-privileged canary with no production route; access sharply separates competing intrusion hypotheses.",
            evidence_ids=(),
            reduction=0.0,
            information_gain=information_gain,
            operational_impact=0.02,
            dependencies=(),
            preconditions=("no real privilege", "no crown-jewel route", "network egress blocked", "kill switch configured"),
            dry_run=f"Create an inert canary record on {host} with network_access=none.",
            reversible=True,
            ttl_seconds=policy.decoy_ttl_seconds,
            rollback="Delete the canary and its alert rule using the recorded deployment ID.",
            verification_query=f"confirm canary at {host} has zero privileges, zero egress, and an active expiry",
            belief_entity_id=host,
        )

    def _make_proposal(
        self,
        incident: IncidentCase,
        assessment: Assessment,
        *,
        action_type: str,
        target: str,
        explanation: str,
        evidence_ids: tuple[str, ...],
        reduction: float,
        information_gain: float,
        operational_impact: float,
        dependencies: tuple[str, ...],
        preconditions: tuple[str, ...],
        dry_run: str,
        reversible: bool,
        ttl_seconds: int | None,
        rollback: str,
        verification_query: str,
        belief_entity_id: str | None = None,
    ) -> ActionProposal:
        stable_key = hashlib.sha256(f"{incident.id}|{action_type}|{target}".encode("utf-8")).hexdigest()
        proposal_id = f"act-{stable_key[:12]}"
        control = assessment.entity_control_beliefs.get(belief_entity_id or target)
        supporting = tuple(
            sorted(
                set(evidence_ids)
                | (set(control.supporting_evidence) if control else set())
            )
        )
        contradicting = control.contradicting_evidence if control else ()
        width = (
            control.upper_90 - control.lower_90
            if control and control.upper_90 is not None and control.lower_90 is not None
            else None
        )
        status = control.calibration_status if control else assessment.calibration_status
        disruptive = action_type in {
            "rotate_secret",
            "revoke_session",
            "reduce_privilege",
            "microsegment",
            "microsegment_edge",
            "restrict_data_access",
            "restore_clean_version",
            "rebuild_trusted_artifact",
            "pin_known_good_package",
            "isolate_host",
            "quarantine_workload",
            "shutdown_service",
        }
        calibrated = assessment.expected_loss is not None
        risk_after = max(0.0, assessment.risk_loss_score - reduction + operational_impact)
        expected_after = (
            max(0.0, assessment.expected_loss - reduction + operational_impact)
            if assessment.expected_loss is not None
            else None
        )
        utility = reduction - operational_impact + 0.2 * information_gain
        return ActionProposal(
            id=proposal_id,
            incident_id=incident.id,
            action_type=action_type,
            target=target,
            explanation=explanation,
            evidence_ids=tuple(sorted(set(evidence_ids))),
            expected_risk_reduction=round(max(0.0, reduction), 4) if calibrated else None,
            expected_loss_after=round(expected_after, 4) if expected_after is not None else None,
            risk_reduction_score=round(max(0.0, reduction), 4),
            risk_score_after=round(risk_after, 4),
            information_gain=round(max(0.0, information_gain), 6),
            operational_impact=round(max(0.0, operational_impact), 4),
            affected_dependencies=tuple(sorted(set(dependencies))),
            preconditions=preconditions,
            dry_run_summary=dry_run,
            reversible=reversible,
            ttl_seconds=ttl_seconds,
            rollback=rollback,
            verification_query=verification_query,
            required_approval="authenticated_incident_responder",
            idempotency_key=stable_key,
            supporting_evidence=tuple(sorted(set(supporting))),
            contradicting_evidence=tuple(sorted(set(contradicting))),
            uncertainty_width=round(width, 6) if width is not None else None,
            lower_control_bound=control.lower_90 if control else None,
            calibration_status=status,
            utility=round(utility, 6),
            disruptive=disruptive,
        )

    @staticmethod
    def _rank(proposals: list[ActionProposal]) -> list[ActionProposal]:
        if not proposals:
            return []
        proposals.sort(
            key=lambda item: (
                -item.utility,
                (
                    item.expected_loss_after
                    if item.expected_loss_after is not None
                    else item.risk_score_after
                ),
                -item.information_gain,
                item.operational_impact,
                item.id,
            )
        )
        def residual(item: ActionProposal) -> float:
            return (
                item.expected_loss_after
                if item.expected_loss_after is not None
                else item.risk_score_after
            )

        best = residual(proposals[0])
        threshold = best * 1.05 if best > 0 else 0
        near = [item for item in proposals if residual(item) <= threshold]
        rest = [item for item in proposals if residual(item) > threshold]
        near.sort(key=lambda item: (-item.information_gain, not item.reversible, item.operational_impact, item.id))
        rest.sort(key=lambda item: (residual(item), -item.information_gain, item.operational_impact, item.id))
        return near + rest

    @staticmethod
    def _passes_disruption_gate(
        incident: IncidentCase,
        proposal: ActionProposal,
        policy: TriagePolicy,
    ) -> bool:
        if not proposal.disruptive:
            return True
        if not proposal.reversible:
            # Keep blocked recovery plans visible, but execution will reject
            # them and the UI labels their unmet precondition.
            return True
        if not proposal.evidence_ids and not proposal.supporting_evidence:
            return False
        if proposal.calibration_status is CalibrationStatus.UNVALIDATED:
            return False
        if (
            proposal.uncertainty_width is not None
            and proposal.uncertainty_width > policy.wide_interval_threshold
        ):
            return False

        target_id = proposal.target.split("->", 1)[-1]
        node = incident.graph.assets.get(target_id)
        if (
            proposal.action_type in {"isolate_host", "quarantine_workload", "shutdown_service"}
            and node is not None
            and (
                node.kind in {
                    "identity_service",
                    "database",
                    "security_control",
                    "network",
                    "dns",
                    "logging",
                    "control_plane",
                }
                or node.metadata.get("shared_critical_service")
            )
        ):
            return False
        lower = proposal.lower_control_bound
        if lower is None:
            return False
        if proposal.action_type in {"isolate_host", "quarantine_workload"}:
            return lower >= policy.host_lower_bound_gate
        return lower >= policy.session_lower_bound_gate

    @staticmethod
    def _set_belief_validity(
        incident: IncidentCase,
        target: str,
        validity: ValidityState,
    ) -> None:
        matching_ids = {
            item.id
            for item in incident.knowledge_items
            if item.id == target or item.subject == target
        }
        for item_id in matching_ids:
            incident.knowledge_validity[item_id] = validity
        assessment = incident.latest_assessment
        if assessment is None:
            return
        beliefs = tuple(
            replace(item, validity=validity)
            if item.item_id in matching_ids
            else item
            for item in assessment.beliefs
        )
        incident.latest_assessment = replace(assessment, beliefs=beliefs)
    def _apply_verified_effect(
        self,
        incident: IncidentCase,
        proposal: ActionProposal,
    ) -> None:
        invalidating_actions = {
            "rotate_secret",
            "revoke_session",
            "reduce_privilege",
            "microsegment",
            "microsegment_edge",
            "rotate_backend_endpoint",
            "pin_known_good_package",
        }
        if proposal.action_type in invalidating_actions:
            self._set_belief_validity(incident, proposal.target, ValidityState.INVALIDATED)
        assessment = incident.latest_assessment
        if assessment is not None:
            entity_beliefs = dict(assessment.entity_control_beliefs)
            if proposal.target in entity_beliefs:
                belief = entity_beliefs[proposal.target]
                calibrated = belief.posterior_mean is not None
                entity_beliefs[proposal.target] = replace(
                    belief,
                    raw_belief_score=0.0,
                    posterior_mean=0.0 if calibrated else None,
                    lower_90=0.0 if calibrated else None,
                    upper_90=0.0 if calibrated else None,
                    control_state=ControlState.CLEARED,
                )
                incident.entity_control_beliefs = entity_beliefs
            incident.latest_assessment = replace(
                assessment,
                phase=IncidentPhase.MONITORING,
                expected_loss=proposal.expected_loss_after,
                risk_loss_score=proposal.risk_score_after,
                entity_control_beliefs=entity_beliefs,
            )

    @staticmethod
    def _binary_entropy(probability: float) -> float:
        if probability <= 0 or probability >= 1:
            return 0.0
        return -(probability * math.log2(probability) + (1 - probability) * math.log2(1 - probability))

    @staticmethod
    def _affected_dependencies(graph: ContainmentGraph, target: str) -> tuple[str, ...]:
        if target not in graph.assets:
            return ()
        if hasattr(graph, "operational_dependents"):
            return tuple(sorted(graph.operational_dependents(target)))
        dependency = nx.DiGraph()
        dependency.add_nodes_from(graph.assets)
        dependency.add_edges_from(
            (edge.source, edge.target)
            for edge in graph.relationships
            if edge.relationship == "depends_on"
        )
        return tuple(sorted(nx.ancestors(dependency, target)))

    @staticmethod
    def _operational_impact(graph: ContainmentGraph, target: str) -> float:
        if target not in graph.assets:
            return 0.2
        node = graph.assets[target]
        dependency_count = len(TriageAgent._affected_dependencies(graph, target))
        return min(1.0, 0.7 * node.availability_requirement / 5 + 0.3 * min(1, dependency_count / 5))

    @staticmethod
    def _require_assessable(incident: IncidentCase) -> None:
        if incident.phase in {IncidentPhase.RESOLVED, IncidentPhase.ESCALATED}:
            raise TriageSafetyError(f"incident is {incident.phase.value}")
        age = (_utcnow() - incident.graph_snapshot_at).total_seconds()
        if age > incident.graph_snapshot_max_age_seconds:
            raise TriageSafetyError("infrastructure graph snapshot is stale")

    @staticmethod
    def _require_execution_ready(incident: IncidentCase) -> None:
        TriageAgent._require_assessable(incident)
        if not incident.evidence_preserved:
            raise TriageSafetyError("preserved evidence is required before execution")

    @staticmethod
    def _event(incident: IncidentCase, event_type: str, **details: Any) -> None:
        incident.action_events.append(
            {"event_type": event_type, "occurred_at": _utcnow().isoformat(), **details}
        )


def default_knowledge_items(graph: ContainmentGraph) -> tuple[KnowledgeItem, ...]:
    """Generate a useful fallback catalog when a vendor export has none."""
    kind_by_asset = {
        "person": KnowledgeKind.ENDPOINT,
        "account": KnowledgeKind.PRIVILEGE,
        "credential": KnowledgeKind.CREDENTIAL,
        "token": KnowledgeKind.SESSION,
        "session": KnowledgeKind.SESSION,
        "identity": KnowledgeKind.PRIVILEGE,
        "identity_service": KnowledgeKind.SESSION,
        "network": KnowledgeKind.ROUTE,
        "service": KnowledgeKind.ENDPOINT,
        "database": KnowledgeKind.DATA_OBJECT,
        "storage": KnowledgeKind.DATA_OBJECT,
        "saas": KnowledgeKind.SOURCE_CODE,
        "compute": KnowledgeKind.CREDENTIAL,
        "orchestrator": KnowledgeKind.CREDENTIAL,
        "software_package": KnowledgeKind.PACKAGE,
        "package": KnowledgeKind.PACKAGE,
        "process": KnowledgeKind.ENDPOINT,
        "workload": KnowledgeKind.CREDENTIAL,
        "resource": KnowledgeKind.DATA_OBJECT,
        "security_control": KnowledgeKind.DEFENSIVE_CONTROL,
        "device": KnowledgeKind.SESSION,
    }
    return tuple(
        KnowledgeItem(
            id=f"knowledge:{node.id}",
            kind=kind_by_asset.get(node.kind, KnowledgeKind.ENDPOINT),
            subject=node.id,
            exposed_by=(node.id,),
            discoverability=min(1.0, 0.2 + node.exposure / 6),
            sensitivity=min(1.0, max(node.data_sensitivity, node.privilege_level) / 5),
        )
        for node in graph.assets.values()
        if node.kind != "external"
    )


def incident_from_graph(
    graph: ContainmentGraph,
    *,
    incident_id: str | None = None,
    detected_entity: str | None = None,
    containment_belief: IncidentBelief | None = None,
    containment_plan: ContainmentPlan | None = None,
    graph_revision: str | None = None,
) -> IncidentCase:
    """Build a replayable incident and retain pre-containment model context."""
    triage = dict(graph.metadata.get("triage") or {})
    identifier = incident_id or f"incident-{graph.metadata.get('id', 'scenario')}"
    catalog = tuple(
        KnowledgeItem.from_dict(item)
        for item in triage.get("knowledge_items", ())
    )
    profiles = tuple(
        SensorProfile(
            source=str(item["source"]),
            event_type=str(item["event_type"]),
            true_positives=int(item.get("true_positives", 0)),
            false_positives=int(item.get("false_positives", 0)),
            true_negatives=int(item.get("true_negatives", 0)),
            false_negatives=int(item.get("false_negatives", 0)),
            calibration_status=str(
                item.get("calibration_status", "unvalidated")
            ),
            model_version=str(item.get("model_version", "sensor-v1")),
        )
        for item in triage.get("sensor_profiles", ())
    )

    def entity_list(value: Any) -> tuple[str, ...]:
        if isinstance(value, str):
            return (value,)
        return tuple(str(item) for item in value)

    default_detected = str(
        detected_entity
        or graph.metadata.get("default_detected")
        or graph.metadata.get("default_compromised")
        or next(iter(graph.assets))
    )
    initial_alert_entities = (
        (default_detected,)
        if detected_entity is not None
        else entity_list(
            triage.get(
                "initial_alert_entities",
                graph.metadata.get("initial_alert_entities", (default_detected,)),
            )
        )
    )
    if "candidate_entry_entities" in triage:
        candidate_entry_entities = entity_list(triage["candidate_entry_entities"])
    elif containment_belief is not None:
        candidate_entry_entities = tuple(
            entity_id
            for entity_id, probability in sorted(
                containment_belief.entry_probability.items(),
                key=lambda item: (-item[1], item[0]),
            )
            if probability >= 0.01
        )
    else:
        candidate_entry_entities = initial_alert_entities

    unknown = (
        set(initial_alert_entities) | set(candidate_entry_entities)
    ) - set(graph.assets)
    if unknown:
        raise ValueError(
            f"incident fixture references unknown alert entities: {sorted(unknown)}"
        )
    graph_payload = json.dumps(
        graph.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    incident = IncidentCase(
        id=identifier,
        graph=graph,
        knowledge_items=catalog or default_knowledge_items(graph),
        initial_alert_entities=initial_alert_entities,
        candidate_entry_entities=candidate_entry_entities,
        sensor_profiles=profiles,
        containment_belief=containment_belief,
        containment_plan=containment_plan,
        graph_revision=str(
            graph_revision
            or graph.metadata.get("revision")
            or graph.metadata.get("updated_at")
            or "fixture"
        ),
        graph_snapshot_sha256=hashlib.sha256(graph_payload).hexdigest(),
    )
    incident.integrity_findings.extend(
        DataIntegrityFinding.from_dict(item)
        for item in triage.get("integrity_findings", ())
    )
    return incident
