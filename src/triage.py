"""Deterministic post-containment triage, response planning, and simulation.

The module deliberately separates assessment from execution.  It does not
contain network clients or production credentials; live response connectors
must implement ``ResponseExecutor`` and are still gated by incident state and
explicit analyst approval.
"""

from __future__ import annotations

import hashlib
import math
import re
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Mapping, Protocol, Sequence
from urllib.parse import urlparse

import networkx as nx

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
    if parsed.scheme not in {"azure", "https", "fixture"}:
        raise ValueError("evidence_uri must use azure://, fixture://, or https://")
    if parsed.scheme == "https" and not parsed.netloc.endswith(".blob.core.windows.net"):
        raise ValueError("https evidence must point to Azure Blob Storage")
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
class Assessment:
    incident_id: str
    phase: IncidentPhase
    beliefs: tuple[AttackerKnowledgeBelief, ...]
    node_compromise_probability: dict[str, float]
    timeline: tuple[TimelineEvent, ...]
    integrity_findings: tuple[DataIntegrityFinding, ...]
    expected_loss: float


@dataclass(frozen=True)
class ActionProposal:
    id: str
    incident_id: str
    action_type: str
    target: str
    explanation: str
    evidence_ids: tuple[str, ...]
    expected_risk_reduction: float
    expected_loss_after: float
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
    min_knowledge_probability: float = 0.25
    allow_internal_decoys: bool = True
    decoy_ttl_seconds: int = 3600


@dataclass
class IncidentCase:
    id: str
    graph: ContainmentGraph
    compromised_node: str
    knowledge_items: tuple[KnowledgeItem, ...]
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

    def verify_containment(self, incident_id: str, *, verified: bool) -> None:
        incident = self.store.get(incident_id)
        if not incident.evidence_preserved:
            raise TriageSafetyError("preserve evidence before verifying containment")
        incident.containment_verified = verified
        incident.phase = (
            IncidentPhase.ASSESSING if verified else IncidentPhase.CONTAINED_PENDING_EVIDENCE
        )
        self._event(incident, "containment_verified" if verified else "containment_unverified")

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
            if observation.id in known:
                continue
            incident.observations.append(observation)
            known.add(observation.id)
            accepted += 1
            if observation.event_type == "containment_escape":
                incident.containment_verified = False
                incident.phase = IncidentPhase.CONTAINED_PENDING_EVIDENCE
                self._event(incident, "containment_escape", observation_id=observation.id)
        incident.observations.sort(key=lambda item: (item.observed_at, item.id))
        return accepted

    def assess(self, incident_id: str) -> Assessment:
        incident = self.store.get(incident_id)
        self._require_triage_ready(incident)
        incident.phase = IncidentPhase.ASSESSING
        compromise = self._node_compromise_probabilities(incident)
        beliefs = tuple(
            self._knowledge_belief(item, incident, compromise)
            for item in incident.knowledge_items
        )
        timeline = tuple(
            TimelineEvent(
                item.observed_at,
                item.id,
                f"{item.event_type.replace('_', ' ').title()} on {', '.join(item.entity_ids)}",
                EVENT_TACTICS.get(item.event_type, "Unknown"),
            )
            for item in incident.observations
        )
        importance = incident.graph.importance_scores()
        expected_loss = sum(
            belief.learned_probability
            * max(importance.get(asset, 0.0) for asset in belief.exposed_by)
            * next(item.sensitivity for item in incident.knowledge_items if item.id == belief.item_id)
            for belief in beliefs
        )
        assessment = Assessment(
            incident.id,
            IncidentPhase.ASSESSING,
            beliefs,
            compromise,
            timeline,
            tuple(incident.integrity_findings),
            round(expected_loss, 4),
        )
        incident.latest_assessment = assessment
        self._event(incident, "assessment_completed", expected_loss=assessment.expected_loss)
        return assessment

    def propose(
        self,
        incident_id: str,
        policy: TriagePolicy | None = None,
    ) -> list[ActionProposal]:
        incident = self.store.get(incident_id)
        self._require_triage_ready(incident)
        policy = policy or TriagePolicy()
        incident.simulation_only = policy.simulation_only
        assessment = incident.latest_assessment or self.assess(incident_id)
        candidates: list[ActionProposal] = []
        for belief in assessment.beliefs:
            if belief.learned_probability < policy.min_knowledge_probability:
                continue
            candidates.append(self._proposal_for_belief(incident, assessment, belief, policy))
        for finding in assessment.integrity_findings:
            candidates.append(self._restore_proposal(incident, assessment, finding))
        candidates.extend(self._containment_edge_proposals(incident, assessment))
        if policy.allow_internal_decoys:
            decoy = self._decoy_proposal(incident, assessment, policy)
            if decoy:
                candidates.append(decoy)

        unique: dict[tuple[str, str], ActionProposal] = {}
        for proposal in candidates:
            key = (proposal.action_type, proposal.target)
            current = unique.get(key)
            if current is None or proposal.expected_loss_after < current.expected_loss_after:
                unique[key] = proposal
        all_ranked = self._rank(list(unique.values()))
        ranked = all_ranked[: policy.max_actions]
        if policy.allow_internal_decoys and policy.max_actions > 0:
            decoy = next(
                (item for item in all_ranked if item.action_type == "deploy_internal_canary"),
                None,
            )
            if decoy is not None and decoy not in ranked:
                ranked = [*ranked[:-1], decoy]
        incident.proposals = {item.id: item for item in ranked}
        incident.phase = IncidentPhase.AWAITING_APPROVAL
        self._event(incident, "proposals_created", count=len(ranked))
        return ranked

    def approve(self, incident_id: str, proposal_id: str, analyst: str) -> ActionProposal:
        incident = self.store.get(incident_id)
        self._require_triage_ready(incident)
        if incident.phase is not IncidentPhase.AWAITING_APPROVAL:
            raise TriageSafetyError("incident is not awaiting approval")
        if not analyst.strip():
            raise ValueError("analyst identity is required")
        proposal = incident.proposals[proposal_id]
        approved = replace(proposal, status=ProposalStatus.APPROVED, approved_by=analyst.strip())
        incident.proposals[proposal_id] = approved
        self._event(incident, "action_approved", proposal_id=proposal_id, analyst=analyst.strip())
        return approved

    def dry_run(self, incident_id: str, proposal_id: str) -> ExecutionPreview:
        incident = self.store.get(incident_id)
        self._require_triage_ready(incident)
        return self.executor.dry_run(incident.proposals[proposal_id])

    def execute(self, incident_id: str, proposal_id: str) -> ActionResult:
        incident = self.store.get(incident_id)
        self._require_triage_ready(incident)
        proposal = incident.proposals[proposal_id]
        if proposal.status is not ProposalStatus.APPROVED:
            raise TriageSafetyError("explicit analyst approval is required")
        if not proposal.reversible:
            raise TriageSafetyError("non-reversible or blocked actions are recommendation-only in v1")
        if incident.simulation_only and not getattr(self.executor, "simulation_only", False):
            raise TriageSafetyError("incident policy permits simulation execution only")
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
        self._require_triage_ready(incident)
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

    def resolve(self, incident_id: str, analyst: str) -> None:
        incident = self.store.get(incident_id)
        if incident.phase is not IncidentPhase.MONITORING:
            raise TriageSafetyError("an incident can only be resolved from monitoring")
        if not analyst.strip():
            raise ValueError("analyst identity is required")
        incident.phase = IncidentPhase.RESOLVED
        self._event(incident, "incident_resolved", analyst=analyst.strip())

    @staticmethod
    def greedy_bundle(
        proposals: Sequence[ActionProposal],
        *,
        max_actions: int = 3,
        operational_budget: float = 1.5,
    ) -> tuple[ActionProposal, ...]:
        """Select a small explainable bundle under an operational-impact budget."""
        selected: list[ActionProposal] = []
        spent = 0.0
        remaining = list(proposals)
        while remaining and len(selected) < max_actions:
            affordable = [item for item in remaining if spent + item.operational_impact <= operational_budget]
            if not affordable:
                break
            choice = max(
                affordable,
                key=lambda item: (
                    item.expected_risk_reduction / max(item.operational_impact, 0.05),
                    item.information_gain,
                    item.reversible,
                ),
            )
            selected.append(choice)
            spent += choice.operational_impact
            remaining.remove(choice)
        return tuple(selected)

    def _node_compromise_probabilities(self, incident: IncidentCase) -> dict[str, float]:
        graph = incident.graph.attack_graph()
        sources = {
            node_id: max(node.compromise_confidence, 0.95 if node_id == incident.compromised_node else 0.0)
            for node_id, node in incident.graph.assets.items()
            if node.compromise_confidence > 0 or node_id == incident.compromised_node
        }
        probabilities: dict[str, float] = {}
        for target in incident.graph.assets:
            contributions: list[float] = []
            for source, source_probability in sources.items():
                if source == target:
                    contributions.append(source_probability)
                    continue
                if not nx.has_path(graph, source, target):
                    continue
                for path in nx.all_simple_paths(graph, source, target, cutoff=8):
                    path_probability = source_probability
                    for left, right in zip(path, path[1:]):
                        path_probability *= graph[left][right]["relationship"].attack_probability
                    contributions.append(path_probability)
            direct_evidence = [
                observation.confidence
                for observation in incident.observations
                if target in observation.entity_ids and observation.event_type != "containment_escape"
            ]
            probabilities[target] = round(self._noisy_or([*contributions, *direct_evidence]), 6)
        return probabilities

    def _knowledge_belief(
        self,
        item: KnowledgeItem,
        incident: IncidentCase,
        compromise: Mapping[str, float],
    ) -> AttackerKnowledgeBelief:
        candidates = [compromise.get(asset, 0.0) * item.discoverability for asset in item.exposed_by]
        evidence: list[str] = []
        for observation in incident.observations:
            if not set(observation.entity_ids).intersection(item.exposed_by):
                continue
            kinds = EVENT_KNOWLEDGE_KINDS.get(observation.event_type, set())
            if item.kind not in kinds:
                continue
            duration = max(0.0, float(observation.metadata.get("duration_seconds", 300)))
            duration_factor = 1 - math.exp(-duration / 300)
            candidates.append(observation.confidence * duration_factor)
            evidence.append(observation.id)
        return AttackerKnowledgeBelief(
            item.id,
            item.kind,
            item.subject,
            round(self._noisy_or(candidates), 6),
            ValidityState.VALID,
            tuple(sorted(evidence)),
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
        importance = incident.graph.importance_scores().get(belief.subject, 50.0) / 100
        reduction = min(assessment.expected_loss, belief.learned_probability * importance * effectiveness * 100)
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
            preconditions=("evidence preserved", "containment verified", "scoped target exists"),
            dry_run=f"Model {action_type} on {belief.subject}; preserve monitoring and test rollback.",
            reversible=True,
            ttl_seconds=None,
            rollback=f"Restore the prior validated configuration for {belief.subject}.",
            verification_query=f"confirm {action_type} status and no use of the invalidated access for {belief.subject}",
        )

    def _restore_proposal(
        self,
        incident: IncidentCase,
        assessment: Assessment,
        finding: DataIntegrityFinding,
    ) -> ActionProposal:
        ready = bool(finding.clean_version_uri and finding.evidence_copy_preserved)
        reduction = assessment.expected_loss * (0.35 if ready else 0.05)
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
                "evidence preserved",
                "containment verified",
                "clean version available" if ready else "BLOCKED: clean version or evidence copy missing",
            ),
            dry_run=f"Compare {finding.path} against the trusted digest and create a new restore namespace.",
            reversible=ready,
            ttl_seconds=None,
            rollback="Switch consumers back to the preserved pre-restore namespace.",
            verification_query=f"verify manifest root and application reads for {finding.subject}",
        )

    def _containment_edge_proposals(
        self, incident: IncidentCase, assessment: Assessment
    ) -> list[ActionProposal]:
        proposals: list[ActionProposal] = []
        for action in incident.graph.containment_actions(incident.compromised_node, limit=3):
            target = str(action["target"])
            reduction = assessment.expected_loss * float(action["coverage_percent"]) / 100 * 0.5
            explanation = str(
                action.get("reason")
                or action.get("action")
                or f"Block the directed edge {action['source']}->{target}."
            )
            proposals.append(
                self._make_proposal(
                    incident,
                    assessment,
                    action_type="microsegment_edge",
                    target=f"{action['source']}->{target}",
                    explanation=explanation,
                    evidence_ids=tuple(item.id for item in incident.observations if set(item.entity_ids) & {action["source"], target}),
                    reduction=reduction,
                    information_gain=0.01,
                    operational_impact=min(1.0, float(action["disruption_cost"]) / 5),
                    dependencies=self._affected_dependencies(incident.graph, target),
                    preconditions=("evidence preserved", "containment verified", "telemetry route preserved"),
                    dry_run=f"Remove only the modeled {action['source']} to {target} attack edge.",
                    reversible=True,
                    ttl_seconds=3600,
                    rollback="Remove the temporary deny rule after verification.",
                    verification_query=f"confirm blocked attempts from {action['source']} to {target}",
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
        for node_id, probability in assessment.node_compromise_probability.items():
            node = incident.graph.assets[node_id]
            if node.crown_jewel or node.kind in {"external", "security_control"}:
                continue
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
    ) -> ActionProposal:
        stable_key = hashlib.sha256(f"{incident.id}|{action_type}|{target}".encode("utf-8")).hexdigest()
        proposal_id = f"act-{stable_key[:12]}"
        return ActionProposal(
            proposal_id,
            incident.id,
            action_type,
            target,
            explanation,
            tuple(sorted(set(evidence_ids))),
            round(max(0.0, reduction), 4),
            round(max(0.0, assessment.expected_loss - reduction + operational_impact), 4),
            round(max(0.0, information_gain), 6),
            round(max(0.0, operational_impact), 4),
            tuple(sorted(set(dependencies))),
            preconditions,
            dry_run,
            reversible,
            ttl_seconds,
            rollback,
            verification_query,
            "analyst",
            stable_key,
        )

    @staticmethod
    def _rank(proposals: list[ActionProposal]) -> list[ActionProposal]:
        if not proposals:
            return []
        proposals.sort(key=lambda item: item.expected_loss_after)
        best = proposals[0].expected_loss_after
        threshold = best * 1.05 if best > 0 else 0
        near = [item for item in proposals if item.expected_loss_after <= threshold]
        rest = [item for item in proposals if item.expected_loss_after > threshold]
        near.sort(key=lambda item: (-item.information_gain, not item.reversible, item.operational_impact, item.id))
        rest.sort(key=lambda item: (item.expected_loss_after, -item.information_gain, item.operational_impact, item.id))
        return near + rest

    @staticmethod
    def _set_belief_validity(
        incident: IncidentCase,
        target: str,
        validity: ValidityState,
    ) -> None:
        assessment = incident.latest_assessment
        if assessment is None:
            return
        beliefs = tuple(
            replace(item, validity=validity) if item.subject == target else item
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
            incident.latest_assessment = replace(
                assessment,
                phase=IncidentPhase.MONITORING,
                expected_loss=proposal.expected_loss_after,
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
        return tuple(sorted(nx.descendants(nx.DiGraph(graph.graph), target)))

    @staticmethod
    def _operational_impact(graph: ContainmentGraph, target: str) -> float:
        if target not in graph.assets:
            return 0.2
        node = graph.assets[target]
        dependency_count = len(nx.descendants(nx.DiGraph(graph.graph), target))
        return min(1.0, 0.7 * node.availability_requirement / 5 + 0.3 * min(1, dependency_count / 5))

    @staticmethod
    def _require_triage_ready(incident: IncidentCase) -> None:
        if not incident.evidence_preserved or not incident.containment_verified:
            raise TriageSafetyError("triage actions require preserved evidence and verified containment")
        if incident.phase in {IncidentPhase.RESOLVED, IncidentPhase.ESCALATED}:
            raise TriageSafetyError(f"incident is {incident.phase.value}")
        age = (_utcnow() - incident.graph_snapshot_at).total_seconds()
        if age > incident.graph_snapshot_max_age_seconds:
            raise TriageSafetyError("infrastructure graph snapshot is stale")

    @staticmethod
    def _event(incident: IncidentCase, event_type: str, **details: Any) -> None:
        incident.action_events.append(
            {"event_type": event_type, "occurred_at": _utcnow().isoformat(), **details}
        )


def default_knowledge_items(graph: ContainmentGraph) -> tuple[KnowledgeItem, ...]:
    """Generate a useful fallback catalog when a vendor export has none."""
    kind_by_asset = {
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


def incident_from_graph(graph: ContainmentGraph, *, incident_id: str | None = None) -> IncidentCase:
    """Build a replayable incident from a scenario's optional ``triage`` fixture."""
    triage = dict(graph.metadata.get("triage") or {})
    identifier = incident_id or f"incident-{graph.metadata.get('id', 'scenario')}"
    catalog = tuple(KnowledgeItem.from_dict(item) for item in triage.get("knowledge_items", ()))
    incident = IncidentCase(
        id=identifier,
        graph=graph,
        compromised_node=str(graph.metadata.get("default_compromised", next(iter(graph.assets)))),
        knowledge_items=catalog or default_knowledge_items(graph),
    )
    incident.integrity_findings.extend(
        DataIntegrityFinding.from_dict(item) for item in triage.get("integrity_findings", ())
    )
    return incident
