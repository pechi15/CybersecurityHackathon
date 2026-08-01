"""Supabase persistence adapter for redacted triage control-plane state."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping
from uuid import UUID

from .triage import IncidentCase


_FORBIDDEN_PAYLOAD_KEYS = frozenset(
    {
        "access_token",
        "refresh_token",
        "password",
        "secret",
        "credential",
        "private_key",
        "authorization",
        "raw_log",
        "raw_payload",
        "malware",
    }
)


def _reject_sensitive_payload(value: Any, path: str = "payload") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized = str(key).strip().lower()
            if normalized in _FORBIDDEN_PAYLOAD_KEYS:
                raise ValueError(f"{path} contains prohibited field {key!r}")
            _reject_sensitive_payload(child, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _reject_sensitive_payload(child, f"{path}[{index}]")


def _authenticated_approver_id(proposal: Any) -> str | None:
    if not proposal.approval_authenticated:
        if proposal.approved_by is not None or proposal.status.value != "proposed":
            raise ValueError(
                "non-proposed states require an authenticated Supabase approval"
            )
        return None
    try:
        return str(UUID(str(proposal.approved_by)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(
            "authenticated proposal approval requires a Supabase user UUID"
        ) from exc


def _iso(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


class SupabaseTriageStore:
    """Persist redacted case state inside one Supabase workspace.

    The supplied client is a trusted server-side client. Browser clients should
    use Supabase Auth and the schema's RLS policies; proposal approval must go
    through ``approve_triage_proposal`` rather than this adapter.
    """

    def __init__(self, client: Any, workspace_id: str):
        if not str(workspace_id).strip():
            raise ValueError("workspace_id must not be empty")
        self.client = client
        self.workspace_id = str(workspace_id).strip()

    def save_case(self, incident: IncidentCase) -> dict[str, int | str]:
        scenario_id = str(incident.graph.metadata.get("id", "")).strip()
        if not scenario_id:
            raise ValueError("incident graph requires a scenario id")
        self.client.table("triage_cases").upsert(
            {
                "workspace_id": self.workspace_id,
                "id": incident.id,
                "scenario_id": scenario_id,
                "phase": incident.phase.value,
                "initial_alert_entities": list(incident.initial_alert_entities),
                "candidate_entry_entities": list(incident.candidate_entry_entities),
                "entity_control_beliefs": {
                    entity_id: belief.to_dict()
                    for entity_id, belief in incident.entity_control_beliefs.items()
                },
                "incident_hypotheses": [
                    {
                        "id": item.id,
                        "label": item.label,
                        "target_entities": list(item.target_entities),
                        "raw_belief_score": item.raw_belief_score,
                        "posterior_mean": item.posterior_mean,
                        "calibration_status": item.calibration_status.value,
                        "supporting_evidence": list(item.supporting_evidence),
                        "contradicting_evidence": list(item.contradicting_evidence),
                        "attribution": item.attribution,
                    }
                    for item in incident.incident_hypotheses
                ],
                "evidence_preserved": incident.evidence_preserved,
                "containment_verified": incident.containment_verified,
                "containment_verification_evidence": list(
                    incident.containment_verification_evidence
                ),
                "evidence_checkpoint_uri": incident.evidence_checkpoint_uri,
                "evidence_checkpoint_sha256": incident.evidence_checkpoint_sha256,
                "graph_snapshot_at": _iso(incident.graph_snapshot_at),
                "graph_revision": incident.graph_revision,
                "graph_snapshot_sha256": incident.graph_snapshot_sha256,
                "active_cut_edges": [
                    list(edge) for edge in sorted(incident.active_cut_edges)
                ],
                "active_quarantined_nodes": sorted(
                    incident.active_quarantined_nodes
                ),
                "simulation_only": incident.simulation_only,
                "expected_loss": (
                    incident.latest_assessment.expected_loss
                    if incident.latest_assessment is not None
                    else None
                ),
            },
            on_conflict="workspace_id,id",
        ).execute()

        observation_rows = [
            self._scoped(self._observation_row(item))
            for item in incident.observations
        ]
        if observation_rows:
            self.client.table("triage_observations").upsert(
                observation_rows,
                on_conflict="workspace_id,incident_id,id",
            ).execute()

        knowledge_rows = [
            self._scoped(item) for item in self._knowledge_rows(incident)
        ]
        if knowledge_rows:
            self.client.table("triage_knowledge_items").upsert(
                knowledge_rows,
                on_conflict="workspace_id,incident_id,id",
            ).execute()

        proposal_rows = [
            self._scoped(self._proposal_row(item))
            for item in incident.proposals.values()
        ]
        if proposal_rows:
            self.client.table("triage_action_proposals").upsert(
                proposal_rows,
                on_conflict="workspace_id,incident_id,id",
            ).execute()

        if incident.latest_assessment is not None:
            snapshot = self._scoped(self._belief_snapshot_row(incident))
            self.client.table("triage_belief_snapshots").upsert(
                snapshot,
                on_conflict="workspace_id,incident_id,id",
            ).execute()

        event_rows = [
            self._scoped(self._action_event_row(incident.id, index, event))
            for index, event in enumerate(incident.action_events)
        ]
        if event_rows:
            self.client.table("triage_action_events").upsert(
                event_rows,
                on_conflict="workspace_id,incident_id,event_index",
                ignore_duplicates=True,
            ).execute()
        return {
            "workspace_id": self.workspace_id,
            "incident_id": incident.id,
            "observations": len(observation_rows),
            "knowledge_items": len(knowledge_rows),
            "proposals": len(proposal_rows),
            "action_events": len(event_rows),
        }

    def enqueue_analysis_job(
        self,
        incident_id: str,
        job_type: str,
        payload: Mapping[str, Any],
        idempotency_key: str,
    ) -> Any:
        """Enqueue a bounded, redacted analysis job through the service RPC."""
        if not incident_id.strip():
            raise ValueError("incident_id must not be empty")
        if not job_type.strip():
            raise ValueError("job_type must not be empty")
        if not idempotency_key.strip():
            raise ValueError("idempotency_key must not be empty")
        _reject_sensitive_payload(payload)
        normalized = json.loads(json.dumps(payload, sort_keys=True, default=str))
        encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
        payload_sha256 = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        response = self.client.rpc(
            "enqueue_triage_job",
            {
                "p_workspace_id": self.workspace_id,
                "p_incident_id": incident_id,
                "p_job_type": job_type,
                "p_payload": normalized,
                "p_payload_sha256": payload_sha256,
                "p_idempotency_key": idempotency_key,
            },
        ).execute()
        return response.data

    def _scoped(self, row: dict[str, Any]) -> dict[str, Any]:
        return {"workspace_id": self.workspace_id, **row}

    @staticmethod
    def _observation_row(observation: Any) -> dict[str, Any]:
        return {
            "incident_id": observation.incident_id,
            "id": observation.id,
            "observed_at": _iso(observation.observed_at),
            "source": observation.source,
            "event_type": observation.event_type,
            "entity_ids": list(observation.entity_ids),
            "confidence": observation.confidence,
            "severity": observation.severity,
            "evidence_uri": observation.evidence_uri,
            "payload_sha256": observation.payload_sha256,
            "metadata": observation.metadata,
            "correlation_id": observation.correlation_id,
            "polarity": observation.polarity.value,
            "quality": observation.quality,
            "behavioral": observation.behavioral,
            "deterministic": observation.deterministic,
            "explicit_clear": observation.explicit_clear,
            "signature_verified": observation.signature_verified,
        }

    @staticmethod
    def _knowledge_rows(incident: IncidentCase) -> list[dict[str, Any]]:
        beliefs = {
            item.item_id: item
            for item in (incident.latest_assessment.beliefs if incident.latest_assessment else ())
        }
        return [
            {
                "incident_id": incident.id,
                "id": item.id,
                "kind": item.kind.value,
                "subject": item.subject,
                "exposed_by": list(item.exposed_by),
                "discoverability": item.discoverability,
                "sensitivity": item.sensitivity,
                "learned_probability": (
                    beliefs[item.id].learned_probability if item.id in beliefs else 0
                ),
                "validity": beliefs[item.id].validity.value if item.id in beliefs else "unknown",
                "evidence_ids": list(beliefs[item.id].evidence_ids) if item.id in beliefs else [],
            }
            for item in incident.knowledge_items
        ]

    @staticmethod
    def _proposal_row(proposal: Any) -> dict[str, Any]:
        approver_id = _authenticated_approver_id(proposal)
        return {
            "incident_id": proposal.incident_id,
            "id": proposal.id,
            "action_type": proposal.action_type,
            "target": proposal.target,
            "explanation": proposal.explanation,
            "evidence_ids": list(proposal.evidence_ids),
            "expected_risk_reduction": proposal.expected_risk_reduction,
            "expected_loss_after": proposal.expected_loss_after,
            "information_gain": proposal.information_gain,
            "operational_impact": proposal.operational_impact,
            "affected_dependencies": list(proposal.affected_dependencies),
            "preconditions": list(proposal.preconditions),
            "dry_run_summary": proposal.dry_run_summary,
            "reversible": proposal.reversible,
            "ttl_seconds": proposal.ttl_seconds,
            "rollback": proposal.rollback,
            "verification_query": proposal.verification_query,
            "required_approval": proposal.required_approval,
            "idempotency_key": proposal.idempotency_key,
            "status": proposal.status.value,
            "approved_by": approver_id,
            "supporting_evidence": list(proposal.supporting_evidence),
            "contradicting_evidence": list(proposal.contradicting_evidence),
            "uncertainty_width": proposal.uncertainty_width,
            "lower_control_bound": proposal.lower_control_bound,
            "calibration_status": proposal.calibration_status.value,
            "utility": proposal.utility,
            "disruptive": proposal.disruptive,
            "approval_authenticated": approver_id is not None,
        }

    @staticmethod
    def _belief_snapshot_row(incident: IncidentCase) -> dict[str, Any]:
        assessment = incident.latest_assessment
        assert assessment is not None
        payload = [
            {
                "item_id": item.item_id,
                "probability": item.learned_probability,
                "validity": item.validity.value,
            }
            for item in assessment.beliefs
        ]
        encoded = json.dumps(
            {
                "knowledge": payload,
                "entities": {
                    entity_id: belief.to_dict()
                    for entity_id, belief in assessment.entity_control_beliefs.items()
                },
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        snapshot_id = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:24]
        return {
            "incident_id": incident.id,
            "id": snapshot_id,
            "phase": incident.phase.value,
            "expected_loss": assessment.expected_loss,
            "calibration_status": assessment.calibration_status.value,
            "model_version": assessment.model_version,
            "entity_control_beliefs": {
                entity_id: belief.to_dict()
                for entity_id, belief in assessment.entity_control_beliefs.items()
            },
            "incident_hypotheses": [
                {
                    "id": item.id,
                    "label": item.label,
                    "target_entities": list(item.target_entities),
                    "raw_belief_score": item.raw_belief_score,
                    "posterior_mean": item.posterior_mean,
                    "calibration_status": item.calibration_status.value,
                    "supporting_evidence": list(item.supporting_evidence),
                    "contradicting_evidence": list(item.contradicting_evidence),
                    "attribution": item.attribution,
                }
                for item in assessment.incident_hypotheses
            ],
            "beliefs": payload,
        }

    @staticmethod
    def _action_event_row(
        incident_id: str,
        event_index: int,
        event: dict[str, Any],
    ) -> dict[str, Any]:
        details = dict(event)
        event_type = str(details.pop("event_type"))
        occurred_at = str(details.pop("occurred_at"))
        return {
            "incident_id": incident_id,
            "event_index": event_index,
            "event_type": event_type,
            "occurred_at": occurred_at,
            "details": details,
        }
