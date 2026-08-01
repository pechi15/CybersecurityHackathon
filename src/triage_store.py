"""Supabase persistence adapter for redacted triage control-plane state."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .triage import IncidentCase


def _iso(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


class SupabaseTriageStore:
    """Persist case state without uploading raw evidence or credentials."""

    def __init__(self, client: Any, workspace_id: str):
        if not str(workspace_id).strip():
            raise ValueError("workspace_id is required")
        self.client = client
        self.workspace_id = str(workspace_id)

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
                "detected_node": incident.compromised_node,
                "initial_alert_entities": [incident.compromised_node],
                "evidence_preserved": incident.evidence_preserved,
                "containment_verified": incident.containment_verified,
                "evidence_checkpoint_uri": incident.evidence_checkpoint_uri,
                "evidence_checkpoint_sha256": incident.evidence_checkpoint_sha256,
                "graph_snapshot_at": _iso(incident.graph_snapshot_at),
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
            self._observation_row(item, self.workspace_id)
            for item in incident.observations
        ]
        if observation_rows:
            self.client.table("triage_observations").upsert(
                observation_rows,
                on_conflict="workspace_id,incident_id,id",
            ).execute()

        knowledge_rows = self._knowledge_rows(incident)
        if knowledge_rows:
            self.client.table("triage_knowledge_items").upsert(
                knowledge_rows,
                on_conflict="workspace_id,incident_id,id",
            ).execute()

        proposal_rows = [self._proposal_row(item) for item in incident.proposals.values()]
        if proposal_rows:
            self.client.table("triage_action_proposals").upsert(
                proposal_rows,
                on_conflict="workspace_id,incident_id,id",
            ).execute()

        if incident.latest_assessment is not None:
            snapshot = self._belief_snapshot_row(incident)
            self.client.table("triage_belief_snapshots").upsert(
                snapshot,
                on_conflict="workspace_id,incident_id,id",
            ).execute()

        event_rows = [
            self._action_event_row(self.workspace_id, incident.id, index, event)
            for index, event in enumerate(incident.action_events)
        ]
        if event_rows:
            self.client.table("triage_action_events").upsert(
                event_rows,
                on_conflict="workspace_id,incident_id,event_index",
                ignore_duplicates=True,
            ).execute()
        return {
            "incident_id": incident.id,
            "observations": len(observation_rows),
            "knowledge_items": len(knowledge_rows),
            "proposals": len(proposal_rows),
            "action_events": len(event_rows),
        }

    @staticmethod
    def _observation_row(observation: Any, workspace_id: str) -> dict[str, Any]:
        return {
            "workspace_id": workspace_id,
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
        }

    def _knowledge_rows(self, incident: IncidentCase) -> list[dict[str, Any]]:
        beliefs = {
            item.item_id: item
            for item in (incident.latest_assessment.beliefs if incident.latest_assessment else ())
        }
        return [
            {
                "workspace_id": self.workspace_id,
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

    def _proposal_row(self, proposal: Any) -> dict[str, Any]:
        return {
            "workspace_id": self.workspace_id,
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
            "approved_by": proposal.approved_by,
        }

    def _belief_snapshot_row(self, incident: IncidentCase) -> dict[str, Any]:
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
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        snapshot_id = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:24]
        return {
            "workspace_id": self.workspace_id,
            "incident_id": incident.id,
            "id": snapshot_id,
            "phase": incident.phase.value,
            "expected_loss": assessment.expected_loss,
            "node_compromise_probability": assessment.node_compromise_probability,
            "beliefs": payload,
        }

    @staticmethod
    def _action_event_row(
        workspace_id: str,
        incident_id: str,
        event_index: int,
        event: dict[str, Any],
    ) -> dict[str, Any]:
        details = dict(event)
        event_type = str(details.pop("event_type"))
        occurred_at = str(details.pop("occurred_at"))
        return {
            "workspace_id": workspace_id,
            "incident_id": incident_id,
            "event_index": event_index,
            "event_type": event_type,
            "occurred_at": occurred_at,
            "details": details,
        }
