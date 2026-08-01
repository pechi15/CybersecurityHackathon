"""Run a complete post-containment assessment without external mutations."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))

from src import ContainmentGraph  # noqa: E402
from src.triage import (  # noqa: E402
    InMemoryCaseStore,
    TriageAgent,
    TriagePolicy,
    incident_from_graph,
)
from src.triage_integrations import FixtureSignalSource  # noqa: E402


def run(path: Path) -> dict[str, object]:
    graph = ContainmentGraph.from_json(path)
    incident = incident_from_graph(graph)
    store = InMemoryCaseStore()
    store.add(incident)
    agent = TriageAgent(store)
    snapshot = json.dumps(graph.to_dict(), sort_keys=True).encode("utf-8")
    agent.preserve_evidence(
        incident.id,
        f"fixture://evidence/{incident.id}",
        hashlib.sha256(snapshot).hexdigest(),
    )
    agent.verify_containment(incident.id, verified=True)
    events = (graph.metadata.get("triage") or {}).get("observations", ())
    agent.ingest(incident.id, FixtureSignalSource(incident.id, events).fetch())
    assessment = agent.assess(incident.id)
    proposals = agent.propose(incident.id, TriagePolicy(max_actions=8))
    return {
        "incident_id": incident.id,
        "phase": incident.phase.value,
        "simulation_only": incident.simulation_only,
        "calibration_status": assessment.calibration_status.value,
        "expected_loss": assessment.expected_loss,
        "risk_loss_score": assessment.risk_loss_score,
        "recommended_bundle": list(incident.recommended_bundle),
        "entity_control_beliefs": {
            entity_id: {
                "raw_belief_score": belief.raw_belief_score,
                "posterior_mean": belief.posterior_mean,
                "lower_90": belief.lower_90,
                "upper_90": belief.upper_90,
                "calibration_status": belief.calibration_status.value,
                "control_state": belief.control_state.value,
                "supporting_evidence": belief.supporting_evidence,
                "contradicting_evidence": belief.contradicting_evidence,
            }
            for entity_id, belief in assessment.entity_control_beliefs.items()
        },
        "incident_hypotheses": [
            {
                "id": item.id,
                "label": item.label,
                "target_entities": item.target_entities,
                "raw_belief_score": item.raw_belief_score,
                "posterior_mean": item.posterior_mean,
                "calibration_status": item.calibration_status.value,
                "attribution": item.attribution,
                "supporting_evidence": item.supporting_evidence,
                "contradicting_evidence": item.contradicting_evidence,
            }
            for item in assessment.incident_hypotheses
        ],
        "knowledge": [
            {
                "item_id": item.item_id,
                "kind": item.kind.value,
                "subject": item.subject,
                "learned_probability": item.learned_probability,
                "validity": item.validity.value,
                "evidence_ids": item.evidence_ids,
            }
            for item in assessment.beliefs
        ],
        "integrity_findings": [item.id for item in assessment.integrity_findings],
        "proposals": [
            {
                "id": item.id,
                "action": item.action_type,
                "target": item.target,
                "risk_reduction": item.expected_risk_reduction,
                "risk_reduction_score": item.risk_reduction_score,
                "operational_impact": item.operational_impact,
                "reversible": item.reversible,
                "disruptive": item.disruptive,
                "status": item.status.value,
                "calibration_status": item.calibration_status.value,
                "evidence_ids": item.evidence_ids,
                "supporting_evidence": item.supporting_evidence,
                "contradicting_evidence": item.contradicting_evidence,
                "uncertainty_width": item.uncertainty_width,
                "lower_control_bound": item.lower_control_bound,
                "affected_dependencies": item.affected_dependencies,
                "preconditions": item.preconditions,
                "rollback": item.rollback,
                "verification_query": item.verification_query,
            }
            for item in proposals
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.scenario), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
