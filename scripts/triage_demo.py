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
        "expected_loss": assessment.expected_loss,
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
                "operational_impact": item.operational_impact,
                "reversible": item.reversible,
                "status": item.status.value,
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
