from pathlib import Path

from scripts.triage_demo import run


ROOT = Path(__file__).parents[1]


def test_demo_exposes_safety_and_evidence_context() -> None:
    result = run(
        ROOT / "data" / "scenarios" / "identity_session_hijack.json"
    )

    assert result["simulation_only"] is True
    assert result["calibration_status"]
    assert result["entity_control_beliefs"]
    assert result["incident_hypotheses"]
    assert result["recommended_bundle"]

    proposals = result["proposals"]
    assert proposals
    assert all(item["preconditions"] for item in proposals)
    assert all(item["rollback"] for item in proposals)
    assert all(item["verification_query"] for item in proposals)
    assert all(
        not item["disruptive"]
        or item["evidence_ids"]
        or item["supporting_evidence"]
        for item in proposals
    )
