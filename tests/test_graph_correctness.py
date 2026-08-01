from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from src.graph_engine import ContainmentGraph, StaleGraphSnapshotError
from src.models import AssetNode, Relationship


def _node(
    node_id: str,
    *,
    kind: str = "service",
    crown_jewel: bool = False,
    compromise_confidence: float = 0.0,
    metadata: dict | None = None,
) -> AssetNode:
    return AssetNode(
        id=node_id,
        name=node_id.replace("-", " ").title(),
        kind=kind,
        business_function="test",
        business_criticality=3,
        data_sensitivity=3,
        availability_requirement=3,
        irreplaceability=2,
        privilege_level=2,
        vulnerability_score=5,
        exposure=2,
        compromise_confidence=compromise_confidence,
        crown_jewel=crown_jewel,
        metadata=metadata or {},
    )


def test_dependency_outage_follows_reverse_consumer_provider_edges() -> None:
    graph = ContainmentGraph(
        [_node("frontend"), _node("api"), _node("database", kind="database")],
        [
            Relationship("frontend", "api", "depends_on", attack_probability=0),
            Relationship("api", "database", "depends_on", attack_probability=0),
        ],
    )

    assert graph.operational_dependents("database") == {"frontend", "api"}
    assert graph.operational_dependents("frontend") == set()
    assert graph.outage_impact(
        "database", {"frontend": 10, "api": 20, "database": 30}
    ) == {
        "provider": "database",
        "affected_entities": ["api", "database", "frontend"],
        "total_impact": 60.0,
    }


def test_dependency_centrality_ignores_attack_edges() -> None:
    nodes = [_node("internet", kind="external"), _node("service"), _node("database")]
    dependency = Relationship("service", "database", "depends_on")
    baseline = ContainmentGraph(nodes, [dependency])
    with_attack_edge = ContainmentGraph(
        nodes,
        [
            dependency,
            Relationship(
                "internet", "database", "can_connect_to", attack_probability=0.9
            ),
        ],
    )

    assert baseline.dependency_influence() == with_attack_edge.dependency_influence()


def test_attack_importance_business_impact_and_compromise_evidence_are_separate() -> None:
    low_evidence = _node(
        "low-evidence",
        compromise_confidence=0.0,
        metadata={"attack_likelihood": 0.9},
    )
    high_evidence = _node(
        "high-evidence",
        compromise_confidence=1.0,
        metadata={"attack_likelihood": 0.9},
    )
    graph = ContainmentGraph([low_evidence, high_evidence], [])

    assert graph.attack_likelihood_scores() == {
        "low-evidence": 0.9,
        "high-evidence": 0.9,
    }
    assert graph.attack_importance_scores()["low-evidence"] == 90
    assert graph.business_impact_scores()["low-evidence"] == graph.business_impact_scores()[
        "high-evidence"
    ]
    assert graph.compromise_evidence_scores() == {
        "low-evidence": 0.0,
        "high-evidence": 1.0,
    }
    rows = {row["id"]: row for row in graph.node_rows()}
    assert rows["low-evidence"]["importance"] == 90
    assert rows["low-evidence"]["business_impact"] != rows["low-evidence"]["importance"]


def test_expected_asset_loss_counts_each_controlled_entity_once() -> None:
    graph = ContainmentGraph([_node("api"), _node("database")], [])

    loss = graph.expected_asset_loss(
        {
            "api": {"posterior_mean": 0.25},
            "database": {"posterior_mean": 0.5},
        },
        impacts={"api": 40, "database": 100},
    )

    assert loss == 60
    # An unvalidated raw score is not silently re-labelled as a probability.
    assert graph.expected_asset_loss(
        {"api": {"raw_score": 99, "posterior_mean": None}}, impacts={"api": 40}
    ) == 0


def test_stale_or_missing_snapshot_refuses_high_confidence_decision() -> None:
    now = datetime(2026, 8, 1, 12, tzinfo=timezone.utc)
    graph = ContainmentGraph(
        [_node("api")],
        [],
        metadata={"snapshot_at": (now - timedelta(hours=2)).isoformat()},
    )

    assert graph.is_snapshot_stale(3600, now=now)
    with pytest.raises(StaleGraphSnapshotError, match="stale"):
        graph.require_fresh_snapshot(3600, now=now)

    missing = ContainmentGraph([_node("api")], [])
    assert missing.is_snapshot_stale(3600, now=now)
    with pytest.raises(StaleGraphSnapshotError, match="missing"):
        missing.require_fresh_snapshot(3600, now=now)


def _critical_service_graph() -> ContainmentGraph:
    return ContainmentGraph(
        [
            _node("session", kind="session"),
            _node("gateway", kind="network"),
            _node("database", kind="database", crown_jewel=True),
        ],
        [
            Relationship(
                "session",
                "gateway",
                "authenticates_to",
                attack_probability=0.9,
                blockable=True,
                disruption_cost=0.5,
                description="Revoke the affected session",
            ),
            Relationship(
                "gateway",
                "database",
                "can_connect_to",
                attack_probability=0.8,
                blockable=True,
                disruption_cost=0.5,
                description="Shutdown database access globally",
            ),
        ],
    )


def test_bundle_prefers_scoped_session_control_over_critical_service_action() -> None:
    graph = _critical_service_graph()
    bundle = graph.containment_action_bundle(
        "session", max_actions=3, operational_budget=1.5
    )

    assert len(bundle) == 1
    assert bundle[0]["kind"] == "edge"
    assert bundle[0]["target"] == "gateway"
    assert bundle[0]["automatic_allowed"] is True
    assert all(action.get("target") != "database" for action in bundle)


def test_path_coverage_bundle_prefers_scoped_session_control() -> None:
    bundle = _critical_service_graph().path_coverage_action_bundle(
        "session", max_actions=3, operational_budget=1.5
    )

    assert len(bundle) == 1
    assert bundle[0]["action_type"] == "revoke_session"
    assert bundle[0]["target"] == "gateway"
    assert bundle[0]["automatic_allowed"] is True
    assert all(action["target"] != "database" for action in bundle)


def test_separate_views_preserve_success_probability_and_quarantine_cost() -> None:
    source = _node("source", kind="device")
    target = AssetNode(
        **{
            **_node("target", crown_jewel=True).__dict__,
            "quarantine_cost": 2.75,
        }
    )
    relationship = Relationship(
        "source", "target", "can_connect_to", attack_probability=0.73
    )
    graph = ContainmentGraph([source, target], [relationship])

    selected = graph.attack_graph()["source"]["target"]["relationship"]
    assert selected is relationship
    assert selected.success_probability == pytest.approx(0.73)
    assert graph.assets["target"].operational_quarantine_cost == pytest.approx(2.75)
