from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from src import ContainmentGraph
from src.integrity import IntegrityManifest, compare_manifests
from src.compromise_inference import CalibrationStatus, SensorProfile
from src.triage import (
    ActionResult,
    DataIntegrityFinding,
    IncidentCase,
    IncidentPhase,
    InMemoryCaseStore,
    KnowledgeItem,
    KnowledgeKind,
    Observation,
    ProposalStatus,
    TriageAgent,
    TriagePolicy,
    TriageSafetyError,
    VerificationResult,
)
from src.triage_integrations import (
    FixtureSignalSource,
    LocalMonteCarloBackend,
    ModalAnalysisContract,
)


DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


@pytest.fixture
def graph() -> ContainmentGraph:
    return ContainmentGraph.from_dict(
        {
            "scenario": {
                "id": "triage-test",
                "default_compromised": "workstation",
                "triage": {"prior_calibration_status": "synthetic-calibrated"},
            },
            "nodes": [
                {
                    "id": "workstation",
                    "name": "Workstation",
                    "kind": "device",
                    "business_function": "Engineering",
                    "business_criticality": 2,
                    "data_sensitivity": 2,
                    "availability_requirement": 2,
                    "irreplaceability": 1,
                    "privilege_level": 2,
                    "compromise_confidence": 0.9,
                },
                {
                    "id": "api",
                    "name": "API",
                    "kind": "service",
                    "business_function": "Product",
                    "business_criticality": 4,
                    "data_sensitivity": 3,
                    "availability_requirement": 4,
                    "irreplaceability": 3,
                    "privilege_level": 3,
                },
                {
                    "id": "database",
                    "name": "Database",
                    "kind": "database",
                    "business_function": "Product",
                    "business_criticality": 5,
                    "data_sensitivity": 5,
                    "availability_requirement": 5,
                    "irreplaceability": 5,
                    "privilege_level": 4,
                    "crown_jewel": True,
                },
                {
                    "id": "monitoring",
                    "name": "Monitoring",
                    "kind": "security_control",
                    "business_function": "Security",
                    "business_criticality": 4,
                    "data_sensitivity": 3,
                    "availability_requirement": 5,
                    "irreplaceability": 4,
                    "privilege_level": 4,
                },
            ],
            "edges": [
                {
                    "source": "workstation",
                    "target": "api",
                    "relationship": "authenticates_to",
                    "attack_probability": 0.6,
                    "blockable": True,
                    "disruption_cost": 1,
                    "calibration_status": "synthetic-calibrated",
                },
                {
                    "source": "api",
                    "target": "database",
                    "relationship": "can_connect_to",
                    "attack_probability": 0.7,
                    "blockable": True,
                    "disruption_cost": 4,
                    "calibration_status": "synthetic-calibrated",
                },
                {
                    "source": "api",
                    "target": "monitoring",
                    "relationship": "reports_to",
                    "attack_probability": 0,
                    "blockable": False,
                    "disruption_cost": 5,
                },
            ],
        }
    )


@pytest.fixture
def incident(graph: ContainmentGraph) -> IncidentCase:
    return IncidentCase(
        id="inc-1",
        graph=graph,
        knowledge_items=(
            KnowledgeItem(
                "api-session",
                KnowledgeKind.SESSION,
                "api",
                ("workstation", "api"),
                discoverability=0.7,
                sensitivity=0.8,
            ),
            KnowledgeItem(
                "db-data",
                KnowledgeKind.DATA_OBJECT,
                "database",
                ("api", "database"),
                discoverability=0.8,
                sensitivity=1.0,
            ),
        ),
        initial_alert_entities=("workstation",),
        candidate_entry_entities=("workstation",),
        sensor_profiles=(
            SensorProfile(
                "replay",
                "session_use",
                90,
                5,
                95,
                10,
                CalibrationStatus.SYNTHETIC_CALIBRATED,
            ),
        ),
    )


@pytest.fixture
def agent(incident: IncidentCase) -> TriageAgent:
    store = InMemoryCaseStore()
    store.add(incident)
    return TriageAgent(store)


def observation(
    event_id: str,
    event_type: str = "session_use",
    entity: str = "api",
    *,
    minutes: int = 0,
    confidence: float = 0.8,
) -> Observation:
    return Observation(
        id=event_id,
        incident_id="inc-1",
        observed_at=datetime(2026, 8, 1, 10, tzinfo=timezone.utc) + timedelta(minutes=minutes),
        source="replay",
        event_type=event_type,
        entity_ids=(entity,),
        confidence=confidence,
        severity=3,
        evidence_uri=f"fixture://{event_id}",
        payload_sha256=(event_id[0].lower() if event_id[0].lower() in "abcdef" else "a") * 64,
        metadata={"duration_seconds": 300},
    )


def make_ready(agent: TriageAgent) -> None:
    agent.preserve_evidence("inc-1", "azure://evidence/inc-1", DIGEST_A)
    agent.verify_containment("inc-1", verified=True)


def test_assessment_can_precede_containment_but_execution_requires_evidence(
    agent: TriageAgent,
) -> None:
    assert agent.assess("inc-1").phase is IncidentPhase.ASSESSING
    proposal = agent.propose("inc-1")[0]
    agent.approve("inc-1", proposal.id, "demo-analyst")
    with pytest.raises(TriageSafetyError, match="preserved evidence"):
        agent.execute("inc-1", proposal.id)
    agent.preserve_evidence("inc-1", "azure://evidence/inc-1", DIGEST_A)
    assert agent.execute("inc-1", proposal.id).success


def test_observations_are_deduplicated_sorted_and_raise_belief(agent: TriageAgent) -> None:
    make_ready(agent)
    later = observation("b-later", minutes=10)
    earlier = observation("a-earlier", minutes=0)
    assert agent.ingest("inc-1", [later, earlier, earlier]) == 2
    assessment = agent.assess("inc-1")
    assert [item.observation_id for item in assessment.timeline] == ["a-earlier", "b-later"]
    session = next(item for item in assessment.beliefs if item.item_id == "api-session")
    # Correlated observations contribute evidence without being treated as two
    # independent certainty multipliers.
    assert 0.7 < session.learned_probability < 0.9
    assert session.evidence_ids == ("a-earlier", "b-later")


def test_containment_escape_allows_reassessment(agent: TriageAgent) -> None:
    make_ready(agent)
    agent.ingest("inc-1", [observation("c-escape", "containment_escape", "workstation")])
    case = agent.store.get("inc-1")
    assert case.phase is IncidentPhase.CONTAINED_PENDING_EVIDENCE
    assert not case.containment_verified
    assert agent.assess("inc-1").phase is IncidentPhase.ASSESSING
    assert agent.propose("inc-1")


def test_stale_graph_snapshot_blocks_triage_until_refreshed(agent: TriageAgent) -> None:
    make_ready(agent)
    case = agent.store.get("inc-1")
    case.graph_snapshot_at = datetime.now(timezone.utc) - timedelta(hours=2)
    with pytest.raises(TriageSafetyError, match="stale"):
        agent.assess("inc-1")
    agent.refresh_graph_snapshot("inc-1")
    assert agent.assess("inc-1").incident_id == "inc-1"


def test_proposals_are_explainable_and_decoy_is_inert(agent: TriageAgent) -> None:
    make_ready(agent)
    agent.ingest("inc-1", [observation("a-session")])
    agent.assess("inc-1")
    proposals = agent.propose("inc-1", TriagePolicy(max_actions=20))
    assert proposals
    assert all(item.rollback and item.verification_query and item.preconditions for item in proposals)
    assert all(
        item.required_approval == "authenticated_incident_responder"
        for item in proposals
    )
    decoy = next(item for item in proposals if item.action_type == "deploy_internal_canary")
    assert "no crown-jewel route" in decoy.preconditions
    assert "network_access=none" in decoy.dry_run_summary
    assert decoy.ttl_seconds == 3600


def test_default_action_limit_reserves_a_decoy_slot(agent: TriageAgent) -> None:
    make_ready(agent)
    proposals = agent.propose("inc-1")
    assert len(proposals) <= TriagePolicy().max_actions
    assert any(item.action_type == "deploy_internal_canary" for item in proposals)


def test_execution_requires_approval_and_resolution_requires_monitoring(agent: TriageAgent) -> None:
    make_ready(agent)
    proposals = agent.propose("inc-1", TriagePolicy(max_actions=20))
    proposal = next(item for item in proposals if item.reversible)
    with pytest.raises(TriageSafetyError, match="approval"):
        agent.execute("inc-1", proposal.id)
    approved = agent.approve("inc-1", proposal.id, "analyst@example.com")
    assert approved.status is ProposalStatus.APPROVED
    first = agent.execute("inc-1", proposal.id)
    if proposal.action_type in {"rotate_secret", "revoke_session"}:
        rotating = next(
            item
            for item in agent.store.get("inc-1").latest_assessment.beliefs
            if item.subject == proposal.target
        )
        assert rotating.validity.value == "rotating"
    second = agent.executor.execute(approved)
    assert first.success and first.simulated
    assert second.execution_id.startswith("sim-")
    verification = agent.verify("inc-1", proposal.id)
    assert verification.success
    assert agent.store.get("inc-1").phase is IncidentPhase.MONITORING
    # Verification installs the observed residual graph risk, not the proposal's
    # pre-execution forecast.
    assert (
        agent.store.get("inc-1").latest_assessment.expected_loss
        <= proposal.expected_loss_after
    )
    agent.resolve("inc-1", "analyst@example.com")
    assert agent.store.get("inc-1").phase is IncidentPhase.RESOLVED


def test_failed_execution_escalates_instead_of_continuing(agent: TriageAgent) -> None:
    class FailingExecutor:
        simulation_only = True

        def dry_run(self, proposal):
            return agent.executor.dry_run(proposal)

        def execute(self, proposal):
            return ActionResult(proposal.id, "failed-1", True, False, "simulated failure")

        def verify(self, result):
            return VerificationResult(result.proposal_id, False, "still failed")

    make_ready(agent)
    proposal = agent.propose("inc-1")[0]
    if not proposal.reversible:
        proposal = next(item for item in agent.store.get("inc-1").proposals.values() if item.reversible)
    agent.approve("inc-1", proposal.id, "analyst@example.com")
    agent.executor = FailingExecutor()
    result = agent.execute("inc-1", proposal.id)
    assert not result.success
    assert agent.store.get("inc-1").phase is IncidentPhase.ESCALATED


def test_sensitive_metadata_and_signed_evidence_urls_are_rejected() -> None:
    base = dict(
        id="bad",
        incident_id="inc-1",
        observed_at=datetime.now(timezone.utc),
        source="azure",
        event_type="data_access",
        entity_ids=("database",),
        confidence=0.8,
        severity=3,
        evidence_uri="azure://evidence/bad",
        payload_sha256=DIGEST_A,
    )
    with pytest.raises(ValueError, match="sensitive"):
        Observation(**base, metadata={"access_token": "do-not-store"})
    with pytest.raises(ValueError, match="query credentials"):
        Observation(**{**base, "evidence_uri": "https://x.blob.core.windows.net/e?sig=secret"})


def test_restore_never_overwrites_only_evidence_copy(agent: TriageAgent) -> None:
    case = agent.store.get("inc-1")
    case.integrity_findings.append(
        DataIntegrityFinding(
            "integrity-1",
            "database",
            "records/ledger.json",
            "modified",
            DIGEST_A,
            DIGEST_B,
            "azure://evidence/ledger",
            clean_version_uri=None,
            evidence_copy_preserved=False,
        )
    )
    make_ready(agent)
    proposals = agent.propose("inc-1", TriagePolicy(max_actions=20))
    restore = next(item for item in proposals if item.action_type == "restore_clean_version")
    assert not restore.reversible
    assert any(item.startswith("BLOCKED") for item in restore.preconditions)
    agent.approve("inc-1", restore.id, "analyst@example.com")
    with pytest.raises(TriageSafetyError, match="non-reversible"):
        agent.execute("inc-1", restore.id)


def test_merkle_manifest_finds_modified_added_and_missing_content() -> None:
    trusted = IntegrityManifest.from_content({"a": "one", "b": "two"})
    observed = IntegrityManifest.from_content({"a": "changed", "c": "three"})
    deltas = compare_manifests(trusted, observed)
    assert [(item.path, item.status) for item in deltas] == [
        ("a", "modified"),
        ("b", "missing"),
        ("c", "added"),
    ]
    assert trusted.root != observed.root


def test_fixture_modal_contract_and_seeded_rollout() -> None:
    source = FixtureSignalSource(
        "inc-1",
        [
            {
                "id": "a-fixture",
                "observed_at": "2026-08-01T10:00:00Z",
                "event_type": "package_execution",
                "entity_ids": ["api"],
                "confidence": 0.9,
                "severity": 4,
            }
        ],
    )
    assert source.fetch()[0].incident_id == "inc-1"
    backend = LocalMonteCarloBackend(seed=42)
    assert backend.rollout([0.3, 0.4], simulations=100) == backend.rollout([0.3, 0.4], simulations=100)
    contract = ModalAnalysisContract.restricted_job("azure://quarantine/sample", DIGEST_A)
    assert contract["block_network"] and contract["single_use_containers"]
    with pytest.raises(ValueError):
        ModalAnalysisContract.restricted_job("https://example.test/a?sig=bad", DIGEST_A)


def test_greedy_bundle_respects_action_and_impact_limits(agent: TriageAgent) -> None:
    make_ready(agent)
    proposals = agent.propose("inc-1", TriagePolicy(max_actions=20))
    bundle = agent.greedy_bundle(proposals, max_actions=2, operational_budget=0.8)
    assert len(bundle) <= 2
    assert sum(item.operational_impact for item in bundle) <= 0.8
