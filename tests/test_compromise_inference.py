from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from src.compromise_inference import (
    AttackEdge,
    CalibrationStatus,
    ControlState,
    EntityBelief,
    EvidencePolarity,
    EvidenceRecord,
    SensorProfile,
    infer_entity_belief,
    propagate_control_beliefs,
)


NOW = datetime(2026, 8, 1, 12, 0, tzinfo=timezone.utc)


def profile(
    *,
    status: CalibrationStatus = CalibrationStatus.SYNTHETIC_CALIBRATED,
) -> SensorProfile:
    return SensorProfile(
        source="edr",
        event_type="behavior-alert",
        true_positives=90,
        false_positives=10,
        true_negatives=90,
        false_negatives=10,
        calibration_status=status,
        model_version="fixture-v1",
    )


def evidence(
    evidence_id: str,
    *,
    polarity: EvidencePolarity = EvidencePolarity.SUPPORTING,
    observed_at: datetime = NOW,
    correlation_id: str | None = "alert-1",
    quality: float = 1.0,
    event_type: str = "behavior-alert",
    deterministic: bool = False,
    explicit_clear: bool = False,
) -> EvidenceRecord:
    return EvidenceRecord(
        id=evidence_id,
        entity_id="session-1",
        source="edr",
        event_type=event_type,
        observed_at=observed_at,
        correlation_id=correlation_id,
        polarity=polarity,
        confidence=1.0,
        quality=quality,
        deterministic=deterministic,
        explicit_clear=explicit_clear,
    )


def infer(records: list[EvidenceRecord], *, sensor: SensorProfile | None = None) -> EntityBelief:
    return infer_entity_belief(
        "session-1",
        records,
        [sensor or profile()],
        prior=0.10,
        prior_calibration_status=CalibrationStatus.SYNTHETIC_CALIBRATED,
        as_of=NOW,
        interval_samples=750,
        seed=19,
    )


def test_correlated_duplicate_alerts_retain_only_strongest_contribution() -> None:
    strongest = evidence("strong", quality=1.0)
    duplicates = [evidence(f"duplicate-{index}", quality=0.5) for index in range(20)]

    baseline = infer([strongest])
    repeated = infer(duplicates + [strongest])

    assert repeated.posterior_mean == pytest.approx(baseline.posterior_mean)
    assert repeated.raw_belief_score == pytest.approx(baseline.raw_belief_score)
    assert repeated.supporting_evidence == ("strong",)


def test_correlated_delayed_duplicate_is_not_counted_twice() -> None:
    fresh = evidence("fresh", quality=1.0)
    delayed_copy = evidence(
        "delayed-copy",
        quality=0.5,
        observed_at=NOW - timedelta(hours=1),
    )

    baseline = infer([fresh])
    repeated = infer([delayed_copy, fresh])

    assert repeated.posterior_mean == pytest.approx(baseline.posterior_mean)
    assert repeated.supporting_evidence == ("fresh",)


def test_negative_evidence_lowers_belief_without_setting_it_to_zero() -> None:
    prior_only = infer([])
    contradicted = infer(
        [evidence("trusted-device", polarity=EvidencePolarity.CONTRADICTING)]
    )

    assert 0.0 < contradicted.posterior_mean < prior_only.posterior_mean  # type: ignore[operator]
    assert contradicted.raw_belief_score > 0.0
    assert contradicted.contradicting_evidence == ("trusted-device",)


def test_probability_is_hidden_when_sensor_or_prior_is_unvalidated() -> None:
    unvalidated_sensor = profile(status=CalibrationStatus.UNVALIDATED)
    result = infer([evidence("alert")], sensor=unvalidated_sensor)

    assert result.calibration_status is CalibrationStatus.UNVALIDATED
    assert result.posterior_mean is None
    assert result.lower_90 is None
    assert result.upper_90 is None
    assert result.raw_belief_score > 0.0

    provisional_prior = infer_entity_belief(
        "session-1",
        [evidence("alert")],
        [profile()],
        as_of=NOW,
        interval_samples=100,
    )
    assert provisional_prior.prior == pytest.approx(0.01)
    assert provisional_prior.prior_provisional is True
    assert provisional_prior.posterior_mean is None


def test_behavioral_evidence_decays_with_six_hour_half_life() -> None:
    fresh = infer([evidence("fresh")])
    old = infer(
        [
            evidence(
                "old",
                observed_at=NOW - timedelta(hours=6),
            )
        ]
    )

    assert old.posterior_mean < fresh.posterior_mean  # type: ignore[operator]


def test_verified_malware_does_not_decay() -> None:
    malware_profile = SensorProfile(
        source="edr",
        event_type="verified-malware",
        true_positives=99,
        false_positives=1,
        true_negatives=99,
        false_negatives=1,
        calibration_status=CalibrationStatus.SYNTHETIC_CALIBRATED,
    )
    fresh = infer_entity_belief(
        "session-1",
        [evidence("fresh-malware", event_type="verified-malware")],
        [malware_profile],
        prior=0.1,
        prior_calibration_status=CalibrationStatus.SYNTHETIC_CALIBRATED,
        as_of=NOW,
        interval_samples=200,
    )
    old = infer_entity_belief(
        "session-1",
        [
            evidence(
                "old-malware",
                event_type="verified-malware",
                observed_at=NOW - timedelta(days=10),
            )
        ],
        [malware_profile],
        prior=0.1,
        prior_calibration_status=CalibrationStatus.SYNTHETIC_CALIBRATED,
        as_of=NOW,
        interval_samples=200,
    )

    assert old.posterior_mean == pytest.approx(fresh.posterior_mean)


def test_deterministic_evidence_confirms_without_claiming_uncalibrated_probability() -> None:
    result = infer_entity_belief(
        "session-1",
        [evidence("revoked-use", deterministic=True)],
        [],
        as_of=NOW,
        interval_samples=100,
    )

    assert result.control_state is ControlState.CONFIRMED_COMPROMISED
    assert result.raw_belief_score == 100.0
    assert result.posterior_mean is None
    assert result.calibration_status is CalibrationStatus.UNVALIDATED


def test_clear_requires_an_explicit_clear_record() -> None:
    merely_negative = infer(
        [evidence("negative", polarity=EvidencePolarity.CONTRADICTING)]
    )
    cleared = infer(
        [
            evidence(
                "analyst-verification",
                polarity=EvidencePolarity.CONTRADICTING,
                explicit_clear=True,
            )
        ]
    )

    assert merely_negative.control_state is not ControlState.CLEARED
    assert cleared.control_state is ControlState.CLEARED
    assert cleared.raw_belief_score == 0.0


def confirmed_seed() -> EntityBelief:
    return EntityBelief(
        entity_id="entry",
        raw_belief_score=100.0,
        posterior_mean=1.0,
        lower_90=1.0,
        upper_90=1.0,
        calibration_status=CalibrationStatus.SYNTHETIC_CALIBRATED,
        control_state=ControlState.CONFIRMED_COMPROMISED,
        supporting_evidence=("deterministic-entry",),
        prior_provisional=False,
    )


def test_seeded_graph_propagation_is_deterministic() -> None:
    edges = [
        AttackEdge(
            "entry",
            "workload",
            0.45,
            CalibrationStatus.SYNTHETIC_CALIBRATED,
        ),
        AttackEdge(
            "workload",
            "database",
            0.60,
            CalibrationStatus.SYNTHETIC_CALIBRATED,
        ),
    ]

    first = propagate_control_beliefs({"entry": confirmed_seed()}, edges, seed=71)
    second = propagate_control_beliefs({"entry": confirmed_seed()}, edges, seed=71)

    assert first == second
    assert first["database"].posterior_mean is not None
    assert first["database"].lower_90 <= first["database"].posterior_mean  # type: ignore[operator]
    assert first["database"].posterior_mean <= first["database"].upper_90  # type: ignore[operator]


def test_shared_attack_edge_is_sampled_once_across_overlapping_paths() -> None:
    calibrated = CalibrationStatus.SYNTHETIC_CALIBRATED
    edges = [
        AttackEdge("entry", "shared", 0.40, calibrated),
        AttackEdge("shared", "left", 1.0, calibrated),
        AttackEdge("shared", "right", 1.0, calibrated),
        AttackEdge("left", "target", 1.0, calibrated),
        AttackEdge("right", "target", 1.0, calibrated),
    ]

    result = propagate_control_beliefs(
        {"entry": confirmed_seed()},
        edges,
        trials=5_000,
        seed=83,
    )

    # Both routes require the same entry->shared edge. Treating the two paths
    # independently would inflate this toward 64%; fixed-edge reachability is 40%.
    assert result["target"].posterior_mean == pytest.approx(0.40, abs=0.025)
    assert result["target"].posterior_mean < 0.50  # type: ignore[operator]


def test_uncalibrated_attack_edge_returns_only_raw_risk() -> None:
    result = propagate_control_beliefs(
        {"entry": confirmed_seed()},
        [AttackEdge("entry", "target", 0.9)],
        trials=500,
        seed=5,
    )

    assert result["target"].raw_belief_score > 0.0
    assert result["target"].calibration_status is CalibrationStatus.UNVALIDATED
    assert result["target"].posterior_mean is None
    assert result["target"].lower_90 is None
    assert result["target"].upper_90 is None
