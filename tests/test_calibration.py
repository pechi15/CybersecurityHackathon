from __future__ import annotations

import math

import pytest

from src.calibration import (
    assert_no_incident_leakage,
    binary_log_loss,
    binary_precision_recall,
    brier_score,
    expected_calibration_error,
    incident_group_split,
    reliability_bins,
)


def test_informative_synthetic_forecast_beats_prior_only_brier_baseline() -> None:
    outcomes = [0, 0, 1, 0, 1, 1, 0, 1]
    prior_only = [sum(outcomes) / len(outcomes)] * len(outcomes)
    informative = [0.08, 0.20, 0.84, 0.15, 0.75, 0.91, 0.30, 0.79]

    assert brier_score(informative, outcomes) < brier_score(prior_only, outcomes)


def test_binary_log_loss_is_finite_for_exact_zero_and_one() -> None:
    loss = binary_log_loss([0.0, 1.0], [0, 1])

    assert math.isfinite(loss)
    assert loss < 1e-10


def test_reliability_bins_and_ece_use_count_weighted_gaps() -> None:
    probabilities = [0.10, 0.20, 0.80, 0.90]
    outcomes = [0, 0, 1, 0]

    bins = reliability_bins(probabilities, outcomes, n_bins=2)

    assert bins[0].count == 2
    assert bins[0].mean_probability == pytest.approx(0.15)
    assert bins[0].event_rate == pytest.approx(0.0)
    assert bins[1].count == 2
    assert bins[1].mean_probability == pytest.approx(0.85)
    assert bins[1].event_rate == pytest.approx(0.5)
    assert expected_calibration_error(probabilities, outcomes, n_bins=2) == pytest.approx(0.25)


def test_binary_precision_recall_reports_confusion_counts() -> None:
    result = binary_precision_recall(
        [0.9, 0.8, 0.6, 0.2, 0.1],
        [1, 0, 1, 1, 0],
        threshold=0.5,
    )

    assert result.true_positives == 2
    assert result.false_positives == 1
    assert result.true_negatives == 1
    assert result.false_negatives == 1
    assert result.precision == pytest.approx(2 / 3)
    assert result.recall == pytest.approx(2 / 3)


def test_incident_group_split_is_deterministic_and_keeps_groups_together() -> None:
    incident_ids = ["a", "a", "b", "c", "c", "d"]

    first = incident_group_split(incident_ids, test_fraction=0.5, seed=17)
    second = incident_group_split(incident_ids, test_fraction=0.5, seed=17)

    assert first == second
    assert first.train_incident_ids.isdisjoint(first.test_incident_ids)
    assert set(first.train_indices).isdisjoint(first.test_indices)
    assert sorted(first.train_indices + first.test_indices) == list(range(len(incident_ids)))
    for incident_id in set(incident_ids):
        indices = {index for index, value in enumerate(incident_ids) if value == incident_id}
        assert indices <= set(first.train_indices) or indices <= set(first.test_indices)


def test_explicit_incident_leakage_is_rejected() -> None:
    with pytest.raises(ValueError, match="incident leakage"):
        assert_no_incident_leakage(["incident-1", "incident-2"], ["incident-2"])


@pytest.mark.parametrize(
    ("probabilities", "outcomes"),
    [([0.2], []), ([-0.1], [0]), ([0.5], [2]), ([float("nan")], [0])],
)
def test_metric_inputs_are_validated(
    probabilities: list[float],
    outcomes: list[int],
) -> None:
    with pytest.raises(ValueError):
        brier_score(probabilities, outcomes)
