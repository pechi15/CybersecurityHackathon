"""Small, dependency-free helpers for evaluating binary compromise forecasts.

All metrics operate on labelled outcomes from incidents that were not used to fit
the evaluated model.  ``incident_group_split`` keeps every observation from an
incident on one side of a split, avoiding event-level train/test leakage.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
from collections.abc import Hashable, Sequence


@dataclass(frozen=True)
class ReliabilityBin:
    """One equal-width probability bin in a reliability diagram."""

    lower_bound: float
    upper_bound: float
    count: int
    mean_probability: float | None
    event_rate: float | None
    absolute_gap: float | None


@dataclass(frozen=True)
class ClassificationMetrics:
    """Thresholded binary classification counts, precision, and recall."""

    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float


@dataclass(frozen=True)
class IncidentGroupSplit:
    """Indices and incident identifiers for a leakage-free holdout split."""

    train_indices: tuple[int, ...]
    test_indices: tuple[int, ...]
    train_incident_ids: frozenset[Hashable]
    test_incident_ids: frozenset[Hashable]

    def __post_init__(self) -> None:
        assert_no_incident_leakage(
            self.train_incident_ids,
            self.test_incident_ids,
        )


def _validated_pairs(
    probabilities: Sequence[float],
    outcomes: Sequence[int | bool],
) -> tuple[tuple[float, ...], tuple[int, ...]]:
    if len(probabilities) != len(outcomes):
        raise ValueError("probabilities and outcomes must have the same length")
    if not probabilities:
        raise ValueError("at least one labelled prediction is required")

    checked_probabilities: list[float] = []
    checked_outcomes: list[int] = []
    for probability in probabilities:
        value = float(probability)
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            raise ValueError("probabilities must be finite values in [0, 1]")
        checked_probabilities.append(value)
    for outcome in outcomes:
        if outcome not in (0, 1, False, True):
            raise ValueError("outcomes must contain only binary values 0 or 1")
        checked_outcomes.append(int(outcome))
    return tuple(checked_probabilities), tuple(checked_outcomes)


def brier_score(
    probabilities: Sequence[float],
    outcomes: Sequence[int | bool],
) -> float:
    """Return the mean squared error of binary probability forecasts."""

    checked_probabilities, checked_outcomes = _validated_pairs(
        probabilities,
        outcomes,
    )
    return sum(
        (probability - outcome) ** 2
        for probability, outcome in zip(
            checked_probabilities,
            checked_outcomes,
            strict=True,
        )
    ) / len(checked_probabilities)


def binary_log_loss(
    probabilities: Sequence[float],
    outcomes: Sequence[int | bool],
    *,
    epsilon: float = 1e-15,
) -> float:
    """Return binary cross-entropy, clipping exact 0/1 forecasts safely."""

    if not 0.0 < epsilon < 0.5:
        raise ValueError("epsilon must be between 0 and 0.5")
    checked_probabilities, checked_outcomes = _validated_pairs(
        probabilities,
        outcomes,
    )
    loss = 0.0
    for probability, outcome in zip(
        checked_probabilities,
        checked_outcomes,
        strict=True,
    ):
        clipped = min(max(probability, epsilon), 1.0 - epsilon)
        loss -= outcome * math.log(clipped) + (1 - outcome) * math.log(1.0 - clipped)
    return loss / len(checked_probabilities)


def reliability_bins(
    probabilities: Sequence[float],
    outcomes: Sequence[int | bool],
    *,
    n_bins: int = 10,
) -> tuple[ReliabilityBin, ...]:
    """Aggregate forecasts into equal-width bins for a reliability diagram.

    Empty bins are retained with ``None`` summary values so callers can preserve
    a stable x-axis. A probability of exactly 1.0 belongs to the final bin.
    """

    if isinstance(n_bins, bool) or not isinstance(n_bins, int) or n_bins <= 0:
        raise ValueError("n_bins must be a positive integer")
    checked_probabilities, checked_outcomes = _validated_pairs(
        probabilities,
        outcomes,
    )
    probability_groups: list[list[float]] = [[] for _ in range(n_bins)]
    outcome_groups: list[list[int]] = [[] for _ in range(n_bins)]
    for probability, outcome in zip(
        checked_probabilities,
        checked_outcomes,
        strict=True,
    ):
        index = min(int(probability * n_bins), n_bins - 1)
        probability_groups[index].append(probability)
        outcome_groups[index].append(outcome)

    result: list[ReliabilityBin] = []
    for index, (probability_group, outcome_group) in enumerate(
        zip(probability_groups, outcome_groups, strict=True)
    ):
        lower = index / n_bins
        upper = (index + 1) / n_bins
        count = len(probability_group)
        if count:
            mean_probability = sum(probability_group) / count
            event_rate = sum(outcome_group) / count
            gap = abs(mean_probability - event_rate)
        else:
            mean_probability = None
            event_rate = None
            gap = None
        result.append(
            ReliabilityBin(
                lower_bound=lower,
                upper_bound=upper,
                count=count,
                mean_probability=mean_probability,
                event_rate=event_rate,
                absolute_gap=gap,
            )
        )
    return tuple(result)


def expected_calibration_error(
    probabilities: Sequence[float],
    outcomes: Sequence[int | bool],
    *,
    n_bins: int = 10,
) -> float:
    """Return count-weighted expected calibration error (ECE)."""

    bins = reliability_bins(probabilities, outcomes, n_bins=n_bins)
    sample_count = sum(bin_.count for bin_ in bins)
    return sum(
        (bin_.count / sample_count) * (bin_.absolute_gap or 0.0)
        for bin_ in bins
    )


def binary_precision_recall(
    probabilities: Sequence[float],
    outcomes: Sequence[int | bool],
    *,
    threshold: float = 0.5,
) -> ClassificationMetrics:
    """Return thresholded precision/recall and the underlying confusion counts.

    Precision or recall with a zero denominator is reported as 0.0.
    """

    if not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be a finite value in [0, 1]")
    checked_probabilities, checked_outcomes = _validated_pairs(
        probabilities,
        outcomes,
    )
    true_positives = false_positives = true_negatives = false_negatives = 0
    for probability, outcome in zip(
        checked_probabilities,
        checked_outcomes,
        strict=True,
    ):
        prediction = int(probability >= threshold)
        if prediction == 1 and outcome == 1:
            true_positives += 1
        elif prediction == 1:
            false_positives += 1
        elif outcome == 0:
            true_negatives += 1
        else:
            false_negatives += 1

    predicted_positive = true_positives + false_positives
    actual_positive = true_positives + false_negatives
    return ClassificationMetrics(
        true_positives=true_positives,
        false_positives=false_positives,
        true_negatives=true_negatives,
        false_negatives=false_negatives,
        precision=(true_positives / predicted_positive if predicted_positive else 0.0),
        recall=(true_positives / actual_positive if actual_positive else 0.0),
    )


def assert_no_incident_leakage(
    train_incident_ids: Sequence[Hashable] | set[Hashable] | frozenset[Hashable],
    test_incident_ids: Sequence[Hashable] | set[Hashable] | frozenset[Hashable],
) -> None:
    """Raise when any incident contributes observations to both partitions."""

    train = set(train_incident_ids)
    test = set(test_incident_ids)
    overlap = train & test
    if overlap:
        rendered = ", ".join(sorted((repr(value) for value in overlap)))
        raise ValueError(f"incident leakage detected across train/test: {rendered}")


def incident_group_split(
    incident_ids: Sequence[Hashable],
    *,
    test_fraction: float = 0.2,
    seed: int = 0,
) -> IncidentGroupSplit:
    """Split row indices while keeping each incident wholly in one partition."""

    if not 0.0 < test_fraction < 1.0:
        raise ValueError("test_fraction must be between 0 and 1")
    if not incident_ids:
        raise ValueError("at least two distinct incidents are required")
    if any(not isinstance(incident_id, Hashable) for incident_id in incident_ids):
        raise TypeError("every incident identifier must be hashable")

    unique_ids = list(dict.fromkeys(incident_ids))
    if len(unique_ids) < 2:
        raise ValueError("at least two distinct incidents are required")
    random.Random(seed).shuffle(unique_ids)
    test_group_count = max(1, min(len(unique_ids) - 1, round(len(unique_ids) * test_fraction)))
    test_ids = frozenset(unique_ids[:test_group_count])
    train_ids = frozenset(unique_ids[test_group_count:])
    assert_no_incident_leakage(train_ids, test_ids)

    train_indices = tuple(
        index for index, incident_id in enumerate(incident_ids) if incident_id in train_ids
    )
    test_indices = tuple(
        index for index, incident_id in enumerate(incident_ids) if incident_id in test_ids
    )
    return IncidentGroupSplit(
        train_indices=train_indices,
        test_indices=test_indices,
        train_incident_ids=train_ids,
        test_incident_ids=test_ids,
    )
