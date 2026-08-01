"""Calibrated compromise beliefs and deterministic graph propagation.

This module deliberately keeps *business importance* out of compromise
inference.  It answers how strongly the available evidence supports control of
an entity; impact and containment optimisation belong in separate layers.

Probability fields are only populated when the prior, every contributing
sensor profile, and (for propagation) every attack-edge model are calibrated.
Otherwise callers receive a labelled ``raw_belief_score`` for ranking and a
qualitative state that cannot silently become an execution probability.
"""

from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence


DEFAULT_PRIOR = 0.01
DEFAULT_MODEL_VERSION = "compromise-belief-v1"
BEHAVIOURAL_HALF_LIFE_HOURS = 6.0
_EPSILON = 1e-12
_Z_90 = 1.6448536269514722


class CalibrationStatus(str, Enum):
    """Provenance of values that are allowed to be presented as probability."""

    EMPIRICAL = "empirical"
    SYNTHETIC_CALIBRATED = "synthetic-calibrated"
    # A short alias is useful when adapting older fixture data.
    SYNTHETIC = "synthetic-calibrated"
    UNVALIDATED = "unvalidated"


class ControlState(str, Enum):
    """Qualitative assessment of control, independent of human attribution."""

    UNKNOWN = "unknown"
    UNLIKELY = "unlikely"
    SUSPICIOUS = "suspicious"
    LIKELY_COMPROMISED = "likely_compromised"
    CONFIRMED_COMPROMISED = "confirmed_compromised"
    CLEARED = "cleared"


class EvidencePolarity(str, Enum):
    SUPPORTING = "supporting"
    CONTRADICTING = "contradicting"


def _coerce_calibration_status(value: CalibrationStatus | str) -> CalibrationStatus:
    if isinstance(value, CalibrationStatus):
        return value
    normalised = str(value).strip().lower().replace("_", "-")
    if normalised in {"synthetic", "synthetic-calibrated"}:
        return CalibrationStatus.SYNTHETIC_CALIBRATED
    return CalibrationStatus(normalised)


def _coerce_polarity(value: EvidencePolarity | str) -> EvidencePolarity:
    if isinstance(value, EvidencePolarity):
        return value
    normalised = str(value).strip().lower().replace("_", "-")
    if normalised in {"support", "supports", "positive", "for"}:
        return EvidencePolarity.SUPPORTING
    if normalised in {"against", "negative", "benign", "contradicts"}:
        return EvidencePolarity.CONTRADICTING
    return EvidencePolarity(normalised)


def _validate_unit_interval(value: float, label: str) -> float:
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ValueError(f"{label} must be between zero and one")
    return number


def _clamp_probability(value: float) -> float:
    return min(1.0 - _EPSILON, max(_EPSILON, value))


def _logit(value: float) -> float:
    probability = _clamp_probability(value)
    return math.log(probability / (1.0 - probability))


def _logistic(value: float) -> float:
    if value >= 0.0:
        term = math.exp(-value)
        return 1.0 / (1.0 + term)
    term = math.exp(value)
    return term / (1.0 + term)


@dataclass(frozen=True)
class SensorProfile:
    """Labelled historical outcomes for one sensor/event pair.

    Laplace smoothing avoids infinite likelihood ratios when a finite dataset
    happens to contain no false positives or false negatives.
    """

    source: str
    event_type: str
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    calibration_status: CalibrationStatus = CalibrationStatus.UNVALIDATED
    model_version: str = "sensor-v1"

    def __post_init__(self) -> None:
        for name in (
            "true_positives",
            "false_positives",
            "true_negatives",
            "false_negatives",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        object.__setattr__(
            self,
            "calibration_status",
            _coerce_calibration_status(self.calibration_status),
        )
        if not self.source or not self.event_type:
            raise ValueError("sensor source and event_type are required")

    @property
    def key(self) -> tuple[str, str]:
        return self.source, self.event_type

    @property
    def true_positive_rate(self) -> float:
        return (self.true_positives + 1.0) / (
            self.true_positives + self.false_negatives + 2.0
        )

    @property
    def false_positive_rate(self) -> float:
        return (self.false_positives + 1.0) / (
            self.false_positives + self.true_negatives + 2.0
        )

    @property
    def positive_likelihood_ratio(self) -> float:
        return self.true_positive_rate / self.false_positive_rate

    @property
    def negative_likelihood_ratio(self) -> float:
        false_negative_rate = 1.0 - self.true_positive_rate
        true_negative_rate = 1.0 - self.false_positive_rate
        return false_negative_rate / max(true_negative_rate, _EPSILON)


_NON_DECAYING_EVENT_TYPES = {
    "canary-access",
    "canary-accessed",
    "credential-use-after-revocation",
    "credential-used-after-revocation",
    "cryptographic-integrity-failure",
    "integrity-failure",
    "verified-malware",
}


@dataclass(frozen=True)
class EvidenceRecord:
    """Normalised evidence about control of one digital entity.

    ``entity_id`` should identify the account, credential, session, device,
    process, workload, or resource actually observed.  It must not be silently
    replaced with the name of a person who owns that entity.
    """

    id: str
    entity_id: str
    source: str
    event_type: str
    observed_at: datetime
    correlation_id: str | None = None
    polarity: EvidencePolarity = EvidencePolarity.SUPPORTING
    confidence: float = 1.0
    quality: float = 1.0
    behavioral: bool = True
    deterministic: bool = False
    explicit_clear: bool = False
    description: str = ""

    def __post_init__(self) -> None:
        if not self.id or not self.entity_id or not self.source or not self.event_type:
            raise ValueError("evidence id, entity_id, source, and event_type are required")
        if self.observed_at.tzinfo is None:
            raise ValueError("observed_at must be timezone-aware")
        object.__setattr__(self, "polarity", _coerce_polarity(self.polarity))
        _validate_unit_interval(self.confidence, "confidence")
        _validate_unit_interval(self.quality, "quality")

    @property
    def decays(self) -> bool:
        normalised = self.event_type.strip().lower().replace("_", "-").replace(" ", "-")
        return (
            self.behavioral
            and not self.deterministic
            and not self.explicit_clear
            and normalised not in _NON_DECAYING_EVENT_TYPES
        )

    @classmethod
    def from_observation(
        cls,
        observation: Mapping[str, Any] | Any,
        *,
        entity_id: str | None = None,
    ) -> "EvidenceRecord":
        """Adapt the repository's triage ``Observation`` without importing it."""

        def read(name: str, default: Any = None) -> Any:
            if isinstance(observation, Mapping):
                return observation.get(name, default)
            return getattr(observation, name, default)

        metadata = dict(read("metadata", {}) or {})
        entity_ids = tuple(str(item) for item in (read("entity_ids", ()) or ()))
        selected_entity = entity_id
        if selected_entity is None:
            if len(entity_ids) != 1:
                raise ValueError(
                    "entity_id is required when an observation references multiple entities"
                )
            selected_entity = entity_ids[0]
        elif entity_ids and selected_entity not in entity_ids:
            raise ValueError("entity_id is not referenced by the observation")

        observed_at = read("observed_at")
        if isinstance(observed_at, str):
            observed_at = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        if observed_at is None:
            observed_at = datetime.now(timezone.utc)

        event_type = str(read("event_type", "event"))
        normalised_event = event_type.lower().replace("_", "-").replace(" ", "-")
        deterministic_default = normalised_event in _NON_DECAYING_EVENT_TYPES
        clear_default = normalised_event in {
            "analyst-cleared",
            "entity-cleared",
            "verified-clean",
        }
        return cls(
            id=str(read("id")),
            entity_id=str(selected_entity),
            source=str(read("source", "unknown")),
            event_type=event_type,
            observed_at=observed_at,
            correlation_id=(
                str(metadata["correlation_id"])
                if metadata.get("correlation_id") is not None
                else None
            ),
            polarity=_coerce_polarity(
                metadata.get("evidence_polarity", metadata.get("polarity", "supporting"))
            ),
            confidence=float(read("confidence", 1.0)),
            quality=float(metadata.get("quality", 1.0)),
            behavioral=bool(metadata.get("behavioral", not deterministic_default)),
            deterministic=bool(metadata.get("deterministic", deterministic_default)),
            explicit_clear=bool(metadata.get("explicit_clear", clear_default)),
            description=str(metadata.get("summary", metadata.get("description", ""))),
        )


@dataclass(frozen=True)
class EntityBelief:
    """Hybrid result: rankable belief plus probability only when calibrated."""

    entity_id: str
    raw_belief_score: float
    posterior_mean: float | None
    lower_90: float | None
    upper_90: float | None
    calibration_status: CalibrationStatus
    control_state: ControlState
    supporting_evidence: tuple[str, ...] = field(default_factory=tuple)
    contradicting_evidence: tuple[str, ...] = field(default_factory=tuple)
    model_version: str = DEFAULT_MODEL_VERSION
    prior: float = DEFAULT_PRIOR
    prior_provisional: bool = True

    def __post_init__(self) -> None:
        if not 0.0 <= float(self.raw_belief_score) <= 100.0:
            raise ValueError("raw_belief_score must be between zero and 100")
        object.__setattr__(
            self,
            "calibration_status",
            _coerce_calibration_status(self.calibration_status),
        )
        if not isinstance(self.control_state, ControlState):
            object.__setattr__(self, "control_state", ControlState(str(self.control_state)))
        _validate_unit_interval(self.prior, "prior")

        interval = (self.posterior_mean, self.lower_90, self.upper_90)
        if self.calibration_status is CalibrationStatus.UNVALIDATED:
            if any(value is not None for value in interval):
                raise ValueError("unvalidated beliefs must hide probability fields")
        elif any(value is None for value in interval):
            raise ValueError("calibrated beliefs require mean and 90% interval")
        else:
            mean, lower, upper = (float(value) for value in interval if value is not None)
            for label, value in (("posterior_mean", mean), ("lower_90", lower), ("upper_90", upper)):
                _validate_unit_interval(value, label)
            if not lower <= mean <= upper:
                raise ValueError("probability interval must contain posterior_mean")

    @property
    def raw_score(self) -> float:
        """Compatibility alias for the shorter name used by some adapters."""

        return self.raw_belief_score

    @property
    def probability_available(self) -> bool:
        return self.posterior_mean is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "raw_belief_score": self.raw_belief_score,
            "posterior_mean": self.posterior_mean,
            "lower_90": self.lower_90,
            "upper_90": self.upper_90,
            "calibration_status": self.calibration_status.value,
            "control_state": self.control_state.value,
            "supporting_evidence": list(self.supporting_evidence),
            "contradicting_evidence": list(self.contradicting_evidence),
            "model_version": self.model_version,
            "prior": self.prior,
            "prior_provisional": self.prior_provisional,
        }


@dataclass(frozen=True)
class AttackEdge:
    """Directed opportunity for attacker control to propagate."""

    source: str
    target: str
    probability: float
    calibration_status: CalibrationStatus = CalibrationStatus.UNVALIDATED
    model_version: str = "attack-edge-v1"
    edge_id: str | None = None

    def __post_init__(self) -> None:
        if not self.source or not self.target:
            raise ValueError("attack edges require source and target")
        _validate_unit_interval(self.probability, "edge probability")
        object.__setattr__(
            self,
            "calibration_status",
            _coerce_calibration_status(self.calibration_status),
        )

    @property
    def id(self) -> str:
        return self.edge_id or f"{self.source}->{self.target}"


ProfileCollection = Mapping[Any, SensorProfile] | Iterable[SensorProfile]


def _normalise_profiles(profiles: ProfileCollection) -> dict[Any, SensorProfile]:
    if isinstance(profiles, Mapping):
        result: dict[Any, SensorProfile] = {}
        for key, profile in profiles.items():
            if not isinstance(profile, SensorProfile):
                raise TypeError("profiles must contain SensorProfile values")
            result[key] = profile
            result[profile.key] = profile
        return result
    result = {}
    for profile in profiles:
        if not isinstance(profile, SensorProfile):
            raise TypeError("profiles must contain SensorProfile values")
        result[profile.key] = profile
    return result


def _find_profile(
    profiles: Mapping[Any, SensorProfile], evidence: EvidenceRecord
) -> SensorProfile | None:
    candidates: Sequence[Any] = (
        (evidence.source, evidence.event_type),
        f"{evidence.source}:{evidence.event_type}",
        evidence.event_type,
        evidence.source,
    )
    for key in candidates:
        if key in profiles:
            return profiles[key]
    return None


def _combine_calibration_status(
    statuses: Iterable[CalibrationStatus | str],
) -> CalibrationStatus:
    values = [_coerce_calibration_status(value) for value in statuses]
    if not values or CalibrationStatus.UNVALIDATED in values:
        return CalibrationStatus.UNVALIDATED
    if all(value is CalibrationStatus.EMPIRICAL for value in values):
        return CalibrationStatus.EMPIRICAL
    return CalibrationStatus.SYNTHETIC_CALIBRATED


def _evidence_weight(evidence: EvidenceRecord, as_of: datetime) -> float:
    age_seconds = max(0.0, (as_of - evidence.observed_at).total_seconds())
    age_hours = age_seconds / 3600.0
    decay = (
        0.5 ** (age_hours / BEHAVIOURAL_HALF_LIFE_HOURS)
        if evidence.decays
        else 1.0
    )
    return evidence.confidence * evidence.quality * decay


def _point_log_contribution(
    evidence: EvidenceRecord,
    profile: SensorProfile | None,
    as_of: datetime,
) -> float:
    weight = _evidence_weight(evidence, as_of)
    if profile is None:
        # A monotonic risk-ranking contribution, intentionally not a likelihood
        # ratio and therefore never exposed as probability.
        return (2.0 if evidence.polarity is EvidencePolarity.SUPPORTING else -2.0) * weight
    ratio = (
        profile.positive_likelihood_ratio
        if evidence.polarity is EvidencePolarity.SUPPORTING
        else profile.negative_likelihood_ratio
    )
    return weight * math.log(max(ratio, _EPSILON))


def _deduplicate_evidence(
    evidence: Iterable[EvidenceRecord],
    profiles: Mapping[Any, SensorProfile],
    as_of: datetime,
) -> list[tuple[EvidenceRecord, SensorProfile | None, float]]:
    strongest: dict[
        tuple[str, str, str, str],
        tuple[EvidenceRecord, SensorProfile | None, float],
    ] = {}
    records = sorted(evidence, key=lambda item: (item.observed_at, item.id))
    for item in records:
        profile = _find_profile(profiles, item)
        contribution = _point_log_contribution(item, profile, as_of)
        window = int(item.observed_at.timestamp()) // (5 * 60)
        # A vendor correlation ID identifies one underlying event even when
        # delayed pipelines deliver copies in different time windows. Without
        # an ID, conservatively collapse only same-sensor events in a five-minute
        # window so genuinely repeated behavior can still add evidence.
        correlation_group = (
            f"correlation:{item.correlation_id}"
            if item.correlation_id
            else f"window:{window}"
        )
        group = (
            item.source,
            item.event_type,
            correlation_group,
            item.entity_id,
        )
        previous = strongest.get(group)
        if previous is None or abs(contribution) > abs(previous[2]):
            strongest[group] = (item, profile, contribution)
    return sorted(strongest.values(), key=lambda row: (row[0].observed_at, row[0].id))


def _quantile(values: Sequence[float], probability: float) -> float:
    if not values:
        raise ValueError("cannot calculate a quantile of an empty sequence")
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower_index = int(math.floor(position))
    upper_index = int(math.ceil(position))
    if lower_index == upper_index:
        return ordered[lower_index]
    fraction = position - lower_index
    return ordered[lower_index] * (1.0 - fraction) + ordered[upper_index] * fraction


def _control_state(
    *,
    raw_score: float,
    mean: float | None,
    lower: float | None,
    upper: float | None,
    has_support: bool,
    deterministic_support: bool = False,
    explicitly_cleared: bool = False,
) -> ControlState:
    if explicitly_cleared:
        return ControlState.CLEARED
    if deterministic_support:
        return ControlState.CONFIRMED_COMPROMISED
    if mean is None or lower is None or upper is None:
        # Unvalidated evidence can raise suspicion, but can never justify the
        # calibrated "likely" state or automatic disruptive containment.
        return ControlState.SUSPICIOUS if has_support and raw_score >= 35.0 else ControlState.UNKNOWN
    if lower >= 0.70:
        return ControlState.LIKELY_COMPROMISED
    if mean >= 0.35:
        return ControlState.SUSPICIOUS
    if upper < 0.20:
        return ControlState.UNLIKELY
    return ControlState.UNKNOWN


def infer_entity_belief(
    entity_id: str,
    evidence: Iterable[EvidenceRecord],
    profiles: ProfileCollection,
    *,
    prior: float = DEFAULT_PRIOR,
    prior_calibration_status: CalibrationStatus | str = CalibrationStatus.UNVALIDATED,
    as_of: datetime | None = None,
    model_version: str = DEFAULT_MODEL_VERSION,
    interval_samples: int = 5_000,
    seed: int = 7,
) -> EntityBelief:
    """Fuse direct evidence for one entity using weighted log likelihood ratios."""

    _validate_unit_interval(prior, "prior")
    if interval_samples <= 0:
        raise ValueError("interval_samples must be positive")
    selected_records = [item for item in evidence if item.entity_id == entity_id]
    if as_of is None:
        as_of = max(
            (item.observed_at for item in selected_records),
            default=datetime.now(timezone.utc),
        )
    if as_of.tzinfo is None:
        raise ValueError("as_of must be timezone-aware")

    profile_map = _normalise_profiles(profiles)
    deduplicated = _deduplicate_evidence(selected_records, profile_map, as_of)
    log_odds = _logit(prior)
    for _, _, contribution in deduplicated:
        log_odds += contribution
    point_posterior = _logistic(log_odds)

    support = tuple(
        item.id
        for item, _, _ in deduplicated
        if item.polarity is EvidencePolarity.SUPPORTING and not item.explicit_clear
    )
    contradict = tuple(
        item.id
        for item, _, _ in deduplicated
        if item.polarity is EvidencePolarity.CONTRADICTING or item.explicit_clear
    )
    explicitly_cleared = any(item.explicit_clear for item, _, _ in deduplicated)
    deterministic_support = any(
        item.deterministic
        and item.polarity is EvidencePolarity.SUPPORTING
        and not item.explicit_clear
        for item, _, _ in deduplicated
    )

    raw_score = 0.0 if explicitly_cleared else 100.0 if deterministic_support else point_posterior * 100.0
    raw_score = round(min(100.0, max(0.0, raw_score)), 6)

    calibration_inputs: list[CalibrationStatus | str] = [prior_calibration_status]
    for _, profile, _ in deduplicated:
        calibration_inputs.append(
            profile.calibration_status if profile is not None else CalibrationStatus.UNVALIDATED
        )
    status = _combine_calibration_status(calibration_inputs)

    posterior_mean: float | None = None
    lower_90: float | None = None
    upper_90: float | None = None
    if status is not CalibrationStatus.UNVALIDATED:
        rng = random.Random(seed)
        samples: list[float] = []
        for _ in range(interval_samples):
            sampled_rates: dict[tuple[str, str, str], tuple[float, float]] = {}
            trial_log_odds = _logit(prior)
            for item, profile, _ in deduplicated:
                if profile is None:  # Defensive; calibration would be unvalidated.
                    continue
                profile_key = (profile.source, profile.event_type, profile.model_version)
                if profile_key not in sampled_rates:
                    sampled_tpr = rng.betavariate(
                        profile.true_positives + 1.0,
                        profile.false_negatives + 1.0,
                    )
                    sampled_fpr = rng.betavariate(
                        profile.false_positives + 1.0,
                        profile.true_negatives + 1.0,
                    )
                    sampled_rates[profile_key] = (
                        _clamp_probability(sampled_tpr),
                        _clamp_probability(sampled_fpr),
                    )
                sampled_tpr, sampled_fpr = sampled_rates[profile_key]
                if item.polarity is EvidencePolarity.SUPPORTING:
                    ratio = sampled_tpr / sampled_fpr
                else:
                    ratio = (1.0 - sampled_tpr) / max(1.0 - sampled_fpr, _EPSILON)
                trial_log_odds += _evidence_weight(item, as_of) * math.log(max(ratio, _EPSILON))
            samples.append(_logistic(trial_log_odds))

        # The point estimate follows the specified log-odds equation.  Expand
        # the sampled bounds when necessary so numerical Monte Carlo noise can
        # never produce an interval that excludes that estimate.
        posterior_mean = point_posterior
        lower_90 = min(_quantile(samples, 0.05), posterior_mean)
        upper_90 = max(_quantile(samples, 0.95), posterior_mean)
        if explicitly_cleared:
            posterior_mean = lower_90 = upper_90 = 0.0
        elif deterministic_support:
            posterior_mean = lower_90 = upper_90 = 1.0

    return EntityBelief(
        entity_id=entity_id,
        raw_belief_score=raw_score,
        posterior_mean=posterior_mean,
        lower_90=lower_90,
        upper_90=upper_90,
        calibration_status=status,
        control_state=_control_state(
            raw_score=raw_score,
            mean=posterior_mean,
            lower=lower_90,
            upper=upper_90,
            has_support=bool(support),
            deterministic_support=deterministic_support,
            explicitly_cleared=explicitly_cleared,
        ),
        supporting_evidence=support,
        contradicting_evidence=contradict,
        model_version=model_version,
        prior=prior,
        prior_provisional=(
            _coerce_calibration_status(prior_calibration_status)
            is CalibrationStatus.UNVALIDATED
        ),
    )


def infer_entity_beliefs(
    entity_ids: Iterable[str],
    evidence: Iterable[EvidenceRecord],
    profiles: ProfileCollection,
    *,
    prior: float = DEFAULT_PRIOR,
    priors: Mapping[str, float] | None = None,
    prior_calibration_status: CalibrationStatus | str = CalibrationStatus.UNVALIDATED,
    as_of: datetime | None = None,
    model_version: str = DEFAULT_MODEL_VERSION,
    interval_samples: int = 5_000,
    seed: int = 7,
) -> dict[str, EntityBelief]:
    """Infer comparable beliefs for a collection of entity identifiers."""

    evidence_records = list(evidence)
    profile_records = _normalise_profiles(profiles)
    if as_of is None:
        as_of = max(
            (item.observed_at for item in evidence_records),
            default=datetime.now(timezone.utc),
        )
    unique_ids = tuple(dict.fromkeys(str(item) for item in entity_ids))
    prior_by_entity = dict(priors or {})
    unknown_priors = set(prior_by_entity) - set(unique_ids)
    if unknown_priors:
        raise ValueError(
            f"priors reference unknown entities: {sorted(unknown_priors)}"
        )
    return {
        entity_id: infer_entity_belief(
            entity_id,
            evidence_records,
            profile_records,
            prior=prior_by_entity.get(entity_id, prior),
            prior_calibration_status=prior_calibration_status,
            as_of=as_of,
            model_version=model_version,
            interval_samples=interval_samples,
            seed=seed,
        )
        for entity_id in unique_ids
    }


def _wilson_interval(successes: int, trials: int) -> tuple[float, float]:
    if trials <= 0:
        raise ValueError("trials must be positive")
    proportion = successes / trials
    denominator = 1.0 + (_Z_90**2 / trials)
    centre = (proportion + (_Z_90**2 / (2.0 * trials))) / denominator
    margin = (
        _Z_90
        * math.sqrt(
            (proportion * (1.0 - proportion) / trials)
            + (_Z_90**2 / (4.0 * trials**2))
        )
        / denominator
    )
    return max(0.0, centre - margin), min(1.0, centre + margin)


def propagate_control_beliefs(
    entity_beliefs: Mapping[str, EntityBelief],
    attack_edges: Iterable[AttackEdge],
    *,
    trials: int = 5_000,
    seed: int = 7,
    max_steps: int = 8,
    model_version: str = "control-propagation-v1",
) -> dict[str, EntityBelief]:
    """Estimate entity control over a directed attack graph.

    Each edge is sampled exactly once in a trial.  Reachability then operates
    over that fixed sampled graph, so two overlapping paths cannot repeatedly
    resample or double-count their shared edge.
    """

    if trials <= 0:
        raise ValueError("trials must be positive")
    if max_steps < 0 or max_steps > 8:
        raise ValueError("max_steps must be between zero and eight")
    edges = list(attack_edges)
    if any(not isinstance(edge, AttackEdge) for edge in edges):
        raise TypeError("attack_edges must contain AttackEdge values")

    nodes = set(entity_beliefs)
    for edge in edges:
        nodes.add(edge.source)
        nodes.add(edge.target)
    ordered_nodes = sorted(nodes)
    ordered_edges = sorted(edges, key=lambda edge: (edge.source, edge.target, edge.id))

    calibration_inputs: list[CalibrationStatus | str] = [
        belief.calibration_status for belief in entity_beliefs.values()
    ] + [edge.calibration_status for edge in ordered_edges]
    calibrated = bool(entity_beliefs) and all(
        belief.posterior_mean is not None for belief in entity_beliefs.values()
    )
    status = _combine_calibration_status(calibration_inputs)
    if not calibrated:
        status = CalibrationStatus.UNVALIDATED

    direct_probability: dict[str, float] = {}
    for node in ordered_nodes:
        belief = entity_beliefs.get(node)
        if belief is None:
            direct_probability[node] = 0.0
        elif belief.control_state is ControlState.CONFIRMED_COMPROMISED:
            direct_probability[node] = 1.0
        elif belief.control_state is ControlState.CLEARED:
            direct_probability[node] = 0.0
        elif belief.posterior_mean is not None:
            direct_probability[node] = belief.posterior_mean
        else:
            # Only used to produce a labelled raw risk score.  It is never
            # returned or consumed as calibrated probability.
            direct_probability[node] = belief.raw_belief_score / 100.0

    rng = random.Random(seed)
    controlled_count = {node: 0 for node in ordered_nodes}
    for _ in range(trials):
        controlled = {
            node for node in ordered_nodes if rng.random() < direct_probability[node]
        }
        frontier = set(controlled)
        live_edges = [rng.random() < edge.probability for edge in ordered_edges]
        for _step in range(max_steps):
            if not frontier:
                break
            newly_controlled: set[str] = set()
            for edge, is_live in zip(ordered_edges, live_edges):
                if is_live and edge.source in frontier and edge.target not in controlled:
                    newly_controlled.add(edge.target)
            if not newly_controlled:
                break
            controlled.update(newly_controlled)
            frontier = newly_controlled
        for node in controlled:
            controlled_count[node] += 1

    result: dict[str, EntityBelief] = {}
    for node in ordered_nodes:
        base = entity_beliefs.get(node)
        frequency = controlled_count[node] / trials
        raw_score = round(frequency * 100.0, 6)
        mean: float | None = None
        lower: float | None = None
        upper: float | None = None
        if status is not CalibrationStatus.UNVALIDATED:
            mean = frequency
            lower, upper = _wilson_interval(controlled_count[node], trials)
            lower = min(lower, mean)
            upper = max(upper, mean)

        direct_confirmed = (
            base is not None
            and base.control_state is ControlState.CONFIRMED_COMPROMISED
        )
        direct_cleared = base is not None and base.control_state is ControlState.CLEARED
        result[node] = EntityBelief(
            entity_id=node,
            raw_belief_score=raw_score,
            posterior_mean=mean,
            lower_90=lower,
            upper_90=upper,
            calibration_status=status,
            control_state=_control_state(
                raw_score=raw_score,
                mean=mean,
                lower=lower,
                upper=upper,
                has_support=bool(base and base.supporting_evidence) or frequency > 0.0,
                deterministic_support=direct_confirmed,
                explicitly_cleared=direct_cleared,
            ),
            supporting_evidence=base.supporting_evidence if base else (),
            contradicting_evidence=base.contradicting_evidence if base else (),
            model_version=model_version,
            prior=base.prior if base else 0.0,
            prior_provisional=(
                base.prior_provisional if base else status is CalibrationStatus.UNVALIDATED
            ),
        )
    return result


def stable_seed(namespace: str, base_seed: int = 7) -> int:
    """Return a process-independent seed for callers partitioning simulations."""

    digest = hashlib.sha256(namespace.encode("utf-8")).digest()
    return base_seed ^ int.from_bytes(digest[:8], "big")
