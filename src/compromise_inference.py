"""Evidence-driven compromise beliefs and deterministic graph propagation.

Business impact and target attractiveness deliberately stay outside this
module.  It answers a narrower question: how strongly does the available
evidence support attacker control of a particular digital entity?

Probability fields are populated only when every required prior, sensor, and
edge input is calibrated.  Otherwise callers receive a clearly labelled raw
belief score for ranking, never a number presented as probability.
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
BEHAVIORAL_HALF_LIFE_HOURS = 6.0
_EPSILON = 1e-12
_Z_90 = 1.6448536269514722


class CalibrationStatus(str, Enum):
    EMPIRICAL = "empirical"
    SYNTHETIC_CALIBRATED = "synthetic-calibrated"
    SYNTHETIC = "synthetic-calibrated"  # backwards-friendly alias
    UNVALIDATED = "unvalidated"


class ControlState(str, Enum):
    UNKNOWN = "unknown"
    UNLIKELY = "unlikely"
    SUSPICIOUS = "suspicious"
    LIKELY_COMPROMISED = "likely_compromised"
    CONFIRMED_COMPROMISED = "confirmed_compromised"
    CLEARED = "cleared"


class EvidencePolarity(str, Enum):
    SUPPORTING = "supporting"
    CONTRADICTING = "contradicting"


def _calibration(value: CalibrationStatus | str) -> CalibrationStatus:
    if isinstance(value, CalibrationStatus):
        return value
    normalized = str(value).strip().lower().replace("_", "-")
    if normalized in {"synthetic", "synthetic-calibrated"}:
        return CalibrationStatus.SYNTHETIC_CALIBRATED
    return CalibrationStatus(normalized)


def _polarity(value: EvidencePolarity | str) -> EvidencePolarity:
    if isinstance(value, EvidencePolarity):
        return value
    normalized = str(value).strip().lower().replace("_", "-")
    if normalized in {"support", "supports", "positive", "for"}:
        return EvidencePolarity.SUPPORTING
    if normalized in {"against", "negative", "benign", "contradicts"}:
        return EvidencePolarity.CONTRADICTING
    return EvidencePolarity(normalized)


def _unit(value: float, label: str) -> float:
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ValueError(f"{label} must be between zero and one")
    return number


def _clamp(value: float) -> float:
    return min(1.0 - _EPSILON, max(_EPSILON, value))


def _logit(value: float) -> float:
    probability = _clamp(value)
    return math.log(probability / (1.0 - probability))


def _logistic(value: float) -> float:
    if value >= 0:
        term = math.exp(-value)
        return 1.0 / (1.0 + term)
    term = math.exp(value)
    return term / (1.0 + term)


@dataclass(frozen=True)
class SensorProfile:
    """Labelled outcomes for one sensor/event pair.

    Likelihood ratios use Laplace smoothing so a finite validation set cannot
    create infinite confidence from zero observed false positives/negatives.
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
        if not self.source or not self.event_type:
            raise ValueError("sensor source and event_type are required")
        for name in (
            "true_positives",
            "false_positives",
            "true_negatives",
            "false_negatives",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        object.__setattr__(self, "calibration_status", _calibration(self.calibration_status))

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
        return (1.0 - self.true_positive_rate) / max(
            1.0 - self.false_positive_rate, _EPSILON
        )


_NON_DECAYING_EVENTS = {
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
    """Normalized evidence about one account/session/device/workload/etc."""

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
        object.__setattr__(self, "polarity", _polarity(self.polarity))
        _unit(self.confidence, "confidence")
        _unit(self.quality, "quality")

    @property
    def decays(self) -> bool:
        event = self.event_type.strip().lower().replace("_", "-").replace(" ", "-")
        return (
            self.behavioral
            and not self.deterministic
            and not self.explicit_clear
            and event not in _NON_DECAYING_EVENTS
        )

    @classmethod
    def from_observation(
        cls,
        observation: Mapping[str, Any] | Any,
        *,
        entity_id: str | None = None,
    ) -> "EvidenceRecord":
        """Adapt a triage Observation without importing its module."""

        def read(name: str, default: Any = None) -> Any:
            if isinstance(observation, Mapping):
                return observation.get(name, default)
            return getattr(observation, name, default)

        metadata = dict(read("metadata", {}) or {})
        entity_ids = tuple(str(item) for item in (read("entity_ids", ()) or ()))
        selected = entity_id
        if selected is None:
            if len(entity_ids) != 1:
                raise ValueError(
                    "entity_id is required when an observation references multiple entities"
                )
            selected = entity_ids[0]
        elif entity_ids and selected not in entity_ids:
            raise ValueError("entity_id is not referenced by the observation")

        observed_at = read("observed_at")
        if isinstance(observed_at, str):
            observed_at = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        if observed_at is None:
            observed_at = datetime.now(timezone.utc)
        event_type = str(read("event_type", "event"))
        event = event_type.lower().replace("_", "-").replace(" ", "-")
        deterministic_default = event in _NON_DECAYING_EVENTS
        clear_default = event in {"analyst-cleared", "entity-cleared", "verified-clean"}
        return cls(
            id=str(read("id")),
            entity_id=str(selected),
            source=str(read("source", "unknown")),
            event_type=event_type,
            observed_at=observed_at,
            correlation_id=(
                str(metadata["correlation_id"])
                if metadata.get("correlation_id") is not None
                else None
            ),
            polarity=_polarity(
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
        object.__setattr__(self, "calibration_status", _calibration(self.calibration_status))
        if not isinstance(self.control_state, ControlState):
            object.__setattr__(self, "control_state", ControlState(str(self.control_state)))
        _unit(self.prior, "prior")
        interval = (self.posterior_mean, self.lower_90, self.upper_90)
        if self.calibration_status is CalibrationStatus.UNVALIDATED:
            if any(value is not None for value in interval):
                raise ValueError("unvalidated beliefs must hide probability fields")
        elif any(value is None for value in interval):
            raise ValueError("calibrated beliefs require mean and 90% interval")
        else:
            mean = float(self.posterior_mean)  # type: ignore[arg-type]
            lower = float(self.lower_90)  # type: ignore[arg-type]
            upper = float(self.upper_90)  # type: ignore[arg-type]
            for label, value in (
                ("posterior_mean", mean),
                ("lower_90", lower),
                ("upper_90", upper),
            ):
                _unit(value, label)
            if not lower <= mean <= upper:
                raise ValueError("probability interval must contain posterior_mean")

    @property
    def raw_score(self) -> float:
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
    source: str
    target: str
    probability: float
    calibration_status: CalibrationStatus = CalibrationStatus.UNVALIDATED
    model_version: str = "attack-edge-v1"
    edge_id: str | None = None

    def __post_init__(self) -> None:
        if not self.source or not self.target:
            raise ValueError("attack edges require source and target")
        _unit(self.probability, "edge probability")
        object.__setattr__(self, "calibration_status", _calibration(self.calibration_status))

    @property
    def id(self) -> str:
        return self.edge_id or f"{self.source}->{self.target}"


ProfileCollection = Mapping[Any, SensorProfile] | Iterable[SensorProfile]


def _profiles(profiles: ProfileCollection) -> dict[Any, SensorProfile]:
    result: dict[Any, SensorProfile] = {}
    items = profiles.items() if isinstance(profiles, Mapping) else ((None, p) for p in profiles)
    for supplied_key, profile in items:
        if not isinstance(profile, SensorProfile):
            raise TypeError("profiles must contain SensorProfile values")
        if supplied_key is not None:
            result[supplied_key] = profile
        result[profile.key] = profile
    return result


def _profile_for(profiles: Mapping[Any, SensorProfile], item: EvidenceRecord) -> SensorProfile | None:
    keys: Sequence[Any] = (
        (item.source, item.event_type),
        f"{item.source}:{item.event_type}",
        item.event_type,
        item.source,
    )
    return next((profiles[key] for key in keys if key in profiles), None)


def _combined_status(statuses: Iterable[CalibrationStatus | str]) -> CalibrationStatus:
    values = [_calibration(value) for value in statuses]
    if not values or CalibrationStatus.UNVALIDATED in values:
        return CalibrationStatus.UNVALIDATED
    if all(value is CalibrationStatus.EMPIRICAL for value in values):
        return CalibrationStatus.EMPIRICAL
    return CalibrationStatus.SYNTHETIC_CALIBRATED


def _weight(item: EvidenceRecord, as_of: datetime) -> float:
    age_hours = max(0.0, (as_of - item.observed_at).total_seconds()) / 3600.0
    decay = (
        0.5 ** (age_hours / BEHAVIORAL_HALF_LIFE_HOURS)
        if item.decays
        else 1.0
    )
    return item.confidence * item.quality * decay


def _contribution(
    item: EvidenceRecord,
    profile: SensorProfile | None,
    as_of: datetime,
) -> float:
    weight = _weight(item, as_of)
    if profile is None:
        # Monotonic ranking heuristic only; never exposed as probability.
        return (2.0 if item.polarity is EvidencePolarity.SUPPORTING else -2.0) * weight
    ratio = (
        profile.positive_likelihood_ratio
        if item.polarity is EvidencePolarity.SUPPORTING
        else profile.negative_likelihood_ratio
    )
    return weight * math.log(max(ratio, _EPSILON))


def _deduplicate(
    records: Iterable[EvidenceRecord],
    profiles: Mapping[Any, SensorProfile],
    as_of: datetime,
) -> list[tuple[EvidenceRecord, SensorProfile | None, float]]:
    strongest: dict[
        tuple[str, str, str, str, int],
        tuple[EvidenceRecord, SensorProfile | None, float],
    ] = {}
    for item in sorted(records, key=lambda value: (value.observed_at, value.id)):
        profile = _profile_for(profiles, item)
        contribution = _contribution(item, profile, as_of)
        key = (
            item.source,
            item.event_type,
            item.correlation_id or "__uncorrelated__",
            item.entity_id,
            int(item.observed_at.timestamp()) // 300,
        )
        previous = strongest.get(key)
        if previous is None or abs(contribution) > abs(previous[2]):
            strongest[key] = (item, profile, contribution)
    return sorted(strongest.values(), key=lambda row: (row[0].observed_at, row[0].id))


def _quantile(values: Sequence[float], probability: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    low = int(math.floor(position))
    high = int(math.ceil(position))
    if low == high:
        return ordered[low]
    fraction = position - low
    return ordered[low] * (1.0 - fraction) + ordered[high] * fraction


def _state(
    raw: float,
    mean: float | None,
    lower: float | None,
    upper: float | None,
    *,
    has_support: bool,
    deterministic: bool = False,
    cleared: bool = False,
) -> ControlState:
    if cleared:
        return ControlState.CLEARED
    if deterministic:
        return ControlState.CONFIRMED_COMPROMISED
    if mean is None or lower is None or upper is None:
        return ControlState.SUSPICIOUS if has_support and raw >= 35.0 else ControlState.UNKNOWN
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
    """Fuse one entity's direct evidence with weighted log likelihood ratios."""

    _unit(prior, "prior")
    if interval_samples <= 0:
        raise ValueError("interval_samples must be positive")
    records = [item for item in evidence if item.entity_id == entity_id]
    if as_of is None:
        as_of = max(
            (item.observed_at for item in records),
            default=datetime.now(timezone.utc),
        )
    if as_of.tzinfo is None:
        raise ValueError("as_of must be timezone-aware")

    profile_map = _profiles(profiles)
    selected = _deduplicate(records, profile_map, as_of)
    log_odds = _logit(prior) + sum(row[2] for row in selected)
    point = _logistic(log_odds)
    support = tuple(
        item.id
        for item, _, _ in selected
        if item.polarity is EvidencePolarity.SUPPORTING and not item.explicit_clear
    )
    contradict = tuple(
        item.id
        for item, _, _ in selected
        if item.polarity is EvidencePolarity.CONTRADICTING or item.explicit_clear
    )
    cleared = any(item.explicit_clear for item, _, _ in selected)
    deterministic = any(
        item.deterministic
        and item.polarity is EvidencePolarity.SUPPORTING
        and not item.explicit_clear
        for item, _, _ in selected
    )
    raw = 0.0 if cleared else 100.0 if deterministic else point * 100.0
    raw = round(min(100.0, max(0.0, raw)), 6)

    inputs: list[CalibrationStatus | str] = [prior_calibration_status]
    inputs.extend(
        profile.calibration_status if profile else CalibrationStatus.UNVALIDATED
        for _, profile, _ in selected
    )
    status = _combined_status(inputs)
    mean = lower = upper = None
    if status is not CalibrationStatus.UNVALIDATED:
        rng = random.Random(seed)
        samples: list[float] = []
        for _ in range(interval_samples):
            sampled_rates: dict[tuple[str, str, str], tuple[float, float]] = {}
            trial_log_odds = _logit(prior)
            for item, profile, _ in selected:
                if profile is None:  # pragma: no cover - guarded by status
                    continue
                key = (profile.source, profile.event_type, profile.model_version)
                if key not in sampled_rates:
                    sampled_rates[key] = (
                        _clamp(
                            rng.betavariate(
                                profile.true_positives + 1.0,
                                profile.false_negatives + 1.0,
                            )
                        ),
                        _clamp(
                            rng.betavariate(
                                profile.false_positives + 1.0,
                                profile.true_negatives + 1.0,
                            )
                        ),
                    )
                tpr, fpr = sampled_rates[key]
                ratio = (
                    tpr / fpr
                    if item.polarity is EvidencePolarity.SUPPORTING
                    else (1.0 - tpr) / max(1.0 - fpr, _EPSILON)
                )
                trial_log_odds += _weight(item, as_of) * math.log(max(ratio, _EPSILON))
            samples.append(_logistic(trial_log_odds))
        mean = point
        lower = min(_quantile(samples, 0.05), mean)
        upper = max(_quantile(samples, 0.95), mean)
        if cleared:
            mean = lower = upper = 0.0
        elif deterministic:
            mean = lower = upper = 1.0

    return EntityBelief(
        entity_id=entity_id,
        raw_belief_score=raw,
        posterior_mean=mean,
        lower_90=lower,
        upper_90=upper,
        calibration_status=status,
        control_state=_state(
            raw,
            mean,
            lower,
            upper,
            has_support=bool(support),
            deterministic=deterministic,
            cleared=cleared,
        ),
        supporting_evidence=support,
        contradicting_evidence=contradict,
        model_version=model_version,
        prior=prior,
        prior_provisional=_calibration(prior_calibration_status)
        is CalibrationStatus.UNVALIDATED,
    )


def infer_entity_beliefs(
    entity_ids: Iterable[str],
    evidence: Iterable[EvidenceRecord],
    profiles: ProfileCollection,
    *,
    prior: float = DEFAULT_PRIOR,
    prior_calibration_status: CalibrationStatus | str = CalibrationStatus.UNVALIDATED,
    as_of: datetime | None = None,
    model_version: str = DEFAULT_MODEL_VERSION,
    interval_samples: int = 5_000,
    seed: int = 7,
) -> dict[str, EntityBelief]:
    records = list(evidence)
    profile_map = _profiles(profiles)
    if as_of is None:
        as_of = max(
            (item.observed_at for item in records),
            default=datetime.now(timezone.utc),
        )
    return {
        entity_id: infer_entity_belief(
            entity_id,
            records,
            profile_map,
            prior=prior,
            prior_calibration_status=prior_calibration_status,
            as_of=as_of,
            model_version=model_version,
            interval_samples=interval_samples,
            seed=seed,
        )
        for entity_id in dict.fromkeys(str(item) for item in entity_ids)
    }


def _wilson(successes: int, trials: int) -> tuple[float, float]:
    proportion = successes / trials
    denominator = 1.0 + _Z_90**2 / trials
    center = (proportion + _Z_90**2 / (2.0 * trials)) / denominator
    margin = (
        _Z_90
        * math.sqrt(
            proportion * (1.0 - proportion) / trials
            + _Z_90**2 / (4.0 * trials**2)
        )
        / denominator
    )
    return max(0.0, center - margin), min(1.0, center + margin)


def propagate_control_beliefs(
    entity_beliefs: Mapping[str, EntityBelief],
    attack_edges: Iterable[AttackEdge],
    *,
    trials: int = 5_000,
    seed: int = 7,
    max_steps: int = 8,
    model_version: str = "control-propagation-v1",
) -> dict[str, EntityBelief]:
    """Propagate control through one fixed sampled attack graph per trial."""

    if trials <= 0:
        raise ValueError("trials must be positive")
    if not 0 <= max_steps <= 8:
        raise ValueError("max_steps must be between zero and eight")
    edges = list(attack_edges)
    if any(not isinstance(edge, AttackEdge) for edge in edges):
        raise TypeError("attack_edges must contain AttackEdge values")
    nodes = set(entity_beliefs)
    for edge in edges:
        nodes.update((edge.source, edge.target))
    ordered_nodes = sorted(nodes)
    ordered_edges = sorted(edges, key=lambda edge: (edge.source, edge.target, edge.id))

    status = _combined_status(
        [belief.calibration_status for belief in entity_beliefs.values()]
        + [edge.calibration_status for edge in ordered_edges]
    )
    if not entity_beliefs or any(
        belief.posterior_mean is None for belief in entity_beliefs.values()
    ):
        status = CalibrationStatus.UNVALIDATED

    direct: dict[str, float] = {}
    for node in ordered_nodes:
        belief = entity_beliefs.get(node)
        if belief is None or belief.control_state is ControlState.CLEARED:
            direct[node] = 0.0
        elif belief.control_state is ControlState.CONFIRMED_COMPROMISED:
            direct[node] = 1.0
        elif belief.posterior_mean is not None:
            direct[node] = belief.posterior_mean
        else:
            direct[node] = belief.raw_belief_score / 100.0

    rng = random.Random(seed)
    counts = {node: 0 for node in ordered_nodes}
    for _ in range(trials):
        controlled = {node for node in ordered_nodes if rng.random() < direct[node]}
        frontier = set(controlled)
        # Each attack edge is sampled once, then shared by every overlapping path.
        live_edges = [rng.random() < edge.probability for edge in ordered_edges]
        for _step in range(max_steps):
            if not frontier:
                break
            added = {
                edge.target
                for edge, live in zip(ordered_edges, live_edges)
                if live and edge.source in frontier and edge.target not in controlled
            }
            if not added:
                break
            controlled.update(added)
            frontier = added
        for node in controlled:
            counts[node] += 1

    result: dict[str, EntityBelief] = {}
    for node in ordered_nodes:
        base = entity_beliefs.get(node)
        frequency = counts[node] / trials
        raw = round(frequency * 100.0, 6)
        mean = lower = upper = None
        if status is not CalibrationStatus.UNVALIDATED:
            mean = frequency
            lower, upper = _wilson(counts[node], trials)
            lower, upper = min(lower, mean), max(upper, mean)
        confirmed = bool(
            base and base.control_state is ControlState.CONFIRMED_COMPROMISED
        )
        cleared = bool(base and base.control_state is ControlState.CLEARED)
        result[node] = EntityBelief(
            entity_id=node,
            raw_belief_score=raw,
            posterior_mean=mean,
            lower_90=lower,
            upper_90=upper,
            calibration_status=status,
            control_state=_state(
                raw,
                mean,
                lower,
                upper,
                has_support=bool(base and base.supporting_evidence) or frequency > 0,
                deterministic=confirmed,
                cleared=cleared,
            ),
            supporting_evidence=base.supporting_evidence if base else (),
            contradicting_evidence=base.contradicting_evidence if base else (),
            model_version=model_version,
            prior=base.prior if base else 0.0,
            prior_provisional=base.prior_provisional if base else True,
        )
    return result


def stable_seed(namespace: str, base_seed: int = 7) -> int:
    """Return a deterministic process-independent partition seed."""

    digest = hashlib.sha256(namespace.encode("utf-8")).digest()
    return base_seed ^ int.from_bytes(digest[:8], "big")

