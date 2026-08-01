"""Trusted, analysis-only worker for Supabase triage queue jobs.

The worker deliberately exposes a very small dispatch surface. Queue messages
can request deterministic Monte Carlo rollouts or comparisons of hash-only
integrity manifests. They cannot name Python callables, execute response
actions, or submit raw evidence.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import re
from dataclasses import asdict, dataclass
from typing import Any, Mapping

from .integrity import IntegrityManifest, compare_manifests, merkle_root


MAX_PAYLOAD_BYTES = 256 * 1024
MAX_ANALYSIS_RESULT_BYTES = 12 * 1024
MAX_PATH_PROBABILITIES = 4_096
MAX_SIMULATIONS = 100_000
MAX_MANIFEST_ENTRIES = 4_096
MAX_BATCH_SIZE = 25

SUPPORTED_JOB_TYPES = frozenset({"seeded_rollout", "integrity_compare"})

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$")
_ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class TriageJobError(ValueError):
    """A bounded queue-job failure safe to report by error code."""

    def __init__(self, code: str, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.retryable = retryable


@dataclass(frozen=True)
class JobOutcome:
    """Minimal, non-sensitive status returned by one worker drain."""

    job_id: int
    status: str
    error_code: str | None = None


def canonical_json_bytes(value: Any) -> bytes:
    """Encode JSON deterministically for queue payload and result digests."""
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise TriageJobError("invalid_json", "value is not canonical JSON") from exc
    return encoded


def json_sha256(value: Any) -> str:
    """Return the digest used by the queue's payload/result contract."""
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _require_mapping(value: Any, *, code: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TriageJobError(code, "expected a JSON object")
    if not all(isinstance(key, str) for key in value):
        raise TriageJobError(code, "object keys must be strings")
    return value


def _require_exact_keys(
    value: Mapping[str, Any],
    *,
    required: set[str],
    optional: set[str] = frozenset(),
) -> None:
    missing = required - set(value)
    unknown = set(value) - required - optional
    if missing:
        raise TriageJobError("missing_fields", "required job fields are missing")
    if unknown:
        raise TriageJobError("unknown_fields", "unexpected job fields were supplied")


def _require_identifier(value: Any, *, field: str) -> str:
    text = str(value).strip() if value is not None else ""
    if not _IDENTIFIER.fullmatch(text):
        raise TriageJobError("invalid_identifier", f"{field} is invalid")
    return text


def _validate_envelope(message: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
    _require_exact_keys(
        message,
        required={
            "workspace_id",
            "incident_id",
            "job_type",
            "payload",
            "payload_sha256",
            "idempotency_key",
        },
    )
    _require_identifier(message["workspace_id"], field="workspace_id")
    _require_identifier(message["incident_id"], field="incident_id")
    _require_identifier(message["idempotency_key"], field="idempotency_key")

    job_type = str(message["job_type"]).strip()
    if job_type not in SUPPORTED_JOB_TYPES:
        raise TriageJobError("unsupported_job_type", "job type is not analysis-only")

    payload = _require_mapping(message["payload"], code="invalid_payload")
    payload_bytes = canonical_json_bytes(payload)
    if len(payload_bytes) > MAX_PAYLOAD_BYTES:
        raise TriageJobError("payload_too_large", "job payload exceeds the size limit")

    claimed_digest = str(message["payload_sha256"]).strip().lower()
    if not _SHA256.fullmatch(claimed_digest):
        raise TriageJobError("invalid_payload_digest", "payload digest is invalid")
    actual_digest = hashlib.sha256(payload_bytes).hexdigest()
    if actual_digest != claimed_digest:
        raise TriageJobError("payload_digest_mismatch", "payload digest does not match")
    return job_type, payload


def _seeded_rollout(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_exact_keys(
        payload,
        required={"path_probabilities"},
        optional={"seed", "simulations"},
    )
    raw_probabilities = payload["path_probabilities"]
    if not isinstance(raw_probabilities, list):
        raise TriageJobError("invalid_probabilities", "path probabilities must be a list")
    if len(raw_probabilities) > MAX_PATH_PROBABILITIES:
        raise TriageJobError("too_many_paths", "too many path probabilities")

    probabilities: list[float] = []
    for raw_value in raw_probabilities:
        if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
            raise TriageJobError("invalid_probability", "probability must be numeric")
        value = float(raw_value)
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            raise TriageJobError("invalid_probability", "probability must be in [0, 1]")
        probabilities.append(value)

    seed = payload.get("seed", 7)
    simulations = payload.get("simulations", 1_000)
    if isinstance(seed, bool) or not isinstance(seed, int) or not -(2**63) <= seed < 2**63:
        raise TriageJobError("invalid_seed", "seed must be a signed 64-bit integer")
    if (
        isinstance(simulations, bool)
        or not isinstance(simulations, int)
        or not 1 <= simulations <= MAX_SIMULATIONS
    ):
        raise TriageJobError("invalid_simulations", "simulation count is out of bounds")

    rng = random.Random(seed)
    compromised = sum(
        any(rng.random() < probability for probability in probabilities)
        for _ in range(simulations)
    )
    return {
        "seed": seed,
        "simulations": simulations,
        "compromise_rate": round(compromised / simulations, 6),
    }


def _manifest_entries(value: Any, *, field: str) -> dict[str, str]:
    raw_entries = _require_mapping(value, code="invalid_manifest")
    if len(raw_entries) > MAX_MANIFEST_ENTRIES:
        raise TriageJobError("manifest_too_large", "manifest has too many entries")

    entries: dict[str, str] = {}
    for raw_path, raw_digest in raw_entries.items():
        path = raw_path.strip()
        parts = path.replace("\\", "/").split("/")
        if (
            not path
            or len(path) > 1_024
            or path.startswith(("/", "\\"))
            or "\x00" in path
            or ".." in parts
        ):
            raise TriageJobError("invalid_manifest_path", f"{field} contains an invalid path")
        digest = str(raw_digest).strip().lower()
        if not _SHA256.fullmatch(digest):
            raise TriageJobError(
                "invalid_manifest_digest",
                f"{field} contains an invalid SHA-256 digest",
            )
        entries[path] = digest
    return entries


def _integrity_compare(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_exact_keys(
        payload,
        required={"trusted_entries", "observed_entries"},
        optional={"trusted_root", "observed_root"},
    )
    trusted_entries = _manifest_entries(payload["trusted_entries"], field="trusted_entries")
    observed_entries = _manifest_entries(payload["observed_entries"], field="observed_entries")
    trusted_root = merkle_root(trusted_entries)
    observed_root = merkle_root(observed_entries)

    for field, actual in (("trusted_root", trusted_root), ("observed_root", observed_root)):
        expected = payload.get(field)
        if expected is not None:
            expected_text = str(expected).strip().lower()
            if not _SHA256.fullmatch(expected_text) or expected_text != actual:
                raise TriageJobError("manifest_root_mismatch", f"{field} does not match")

    deltas = compare_manifests(
        IntegrityManifest(trusted_entries, trusted_root),
        IntegrityManifest(observed_entries, observed_root),
    )
    serialized_deltas = [asdict(delta) for delta in deltas]
    bounded_deltas: list[dict[str, Any]] = []
    for delta in serialized_deltas:
        candidate = {
            "trusted_root": trusted_root,
            "observed_root": observed_root,
            "delta_count": len(serialized_deltas),
            "returned_delta_count": len(bounded_deltas) + 1,
            "truncated": len(bounded_deltas) + 1 < len(serialized_deltas),
            "deltas": [*bounded_deltas, delta],
        }
        if len(canonical_json_bytes(candidate)) > MAX_ANALYSIS_RESULT_BYTES:
            break
        bounded_deltas.append(delta)

    return {
        "trusted_root": trusted_root,
        "observed_root": observed_root,
        "delta_count": len(serialized_deltas),
        "returned_delta_count": len(bounded_deltas),
        "truncated": len(bounded_deltas) < len(serialized_deltas),
        "deltas": bounded_deltas,
    }


def process_triage_job(message: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and execute one closed-set, non-mutating analysis request."""
    envelope = _require_mapping(message, code="invalid_envelope")
    job_type, payload = _validate_envelope(envelope)
    if job_type == "seeded_rollout":
        analysis = _seeded_rollout(payload)
    elif job_type == "integrity_compare":
        analysis = _integrity_compare(payload)
    else:  # pragma: no cover - guarded by the closed allowlist above
        raise TriageJobError("unsupported_job_type", "job type is not supported")
    return {
        "schema_version": 1,
        "workspace_id": envelope["workspace_id"],
        "incident_id": envelope["incident_id"],
        "idempotency_key": envelope["idempotency_key"],
        "job_type": job_type,
        "analysis": analysis,
    }


class SupabaseTriageQueue:
    """Narrow RPC-only Supabase client used by the trusted worker."""

    def __init__(self, client: Any, worker_id: str):
        self.client = client
        self.worker_id = _require_identifier(worker_id, field="worker_id")
        if len(self.worker_id) > 200:
            raise TriageJobError("invalid_identifier", "worker_id is too long")

    @classmethod
    def from_environment(
        cls,
        worker_id: str,
        values: Mapping[str, Any] | None = None,
    ) -> "SupabaseTriageQueue":
        """Create a worker with its dedicated key, never a dashboard credential."""
        source = values if values is not None else os.environ
        url = str(source.get("SUPABASE_URL", "")).strip()
        key = str(source.get("SUPABASE_WORKER_KEY", "")).strip()
        if not url or not key:
            raise RuntimeError("SUPABASE_URL and SUPABASE_WORKER_KEY are required")
        try:
            from supabase import create_client
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError("install the Supabase optional dependency") from exc
        from .supabase_store import normalize_supabase_url

        return cls(create_client(normalize_supabase_url(url), key), worker_id)

    def _rpc(self, name: str, params: Mapping[str, Any]) -> Any:
        return self.client.rpc(name, dict(params)).execute().data

    def claim(
        self,
        *,
        batch_size: int = 4,
        visibility_timeout_seconds: int = 60,
    ) -> list[dict[str, Any]]:
        if isinstance(batch_size, bool) or not 1 <= batch_size <= MAX_BATCH_SIZE:
            raise ValueError(f"batch_size must be between 1 and {MAX_BATCH_SIZE}")
        if (
            isinstance(visibility_timeout_seconds, bool)
            or not 30 <= visibility_timeout_seconds <= 3_600
        ):
            raise ValueError("visibility timeout must be between 30 and 3600 seconds")
        data = self._rpc(
            "claim_triage_jobs",
            {
                "p_worker_id": self.worker_id,
                "p_batch_size": batch_size,
                "p_visibility_timeout_seconds": visibility_timeout_seconds,
            },
        )
        if data is None:
            return []
        if not isinstance(data, list) or not all(isinstance(item, Mapping) for item in data):
            raise RuntimeError("claim_triage_jobs returned an invalid response")
        return [dict(item) for item in data]

    def complete(self, job_id: int, result: Mapping[str, Any]) -> bool:
        data = self._rpc(
            "complete_triage_job",
            {
                "p_job_id": int(job_id),
                "p_worker_id": self.worker_id,
                "p_result": dict(result),
                "p_result_sha256": json_sha256(result),
            },
        )
        return bool(data)

    def fail(self, job_id: int, error_code: str, *, retryable: bool) -> bool:
        if not _ERROR_CODE.fullmatch(error_code):
            raise ValueError("error_code is invalid")
        data = self._rpc(
            "fail_triage_job",
            {
                "p_job_id": int(job_id),
                "p_worker_id": self.worker_id,
                "p_error_code": error_code,
                "p_retryable": bool(retryable),
            },
        )
        return bool(data)


def run_worker_once(
    queue: SupabaseTriageQueue,
    *,
    batch_size: int = 4,
    visibility_timeout_seconds: int = 60,
) -> tuple[JobOutcome, ...]:
    """Claim one batch and acknowledge each job without leaking exception text."""
    outcomes: list[JobOutcome] = []
    for row in queue.claim(
        batch_size=batch_size,
        visibility_timeout_seconds=visibility_timeout_seconds,
    ):
        try:
            job_id = int(row["job_id"])
            message = _require_mapping(row["message"], code="invalid_envelope")
            result = process_triage_job(message)
            if not queue.complete(job_id, result):
                outcomes.append(JobOutcome(job_id, "completion_rejected", "receipt_rejected"))
            else:
                outcomes.append(JobOutcome(job_id, "completed"))
        except TriageJobError as exc:
            job_id = int(row.get("job_id", 0))
            queue.fail(job_id, exc.code, retryable=exc.retryable)
            outcomes.append(JobOutcome(job_id, "failed", exc.code))
        except Exception:
            job_id = int(row.get("job_id", 0))
            queue.fail(job_id, "worker_internal_error", retryable=True)
            outcomes.append(JobOutcome(job_id, "failed", "worker_internal_error"))
    return tuple(outcomes)
