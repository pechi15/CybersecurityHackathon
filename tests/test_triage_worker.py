from __future__ import annotations

import pytest

from src.integrity import merkle_root, sha256_hex
from src.triage_worker import (
    SupabaseTriageQueue,
    TriageJobError,
    canonical_json_bytes,
    json_sha256,
    process_triage_job,
    run_worker_once,
)


def envelope(job_type: str, payload: dict, *, digest: str | None = None) -> dict:
    return {
        "workspace_id": "11111111-1111-1111-1111-111111111111",
        "incident_id": "incident-1",
        "job_type": job_type,
        "payload": payload,
        "payload_sha256": digest or json_sha256(payload),
        "idempotency_key": "incident-1:analysis:1",
    }


class RPCRequest:
    def __init__(self, response):
        self.response = response

    def execute(self):
        return type("Response", (), {"data": self.response})()


class RecordingRPCClient:
    def __init__(self, claimed):
        self.claimed = claimed
        self.calls = []

    def rpc(self, name, params):
        self.calls.append((name, params))
        if name == "claim_triage_jobs":
            return RPCRequest(self.claimed)
        return RPCRequest(True)


def test_seeded_rollout_is_deterministic_and_digest_bound() -> None:
    message = envelope(
        "seeded_rollout",
        {"path_probabilities": [0.2, 0.4], "seed": 42, "simulations": 500},
    )
    first = process_triage_job(message)
    second = process_triage_job(message)
    assert first == second
    assert first["analysis"]["simulations"] == 500
    assert 0.0 <= first["analysis"]["compromise_rate"] <= 1.0

    message["payload"]["seed"] = 43
    with pytest.raises(TriageJobError, match="digest") as failure:
        process_triage_job(message)
    assert failure.value.code == "payload_digest_mismatch"


def test_integrity_job_accepts_hashes_only_and_checks_merkle_roots() -> None:
    trusted = {"a.txt": sha256_hex("one"), "b.txt": sha256_hex("two")}
    observed = {"a.txt": sha256_hex("changed"), "c.txt": sha256_hex("three")}
    payload = {
        "trusted_entries": trusted,
        "observed_entries": observed,
        "trusted_root": merkle_root(trusted),
        "observed_root": merkle_root(observed),
    }
    result = process_triage_job(envelope("integrity_compare", payload))["analysis"]
    assert [(item["path"], item["status"]) for item in result["deltas"]] == [
        ("a.txt", "modified"),
        ("b.txt", "missing"),
        ("c.txt", "added"),
    ]

    raw_content = {"trusted_content": {"a.txt": "secret"}, "observed_entries": observed}
    with pytest.raises(TriageJobError) as failure:
        process_triage_job(envelope("integrity_compare", raw_content))
    assert failure.value.code in {"missing_fields", "unknown_fields"}


def test_worker_calls_only_receipt_checked_queue_rpcs() -> None:
    payload = {"path_probabilities": [0.5], "seed": 9, "simulations": 20}
    client = RecordingRPCClient([{"job_id": 17, "message": envelope("seeded_rollout", payload)}])
    queue = SupabaseTriageQueue(client, "modal:worker-1")

    outcomes = run_worker_once(queue, batch_size=1, visibility_timeout_seconds=30)
    assert outcomes[0].status == "completed"
    assert [name for name, _params in client.calls] == [
        "claim_triage_jobs",
        "complete_triage_job",
    ]
    complete_params = client.calls[1][1]
    assert complete_params["p_worker_id"] == "modal:worker-1"
    assert complete_params["p_result_sha256"] == json_sha256(complete_params["p_result"])


def test_action_like_job_is_terminally_rejected_without_exception_text() -> None:
    payload = {"proposal_id": "danger"}
    client = RecordingRPCClient([{"job_id": 18, "message": envelope("execute_action", payload)}])
    queue = SupabaseTriageQueue(client, "modal:worker-2")
    outcome = run_worker_once(queue)[0]

    assert outcome.status == "failed"
    assert outcome.error_code == "unsupported_job_type"
    assert [name for name, _params in client.calls] == [
        "claim_triage_jobs",
        "fail_triage_job",
    ]
    fail_params = client.calls[1][1]
    assert fail_params == {
        "p_job_id": 18,
        "p_worker_id": "modal:worker-2",
        "p_error_code": "unsupported_job_type",
        "p_retryable": False,
    }


def test_canonical_hash_rejects_non_json_numbers() -> None:
    with pytest.raises(TriageJobError, match="canonical JSON"):
        json_sha256({"value": float("nan")})


def test_integrity_result_is_bounded_for_supabase_completion_rpc() -> None:
    observed = {
        f"partition/{index:03d}-{'x' * 180}.json": sha256_hex(f"value-{index}")
        for index in range(100)
    }
    message = envelope(
        "integrity_compare",
        {"trusted_entries": {}, "observed_entries": observed},
    )
    result = process_triage_job(message)
    assert result["analysis"]["delta_count"] == 100
    assert result["analysis"]["truncated"]
    assert result["analysis"]["returned_delta_count"] < 100
    assert len(canonical_json_bytes(result)) < 16 * 1024
