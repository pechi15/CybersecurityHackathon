"""Fixture-first adapters for triage signal and analysis integrations."""

from __future__ import annotations

import random
from typing import Any, Callable, Iterable, Mapping

from .triage import (
    ActionProposal,
    ActionResult,
    ExecutionPreview,
    Observation,
    ProposalStatus,
    TriageSafetyError,
    VerificationResult,
)


class FixtureSignalSource:
    """Replay normalized JSON observations without vendor credentials."""

    def __init__(self, incident_id: str, events: Iterable[Mapping[str, Any]]):
        self.incident_id = incident_id
        self.events = tuple(dict(item) for item in events)

    def fetch(self) -> list[Observation]:
        return [Observation.from_dict(item, incident_id=self.incident_id) for item in self.events]


class ReadOnlyVendorSignalSource:
    """Injected, read-only vendor transport with a normalized event contract.

    The transport owns authentication.  This adapter receives only redacted
    mappings, which keeps Azure/Ossprey credentials out of the agent runtime.
    """

    def __init__(
        self,
        incident_id: str,
        vendor: str,
        fetch_redacted_events: Callable[[], Iterable[Mapping[str, Any]]],
    ) -> None:
        self.incident_id = incident_id
        self.vendor = vendor
        self.fetch_redacted_events = fetch_redacted_events

    def fetch(self) -> list[Observation]:
        observations = []
        for event in self.fetch_redacted_events():
            normalized = dict(event)
            if not normalized.get("payload_sha256"):
                raise ValueError("vendor observations require the source payload SHA-256")
            normalized["source"] = self.vendor
            observations.append(Observation.from_dict(normalized, incident_id=self.incident_id))
        return observations


class AzureDefenderSignalSource(ReadOnlyVendorSignalSource):
    def __init__(self, incident_id: str, fetch_redacted_events: Callable[[], Iterable[Mapping[str, Any]]]):
        super().__init__(incident_id, "azure-defender", fetch_redacted_events)


class OsspreySignalSource(ReadOnlyVendorSignalSource):
    def __init__(self, incident_id: str, fetch_redacted_events: Callable[[], Iterable[Mapping[str, Any]]]):
        super().__init__(incident_id, "ossprey", fetch_redacted_events)


class OvermindObservationSource(ReadOnlyVendorSignalSource):
    def __init__(self, incident_id: str, fetch_redacted_events: Callable[[], Iterable[Mapping[str, Any]]]):
        super().__init__(incident_id, "overmind", fetch_redacted_events)


class AzureManagedIdentityExecutor:
    """Narrow response adapter for an Azure-hosted managed-identity function.

    No credential is accepted by this class.  The injected callables must run
    inside Azure with managed identity and least-privilege RBAC.  Execution is
    disabled unless explicitly enabled, and only reversible allowlisted action
    types can cross the boundary.
    """

    ALLOWLIST = frozenset({"revoke_session", "rotate_secret", "microsegment_edge"})
    simulation_only = False

    def __init__(
        self,
        *,
        preview_action: Callable[[Mapping[str, Any]], Mapping[str, Any]],
        submit_action: Callable[[Mapping[str, Any]], Mapping[str, Any]],
        verify_action: Callable[[str], Mapping[str, Any]],
        enabled: bool = False,
    ) -> None:
        self.preview_action = preview_action
        self.submit_action = submit_action
        self.verify_action = verify_action
        self.enabled = enabled

    @staticmethod
    def _payload(proposal: ActionProposal) -> dict[str, Any]:
        return {
            "proposal_id": proposal.id,
            "action_type": proposal.action_type,
            "target": proposal.target,
            "idempotency_key": proposal.idempotency_key,
            "ttl_seconds": proposal.ttl_seconds,
            "verification_query": proposal.verification_query,
        }

    def dry_run(self, proposal: ActionProposal) -> ExecutionPreview:
        allowed = proposal.reversible and proposal.action_type in self.ALLOWLIST
        if not allowed:
            return ExecutionPreview(proposal.id, False, "Action is outside the v1 live allowlist.", (proposal.target,))
        result = dict(self.preview_action(self._payload(proposal)))
        return ExecutionPreview(
            proposal.id,
            bool(result.get("allowed", False)),
            str(result.get("summary", "Azure dry run completed.")),
            tuple(str(item) for item in result.get("affected_entities", [proposal.target])),
        )

    def execute(self, approved_proposal: ActionProposal) -> ActionResult:
        if not self.enabled:
            raise TriageSafetyError("live Azure execution is disabled")
        if approved_proposal.status is not ProposalStatus.APPROVED:
            raise TriageSafetyError("only approved proposals may reach Azure")
        if not approved_proposal.reversible or approved_proposal.action_type not in self.ALLOWLIST:
            raise TriageSafetyError("action is outside the reversible v1 Azure allowlist")
        result = dict(self.submit_action(self._payload(approved_proposal)))
        return ActionResult(
            approved_proposal.id,
            str(result["execution_id"]),
            False,
            bool(result.get("success", False)),
            str(result.get("summary", "Azure action submitted.")),
        )

    def verify(self, action_result: ActionResult) -> VerificationResult:
        result = dict(self.verify_action(action_result.execution_id))
        return VerificationResult(
            action_result.proposal_id,
            bool(result.get("success", False)),
            str(result.get("summary", "Azure verification completed.")),
        )


class LocalMonteCarloBackend:
    """Seeded fallback for Modal attack-path rollouts."""

    def __init__(self, seed: int = 7):
        self.seed = seed

    def rollout(
        self,
        path_probabilities: Iterable[float],
        *,
        simulations: int = 1000,
    ) -> dict[str, float | int]:
        rng = random.Random(self.seed)
        probabilities = tuple(float(value) for value in path_probabilities)
        if not probabilities:
            return {"simulations": simulations, "compromise_rate": 0.0}
        compromised = 0
        for _ in range(simulations):
            if any(rng.random() < probability for probability in probabilities):
                compromised += 1
        return {
            "simulations": simulations,
            "compromise_rate": round(compromised / simulations, 6),
        }


class ModalAnalysisContract:
    """Payload builder for a separately deployed, network-blocked Modal job."""

    @staticmethod
    def restricted_job(artifact_uri: str, sha256: str) -> dict[str, Any]:
        if "?" in artifact_uri or "#" in artifact_uri:
            raise ValueError("artifact URI must not include embedded credentials")
        return {
            "artifact_uri": artifact_uri,
            "sha256": sha256,
            "restrict_modal_access": True,
            "single_use_containers": True,
            "block_network": True,
            "timeout_seconds": 120,
            "include_source": False,
            "analysis": ["manifest_diff", "strings", "yara", "capabilities", "sbom"],
        }
