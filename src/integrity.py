"""Content-integrity manifests used by the post-containment triage agent."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping


def sha256_hex(value: bytes | str) -> str:
    """Return a stable SHA-256 digest for bytes or UTF-8 text."""
    payload = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(payload).hexdigest()


def merkle_root(entries: Mapping[str, str]) -> str:
    """Build a deterministic binary Merkle root over path/digest pairs."""
    if not entries:
        return sha256_hex(b"")
    level = [
        bytes.fromhex(sha256_hex(f"{path}\0{digest}"))
        for path, digest in sorted(entries.items())
    ]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            bytes.fromhex(sha256_hex(level[index] + level[index + 1]))
            for index in range(0, len(level), 2)
        ]
    return level[0].hex()


@dataclass(frozen=True)
class IntegrityManifest:
    """Hash manifest for a trusted or observed collection of objects."""

    entries: dict[str, str]
    root: str

    @classmethod
    def from_content(cls, content: Mapping[str, bytes | str]) -> "IntegrityManifest":
        entries = {path: sha256_hex(value) for path, value in content.items()}
        return cls(entries=entries, root=merkle_root(entries))


@dataclass(frozen=True)
class IntegrityDelta:
    path: str
    status: str
    expected_sha256: str | None
    actual_sha256: str | None


def compare_manifests(
    trusted: IntegrityManifest,
    observed: IntegrityManifest,
) -> tuple[IntegrityDelta, ...]:
    """Return added, modified, and missing leaves without altering either copy."""
    deltas: list[IntegrityDelta] = []
    for path in sorted(set(trusted.entries) | set(observed.entries)):
        expected = trusted.entries.get(path)
        actual = observed.entries.get(path)
        if expected == actual:
            continue
        status = "missing" if actual is None else "added" if expected is None else "modified"
        deltas.append(IntegrityDelta(path, status, expected, actual))
    return tuple(deltas)
