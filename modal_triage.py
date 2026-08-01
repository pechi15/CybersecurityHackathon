"""Optional Modal deployment for network-blocked static artifact triage.

Install the ``modal`` optional dependency and deploy this file separately. The
function performs static inspection only; it never executes the artifact.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile

import modal


app = modal.App("post-containment-static-analysis", include_source=False)
image = modal.Image.debian_slim(python_version="3.12")


@app.function(
    image=image,
    restrict_modal_access=True,
    single_use_containers=True,
    block_network=True,
    timeout=120,
    memory=2048,
)
def analyze_quarantined_artifact(artifact: bytes, expected_sha256: str) -> dict[str, object]:
    """Validate an artifact digest and extract bounded, non-executable features."""
    actual_sha256 = hashlib.sha256(artifact).hexdigest()
    if actual_sha256 != expected_sha256:
        return {"accepted": False, "sha256": actual_sha256, "reason": "digest mismatch"}

    printable = re.findall(rb"[ -~]{6,}", artifact)
    strings = [value.decode("utf-8", errors="replace")[:256] for value in printable[:200]]
    members: list[dict[str, object]] = []
    if zipfile.is_zipfile(io.BytesIO(artifact)):
        with zipfile.ZipFile(io.BytesIO(artifact)) as archive:
            for info in archive.infolist()[:1000]:
                members.append(
                    {
                        "name": info.filename,
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                        "executable_bit": bool((info.external_attr >> 16) & 0o111),
                    }
                )
    return {
        "accepted": True,
        "sha256": actual_sha256,
        "size": len(artifact),
        "archive_members": members,
        "strings": strings,
        "network_blocked": True,
        "artifact_executed": False,
    }
