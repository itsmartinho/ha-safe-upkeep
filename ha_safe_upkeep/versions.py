"""Multi-source version proof for Home Assistant updates and rollbacks (stdlib only).

Restoring files from backup does not rewrite what an updater entity caches as installed, so
passing post-update health checks alone does not prove an update or rollback succeeded.
Every applicable source (updater entity, manifest on disk, loaded runtime version) must be
readable and agree with the expected version.
"""
from __future__ import annotations

import re
from typing import Any

VERIFIED = "verified"
MISMATCH = "mismatch"
UNAVAILABLE = "unavailable"


def normalize_version(version: Any) -> str | None:
    """Normalize 'v1.2.0' and '1.2.0' to '1.2.0'; reject empty/placeholder strings."""
    text = str(version if version is not None else "").strip()
    text = re.sub(r"^[vV](?=\d)", "", text)
    return None if text.lower() in ("", "none", "unknown", "unavailable") else text


def compare_versions(expected: Any, sources: dict[str, Any]) -> dict[str, Any]:
    """Compare expected version across all readable sources.

    - Any readable source disagreeing with expected -> MISMATCH
    - Any unreadable source (or missing expected) -> UNAVAILABLE (never treated as healthy)
    - All readable sources equal expected -> VERIFIED
    """
    want = normalize_version(expected)
    got = {name: normalize_version(value) for name, value in sources.items()}
    if want is not None and any(v is not None and v != want for v in got.values()):
        status = MISMATCH
    elif want is None or not got or any(v is None for v in got.values()):
        status = UNAVAILABLE
    else:
        status = VERIFIED
    return {"status": status, "expected": want, "sources": got}


def summarize_check(check: dict[str, Any]) -> str:
    return " ".join(f"{name}={value or '?'}" for name, value in check["sources"].items())
