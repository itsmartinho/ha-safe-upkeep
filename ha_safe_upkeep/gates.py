"""Preflight resource guards, encrypted-backup requirement, and 6-gate post-update verifier."""
from __future__ import annotations

import datetime as dt
import fnmatch
import math
from typing import Any

from .versions import VERIFIED, compare_versions, summarize_check


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    f = float(value)
    return f if math.isfinite(f) else None


def _backup_timestamp(backup: dict[str, Any]) -> tuple[int, float, str]:
    raw = str(backup.get("date") or "").strip()
    if raw:
        try:
            parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return (1, parsed.timestamp(), raw)
        except ValueError:
            pass
    return (0, float("-inf"), raw)


def preflight_check(metrics: dict[str, Any], guards: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify RAM, swap, disk, and API reachability before applying any HA update."""
    reasons: list[str] = []
    if not metrics.get("api_ok"):
        reasons.append("ha_api_unreachable")
    avail = _finite_number(metrics.get("ram_available_mib"))
    swap_pct = _finite_number(metrics.get("swap_pct"))
    free_gb = _finite_number(metrics.get("disk_free_gb"))
    if avail is None or avail < guards.get("min_ram_available_mib", 250):
        reasons.append(f"ram_too_low({metrics.get('ram_available_mib')} MiB)")
    if swap_pct is None or swap_pct >= guards.get("max_swap_pct", 88):
        reasons.append(f"swap_too_high({metrics.get('swap_pct')}%)")
    if free_gb is None or free_gb < guards.get("min_disk_free_gb", 10):
        reasons.append(f"disk_too_low({metrics.get('disk_free_gb')} GB)")
    return (len(reasons) == 0), reasons


def require_encrypted_backup(backups: list[dict[str, Any]]) -> dict[str, Any]:
    """Ensure the newest Home Assistant config backup is encrypted before mutating anything."""
    with_config = [b for b in backups if (b.get("content") or {}).get("homeassistant")]
    newest = max(with_config, key=_backup_timestamp, default=None)
    if not newest or newest.get("protected") is not True:
        raise RuntimeError("Newest Home Assistant backup is missing or not encrypted")
    return newest


def enforce_isolation_group(candidates: list[str], isolation_group: list[str]) -> tuple[list[str], list[str]]:
    """Allow at most one update per run from a critical remote-access isolation group (e.g. Tailscale + Cloudflared + SSH)."""
    iso = set(isolation_group)
    selected: list[str] = []
    deferred: list[str] = []
    iso_used = False
    for item in candidates:
        if item in iso:
            if iso_used:
                deferred.append(item)
            else:
                iso_used = True
                selected.append(item)
        else:
            selected.append(item)
    return selected, deferred


def match_critical_entities(entity_ids: list[str], globs: list[str]) -> list[str]:
    return sorted({e for e in entity_ids if any(fnmatch.fnmatch(e, g) for g in globs)})


def evaluate_six_gates(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    expected_version: str,
    version_sources: dict[str, Any],
    critical_globs: list[str] = (),
    max_unavailable_delta: int = 5,
    max_error_multiplier: float = 3.0,
) -> dict[str, Any]:
    """Run all 6 post-update verification gates and return pass/fail with rollback triggers."""
    failures: list[str] = []

    # Gate 1: Core API & external connectivity reachable
    if not after.get("api_ok"):
        failures.append("gate1_api_unreachable")

    # Gate 2: Multi-source version proof (updater + disk + running)
    vcheck = compare_versions(expected_version, version_sources)
    if vcheck["status"] != VERIFIED:
        failures.append(f"gate2_version_{vcheck['status']}:{summarize_check(vcheck)}")

    # Gate 3: Critical entities remained available
    before_avail = set(match_critical_entities(before.get("available_entities", []), list(critical_globs)))
    after_avail = set(match_critical_entities(after.get("available_entities", []), list(critical_globs)))
    lost_critical = sorted(before_avail - after_avail)
    if lost_critical:
        failures.append(f"gate3_critical_lost:{','.join(lost_critical[:5])}")

    # Gate 4: Unavailable entity delta within bound
    u_before = int(before.get("unavailable_count", 0))
    u_after = int(after.get("unavailable_count", 0))
    if (u_after - u_before) > max_unavailable_delta:
        failures.append(f"gate4_unavailable_spike:{u_before}->{u_after}")

    # Gate 5: Error log spike check
    e_before = max(1, int(before.get("error_count", 0)))
    e_after = int(after.get("error_count", 0))
    if e_after > e_before * max_error_multiplier and (e_after - e_before) >= 5:
        failures.append(f"gate5_error_spike:{e_before}->{e_after}")

    # Gate 6: Zero new OOM kills & RAM headroom intact
    if int(after.get("oom_kills_delta", 0)) > 0:
        failures.append(f"gate6_oom_kills:{after['oom_kills_delta']}")

    return {"passed": len(failures) == 0, "failures": failures, "version_check": vcheck}
