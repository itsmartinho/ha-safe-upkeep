# ha-safe-upkeep

Safety-first verification gates, multi-source version proof, encrypted-backup preflight checks, and remote-access isolation for autonomous **Home Assistant** updates (zero external dependencies, Python 3.10+ stdlib).

## Why This Exists

Blindly clicking *Update* (or auto-updating Home Assistant) on a production Raspberry Pi can silently break critical entities, lock you out of remote access, or leave a half-reverted integration where the updater entity claims `v1.12.0` while disk & runtime hold `v1.11.0`.

`ha-safe-upkeep` provides the core safety primitives to gate every update and verify every rollback:
1. **Preflight Resource Guards (`preflight_check`)** — blocks updates when Pi free RAM, swap, or disk headroom is tight.
2. **Encrypted Backup Requirement (`require_encrypted_backup`)** — refuses to mutate anything unless HA's newest config backup is encrypted.
3. **Remote-Access Isolation (`enforce_isolation_group`)** — updates at most one remote-access component (e.g., Tailscale, Cloudflared, SSH) per run so a broken update never locks you out.
4. **Multi-Source Version Proof (`compare_versions`)** — requires `updater`, `disk` (`manifest.json`), and `running` versions to all be readable and agree.
5. **6-Gate Post-Update Verifier (`evaluate_six_gates`)** — checks API reachability, version proof, critical entity availability, unavailable-entity delta spikes, error log spikes, and kernel OOM kills.

## Quick Example

```python
from ha_safe_upkeep import gates

ok, reasons = gates.preflight_check(
    {"api_ok": True, "ram_available_mib": 420, "swap_pct": 45, "disk_free_gb": 80},
    {"min_ram_available_mib": 250, "max_swap_pct": 88, "min_disk_free_gb": 10},
)

verdict = gates.evaluate_six_gates(
    before={"available_entities": ["alarm_control_panel.home"], "unavailable_count": 5, "error_count": 1},
    after={"api_ok": True, "available_entities": ["alarm_control_panel.home"], "unavailable_count": 6, "error_count": 2, "oom_kills_delta": 0},
    expected_version="2.1.0",
    version_sources={"updater": "2.1.0", "disk": "2.1.0", "running": "2.1.0"},
    critical_globs=["alarm_control_panel.*"],
)
assert verdict["passed"]
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
