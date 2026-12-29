"""Unit tests for ha-safe-upkeep."""
from __future__ import annotations

import unittest

from ha_safe_upkeep import gates, versions


class SafeUpkeepTests(unittest.TestCase):
    def test_version_proof_catches_mismatch_and_unavailable(self) -> None:
        ok = versions.compare_versions("v1.12.0", {"updater": "1.12.0", "disk": "1.12.0", "running": "1.12.0"})
        self.assertEqual(ok["status"], versions.VERIFIED)

        bad = versions.compare_versions("1.11.0", {"updater": "1.12.0", "disk": "1.11.0", "running": "1.11.0"})
        self.assertEqual(bad["status"], versions.MISMATCH)

        unavail = versions.compare_versions("1.11.0", {"updater": "1.11.0", "disk": None, "running": "1.11.0"})
        self.assertEqual(unavail["status"], versions.UNAVAILABLE)

    def test_remote_access_isolation_allows_one_per_run(self) -> None:
        sel, defd = gates.enforce_isolation_group(
            ["mosquitto", "tailscale", "cloudflared", "ssh"],
            ["tailscale", "cloudflared", "ssh"],
        )
        self.assertEqual(sel, ["mosquitto", "tailscale"])
        self.assertEqual(defd, ["cloudflared", "ssh"])

    def test_require_encrypted_backup(self) -> None:
        with self.assertRaises(RuntimeError):
            gates.require_encrypted_backup([{"date": "2026-12-29", "protected": False, "content": {"homeassistant": True}}])
        res = gates.require_encrypted_backup([{"date": "2026-12-29", "protected": True, "content": {"homeassistant": True}}])
        self.assertTrue(res["protected"])

    def test_six_gates_blocks_unavailable_spike_and_critical_loss(self) -> None:
        before = {"available_entities": ["alarm_control_panel.home"], "unavailable_count": 10, "error_count": 2}
        after = {"api_ok": True, "available_entities": [], "unavailable_count": 30, "error_count": 2, "oom_kills_delta": 0}
        res = gates.evaluate_six_gates(
            before,
            after,
            expected_version="2.0.0",
            version_sources={"updater": "2.0.0", "disk": "2.0.0", "running": "2.0.0"},
            critical_globs=["alarm_control_panel.*"],
        )
        self.assertFalse(res["passed"])
        self.assertTrue(any(f.startswith("gate3_critical_lost") for f in res["failures"]))
        self.assertTrue(any(f.startswith("gate4_unavailable_spike") for f in res["failures"]))


if __name__ == "__main__":
    unittest.main()
