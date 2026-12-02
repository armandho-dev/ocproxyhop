#!/usr/bin/env python3
"""Verify the burnt registry survives a restart.

Two burnt registries live in Docker volumes:
  - egress-state.json in warp-state (/var/lib/ocproxyhop/warp),
    written by egress.save_state (control/entrypoint), read by
    egress.load_state;
  - state.json for the guard in guard-state (/var/lib/ocproxyhop/guard),
    written by guard.save_state, read by guard.load_state.

A restart is simulated with save -> fresh load from the same file
(including a module reload to prove no in-memory state is carried over).
Entries and their 01:05 UTC reset TTL must survive; expired entries must
be pruned on load, and the pruned result must persist on the next save.
"""

import importlib
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "warp-proxy"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "guard"))

import egress  # noqa: E402
import guard  # noqa: E402

COMPOSE = os.path.join(os.path.dirname(__file__), "..",
                       "docker-compose.yml")
DAY = 86400


class TestEgressBurntPersistence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "egress-state.json")
        # 2026-12-01T18:00:00Z, mid-day UTC.
        self.now = 1796148000.0
        assert time.gmtime(self.now).tm_hour == 18

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_load_restart_keeps_entry_and_ttl(self):
        state = egress.load_state(self.path, now=self.now)
        key = egress.mark_burnt(state, "2606:4700:110:1234::2", now=self.now)
        self.assertEqual(key, "2606:4700:110:1234::")
        expected_ttl = egress.next_free_reset(self.now)
        # TTL = exactly 01:05 UTC the next day.
        self.assertEqual(expected_ttl % DAY, 3900)
        self.assertEqual(time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(expected_ttl)),
                         "2026-12-02T01:05:00Z")
        egress.save_state(state, self.path, now=self.now)

        # Simulate a process restart: reload the module, load from disk only.
        importlib.reload(egress)
        loaded = egress.load_state(self.path, now=self.now + 60)
        self.assertEqual(loaded["burnt"], {key: expected_ttl})
        self.assertTrue(egress.is_burnt(loaded, "2606:4700:110:1234::99",
                                        now=self.now + 60))

    def test_ipv4_entry_persists(self):
        state = egress.load_state(self.path, now=self.now)
        egress.mark_burnt(state, "192.0.2.10", now=self.now)
        egress.save_state(state, self.path, now=self.now)
        loaded = egress.load_state(self.path, now=self.now + 3600)
        self.assertEqual(loaded["burnt"],
                         {"192.0.2.10": egress.next_free_reset(self.now)})

    def test_expired_entry_pruned_on_load_and_persisted(self):
        state = egress.load_state(self.path, now=self.now)
        egress.mark_burnt(state, "192.0.2.10", now=self.now)
        egress.mark_burnt(state, "198.51.100.7",
                          until=self.now + 600, now=self.now)
        egress.save_state(state, self.path, now=self.now)

        # Restart after the short entry expires (but before the daily
        # reset): load must prune only the expired entry.
        later = self.now + 3600
        loaded = egress.load_state(self.path, now=later)
        self.assertEqual(list(loaded["burnt"].keys()), ["192.0.2.10"])
        self.assertFalse(egress.is_burnt(loaded, "198.51.100.7", now=later))

        # The next save (for example init-state in the entrypoint)
        # persists the pruned result to disk.
        egress.save_state(loaded, self.path, now=later)
        with open(self.path, encoding="utf-8") as f:
            on_disk = json.load(f)
        self.assertEqual(list(on_disk["burnt"].keys()), ["192.0.2.10"])

    def test_all_expired_after_reset(self):
        state = egress.load_state(self.path, now=self.now)
        egress.mark_burnt(state, "192.0.2.10", now=self.now)
        egress.save_state(state, self.path, now=self.now)
        after_reset = egress.next_free_reset(self.now) + 1
        loaded = egress.load_state(self.path, now=after_reset)
        self.assertEqual(loaded["burnt"], {})

    def test_atomic_write_no_tmp_leftovers(self):
        state = egress.load_state(self.path, now=self.now)
        egress.mark_burnt(state, "192.0.2.10", now=self.now)
        egress.save_state(state, self.path, now=self.now)
        egress.save_state(state, self.path, now=self.now)
        leftovers = [n for n in os.listdir(self.tmp.name)
                     if n.endswith(".tmp")]
        self.assertEqual(leftovers, [])
        with open(self.path, encoding="utf-8") as f:
            self.assertIn("192.0.2.10", json.load(f)["burnt"])


class TestGuardBurntPersistence(unittest.TestCase):
    def test_guard_save_load_restart(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "state.json")
            now = time.time()
            state = guard.HopState()
            state.mark_burnt("2606:4700:110:1234::", now=now)
            expected = guard.next_free_reset(now)
            guard.save_state(path, state)

            loaded = guard.load_state(path)  # "restart" guard
            self.assertEqual(loaded.burnt_until,
                             {"2606:4700:110:1234::": expected})
            self.assertTrue(loaded.is_burnt("2606:4700:110:1234::"))

            leftovers = [n for n in os.listdir(td) if n.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    def test_guard_expired_pruned_on_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "state.json")
            with open(path, "w") as f:
                json.dump({"burnt_until": {
                    "192.0.2.10": time.time() - 60,
                    "198.51.100.7": time.time() + 3600,
                }}, f)
            loaded = guard.load_state(path)
            self.assertEqual(list(loaded.burnt_until.keys()),
                             ["198.51.100.7"])


class TestVolumeMounts(unittest.TestCase):
    """State paths must live in the compose volume, not the container layer."""

    @classmethod
    def setUpClass(cls):
        with open(COMPOSE, encoding="utf-8") as f:
            cls.compose = f.read()

    def test_state_volume_covers_egress_state(self):
        self.assertIn("ocproxyhop-state:/var/lib/ocproxyhop", self.compose)
        # The default egress STATE_DIR must sit under that mount.
        normalized = egress.EGRESS_STATE_FILE.replace("\\", "/")
        self.assertTrue(
            normalized.startswith("/var/lib/ocproxyhop/warp/")
            or os.environ.get("WARP_STATE_DIR"),
            egress.EGRESS_STATE_FILE)

    def test_guard_state_volume(self):
        self.assertIn("ocproxyhop-state:/var/lib/ocproxyhop", self.compose)
        self.assertEqual(guard.Config.state_file,
                         "/var/lib/ocproxyhop/guard/state.json")


if __name__ == "__main__":
    unittest.main()
