#!/usr/bin/env python3
"""Test persistensi registry burnt melewati restart (v4).

Dua registry burnt hidup di volume Docker:
  - egress-state.json di warp-state (/var/lib/ocproxyhop/warp),
    ditulis egress.save_state (control/entrypoint), dibaca
    egress.load_state;
  - state.json guard di guard-state (/var/lib/ocproxyhop/guard),
    ditulis guard.save_state, dibaca guard.load_state.

"Restart" disimulasikan dengan save -> load baru dari file yang sama
(termasuk reload modul egress untuk membuktikan tidak ada state
memori yang ikut terbawa). Entri + TTL reset 01:05 UTC harus utuh;
entri kedaluwarsa harus ter-prune saat load dan hasil prune harus
ikut terpersistensi pada save berikutnya.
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
                       "docker-compose.proxy.yml")
DAY = 86400


class TestEgressBurntPersistence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "egress-state.json")
        # 2026-12-01T18:00:00Z — di tengah hari UTC.
        self.now = 1796148000.0
        assert time.gmtime(self.now).tm_hour == 18

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_load_restart_keeps_entry_and_ttl(self):
        state = egress.load_state(self.path, now=self.now)
        key = egress.mark_burnt(state, "2606:4700:110:1234::2", now=self.now)
        self.assertEqual(key, "2606:4700:110:1234::")
        expected_ttl = egress.next_free_reset(self.now)
        # TTL = 01:05 UTC hari berikutnya persis.
        self.assertEqual(expected_ttl % DAY, 3900)
        self.assertEqual(time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(expected_ttl)),
                         "2026-12-02T01:05:00Z")
        egress.save_state(state, self.path, now=self.now)

        # Simulasi restart proses: reload modul, load dari file saja.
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

        # Restart sesudah entri pendek kedaluwarsa (tapi sebelum reset
        # harian): load harus mem-prune yang kedaluwarsa saja.
        later = self.now + 3600
        loaded = egress.load_state(self.path, now=later)
        self.assertEqual(list(loaded["burnt"].keys()), ["192.0.2.10"])
        self.assertFalse(egress.is_burnt(loaded, "198.51.100.7", now=later))

        # Save berikutnya (mis. init-state entrypoint saat start)
        # mempersistensikan hasil prune ke file.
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
    """Path state harus berada di volume compose, bukan layer container."""

    @classmethod
    def setUpClass(cls):
        with open(COMPOSE, encoding="utf-8") as f:
            cls.compose = f.read()

    def test_state_volume_covers_egress_state(self):
        self.assertIn("ocproxyhop-state:/var/lib/ocproxyhop", self.compose)
        # Default egress STATE_DIR harus di bawah mount itu.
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
