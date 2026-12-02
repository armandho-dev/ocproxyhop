"""Unit tests for the WARP MASQUE-only egress core.

No Docker, no network: usque/curl are replaced with deterministic fakes.
"""

import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "warp-proxy"))
import egress  # noqa: E402


def write_config(path, ipv6):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"ipv6": ipv6, "ipv4": "172.16.0.2"}, f)


class MasqueBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.old = {
            "MASQUE_DIR": egress.MASQUE_DIR,
            "MASQUE_CONFIG": egress.MASQUE_CONFIG,
            "MASQUE_PID_FILE": egress.MASQUE_PID_FILE,
            "EGRESS_STATE_FILE": egress.EGRESS_STATE_FILE,
            "UPSTREAMS_FILE": egress.UPSTREAMS_FILE,
            "HOP_LOCK": egress.HOP_LOCK,
            "register_masque": egress.register_masque,
            "stop_masque": egress.stop_masque,
            "start_masque": egress.start_masque,
            "_start_and_wait": egress._start_and_wait,
            "verify_egress_curl": egress.verify_egress_curl,
            "verify_target_curl": egress.verify_target_curl,
            "masque_running": egress.masque_running,
        }
        egress.MASQUE_DIR = self.tmp
        egress.MASQUE_CONFIG = os.path.join(self.tmp, "config.json")
        egress.MASQUE_PID_FILE = os.path.join(self.tmp, "usque.pid")
        egress.EGRESS_STATE_FILE = os.path.join(self.tmp, "egress-state.json")
        egress.UPSTREAMS_FILE = os.path.join(self.tmp, "upstreams.json")
        egress.HOP_LOCK = os.path.join(self.tmp, "masque.lock")
        write_config(egress.MASQUE_CONFIG, "2606:4700:110:82ea::1")
        self.restarts = 0
        egress.stop_masque = lambda: None
        egress.start_masque = lambda: True
        egress.masque_running = lambda: True
        egress.verify_egress_curl = lambda *a, **kw: {
            "ok": True, "ip": "2606:4700:110:82ea::9", "warp": "on"}
        egress.verify_target_curl = lambda *a, **kw: {
            "ok": True, "error": ""}
        self.state = egress.load_state(now=time.time())

    def tearDown(self):
        for key, value in self.old.items():
            setattr(egress, key, value)

    def fake_register(self, ipv6):
        def register(path):
            write_config(path, ipv6)
            return True
        return register

    def fake_start(self, *results):
        queue = list(results)

        def start(timeout_s=30):
            self.restarts += 1
            if queue:
                return queue.pop(0)
            return {"ok": False, "ip": "", "warp": "", "error": "no result"}
        egress._start_and_wait = start
        return start


class TestBuckets(unittest.TestCase):
    def test_ipv6_bucket_is_64(self):
        self.assertEqual(egress.canon_egress("2606:4700:110:1234:5678::1"),
                         "2606:4700:110:1234::")
        self.assertEqual(egress.canon_egress("2606:4700:110:1234::1"),
                         "2606:4700:110:1234::")
        self.assertEqual(egress.canon_egress("2606:4700::1"), "2606:4700::")

    def test_ipv4_bucket_is_exact(self):
        self.assertEqual(egress.canon_egress("104.28.1.2"), "104.28.1.2")
        self.assertEqual(egress.canon_egress(""), "")

    def test_next_reset_same_day_before_0105(self):
        # 2026-12-02T00:30:00Z -> 01:05Z the same day.
        now = 1796171400.0
        reset = egress.next_free_reset(now)
        self.assertEqual(reset - now, 2100)
        self.assertEqual(time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(reset)),
                         "2026-12-02T01:05:00Z")

    def test_next_reset_after_0105_is_tomorrow(self):
        now = 1796178000.0  # 2026-12-02T03:00:00Z
        reset = egress.next_free_reset(now)
        self.assertEqual(time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(reset)),
                         "2026-12-03T01:05:00Z")

    def test_burnt_ttl_is_clamped(self):
        now = 1796148000.0
        state = {"burnt": {}}
        key = egress.mark_burnt(state, "2606:4700:110:1234::9", now=now)
        self.assertEqual(key, "2606:4700:110:1234::")
        self.assertEqual(state["burnt"][key], egress.next_free_reset(now))
        # A bogus far-future back_at cannot pin the bucket for days.
        egress.mark_burnt(state, "198.51.100.7", until=now + 10 * 86400,
                          now=now)
        self.assertEqual(state["burnt"]["198.51.100.7"],
                         egress.next_free_reset(now))


class TestConfigAndArgs(unittest.TestCase):
    def test_masque_config_64(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "config.json")
        write_config(path, "2606:4700:110:82ea::1")
        self.assertEqual(egress.masque_config_64(path),
                         "2606:4700:110:82ea::")
        self.assertEqual(egress.masque_config_64(
            os.path.join(tmp, "missing.json")), "")

    def test_upstream_proxy_forces_http2_and_shim(self):
        old = dict(os.environ)
        try:
            os.environ["MASQUE_UPSTREAM_PROXY"] = "http://proxy:3128"
            os.environ.pop("MASQUE_HTTP2", None)
            self.assertIn("--http2", egress.masque_args())
            self.assertEqual(egress.masque_env()["HTTPS_PROXY"],
                             "http://127.0.0.1:18081")
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_no_upstream_clears_proxy_env(self):
        old = dict(os.environ)
        try:
            os.environ.pop("MASQUE_UPSTREAM_PROXY", None)
            os.environ.pop("MASQUE_HTTP2", None)
            os.environ["HTTPS_PROXY"] = "http://proxy:3128"
            self.assertNotIn("--http2", egress.masque_args())
            self.assertNotIn("HTTPS_PROXY", egress.masque_env())
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_register_clears_existing_config_first(self):
        # usque register asks "overwrite? y/n" when the config exists. A
        # retry must start clean instead of failing on that prompt.
        path = os.path.join(tempfile.mkdtemp(), "staging.json")
        write_config(path, "2606:4700:110:1111::1")
        seen = {}
        old_run = egress.subprocess.run

        class Result:
            returncode = 0
            stderr = ""
            stdout = ""

        def fake_run(args, **_kwargs):
            seen["existed"] = os.path.isfile(path)
            write_config(path, "2606:4700:110:2222::1")
            return Result()

        egress.subprocess.run = fake_run
        try:
            self.assertTrue(egress.register_masque(path))
        finally:
            egress.subprocess.run = old_run
        self.assertFalse(seen["existed"])
        self.assertEqual(egress.masque_config_64(path),
                         "2606:4700:110:2222::")

    def test_write_upstreams_has_one_masque_socks(self):
        old_path = egress.UPSTREAMS_FILE
        egress.UPSTREAMS_FILE = os.path.join(tempfile.mkdtemp(),
                                             "upstreams.json")
        try:
            egress.write_upstreams(40000)
            with open(egress.UPSTREAMS_FILE, encoding="utf-8") as f:
                doc = json.load(f)
        finally:
            egress.UPSTREAMS_FILE = old_path
        self.assertEqual(doc["mode"], "masque")
        ups = doc["providers"]["masque"]["upstreams"]
        self.assertEqual(len(ups), 1)
        self.assertEqual((ups[0]["kind"], ups[0]["host"], ups[0]["port"],
                          ups[0]["label"]),
                         ("socks5", "127.0.0.1", 40000, "masque-1"))


class TestMasqueHop(MasqueBase):
    def test_hop_success_rotates_and_burns_old(self):
        egress.register_masque = self.fake_register("2606:4700:110:8173::1")
        self.fake_start({"ok": True, "ip": "2606:4700:110:8173::9",
                         "warp": "on"})
        res = egress.masque_hop(self.state, now=1796148000.0)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["new_prefix"], "2606:4700:110:8173::")
        self.assertEqual(egress.masque_config_64(),
                         "2606:4700:110:8173::")
        self.assertTrue(egress.is_burnt(self.state,
                                        "2606:4700:110:82ea::1",
                                        now=1796148000.0))

    def test_hop_rejects_egress_that_cannot_reach_target(self):
        egress.register_masque = self.fake_register("2606:4700:110:8173::1")
        egress.verify_target_curl = lambda *a, **kw: {
            "ok": False, "error": "CONNECT failed"}
        self.fake_start(*[{"ok": True, "ip": "2606:4700:110:8173::9",
                           "warp": "on"}] * 4)
        res = egress.masque_hop(self.state, now=1796148000.0)
        self.assertFalse(res["ok"])
        self.assertIn("CONNECT failed", res.get("error", ""))
        self.assertFalse(egress.is_burnt(
            self.state, "2606:4700:110:82ea::1", now=1796148000.0))

    def test_hop_same_64_retries_registration(self):
        calls = []

        def register(path):
            calls.append(1)
            write_config(path, "2606:4700:110:82ea::5" if len(calls) == 1
                         else "2606:4700:110:9000::5")
            return True
        egress.register_masque = register
        self.fake_start({"ok": True, "ip": "2606:4700:110:9000::9",
                         "warp": "on"})
        res = egress.masque_hop(self.state)
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(calls), 2)

    def test_hop_rejects_burnt_candidate_and_rolls_back(self):
        now = time.time()
        egress.mark_burnt(self.state, "2606:4700:110:8173::9", now=now)
        egress.register_masque = self.fake_register("2606:4700:110:8173::1")
        self.fake_start({"ok": True, "ip": "2606:4700:110:8173::9",
                         "warp": "on"},
                        {"ok": True, "ip": "2606:4700:110:82ea::9",
                         "warp": "on"})
        res = egress.masque_hop(self.state)
        self.assertFalse(res["ok"])
        self.assertEqual(egress.masque_config_64(),
                         "2606:4700:110:82ea::")

    def test_hop_register_fail_keeps_old_config(self):
        egress.register_masque = lambda _path: False
        self.fake_start({"ok": True, "ip": "2606:4700:110:82ea::9",
                         "warp": "on"})
        res = egress.masque_hop(self.state)
        self.assertFalse(res["ok"])
        self.assertEqual(egress.masque_config_64(),
                         "2606:4700:110:82ea::")

    def test_hop_verify_fail_rolls_back(self):
        egress.register_masque = self.fake_register("2606:4700:110:8173::1")
        self.fake_start({"ok": False, "ip": "", "warp": "", "error": "down"},
                        {"ok": True, "ip": "2606:4700:110:82ea::9",
                         "warp": "on"})
        res = egress.masque_hop(self.state)
        self.assertFalse(res["ok"])
        self.assertEqual(egress.masque_config_64(),
                         "2606:4700:110:82ea::")

    def test_hop_publishes_degraded_before_stopping_usque(self):
        egress.init_state("healthy")
        seen = []

        def stop():
            doc = egress._read_json(egress.EGRESS_STATE_FILE)
            seen.append(doc.get("health"))

        egress.stop_masque = stop
        egress.register_masque = self.fake_register("2606:4700:110:8173::1")
        self.fake_start({"ok": True, "ip": "2606:4700:110:8173::9",
                         "warp": "on"})
        res = egress.masque_hop(self.state)
        self.assertTrue(res["ok"], res)
        self.assertEqual(seen, ["degraded"])
        self.assertEqual(egress.load_state()["health"], "healthy")

    def test_hop_register_fail_publishes_degraded_before_restart(self):
        egress.init_state("healthy")
        seen = []

        def stop():
            seen.append(egress._read_json(egress.EGRESS_STATE_FILE).get("health"))

        egress.stop_masque = stop
        egress.register_masque = lambda _path: False
        self.fake_start({"ok": True, "ip": "2606:4700:110:82ea::9",
                         "warp": "on"})
        res = egress.masque_hop(self.state)
        self.assertFalse(res["ok"])
        self.assertEqual(seen, ["degraded"])
        self.assertEqual(egress.load_state()["health"], "healthy")

    def test_hop_failure_with_failed_rollback_stays_degraded(self):
        egress.init_state("healthy")
        egress.register_masque = lambda _path: False
        self.fake_start({"ok": False, "ip": "", "warp": "", "error": "down"})
        res = egress.masque_hop(self.state)
        self.assertFalse(res["ok"])
        self.assertEqual(egress.load_state()["health"], "degraded")


class TestEnsure(MasqueBase):
    def test_status_probe_does_not_persist(self):
        # /status is read-only: a probe racing a hop must not roll state back.
        egress.init_state("healthy")
        egress.verify_egress_curl = lambda *a, **kw: {
            "ok": False, "warp": "", "ip": "", "error": "down"}
        res = egress.status()
        self.assertEqual(res["health"], "degraded")
        self.assertEqual(egress.load_state()["health"], "healthy")

    def test_healthy_tunnel_is_noop(self):
        res = egress.ensure()
        self.assertTrue(res["ok"])
        self.assertEqual(res["action"], "none")
        self.assertEqual(self.restarts, 0)

    def test_repair_publishes_degraded_before_stopping_usque(self):
        egress.init_state("healthy")
        seen = []

        def stop():
            seen.append(egress._read_json(egress.EGRESS_STATE_FILE).get("health"))

        egress.stop_masque = stop
        self.fake_start({"ok": True, "ip": "2606:4700:110:82ea::9",
                         "warp": "on"})
        res = egress.ensure(force=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(seen, ["degraded"])
        self.assertEqual(egress.load_state()["health"], "healthy")

    def test_dead_process_restarts_same_identity(self):
        egress.masque_running = lambda: False
        egress.verify_egress_curl = lambda *a, **kw: {
            "ok": False, "ip": "", "warp": "", "error": "dead"}
        self.fake_start({"ok": True, "ip": "2606:4700:110:82ea::9",
                         "warp": "on"})
        res = egress.ensure()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["action"], "restart")
        self.assertEqual(self.restarts, 1)

    def test_second_failure_registers_new_identity(self):
        egress.masque_running = lambda: False
        egress.verify_egress_curl = lambda *a, **kw: {
            "ok": False, "ip": "", "warp": "", "error": "dead"}
        self.state["repair_failures"] = 1
        egress.save_state(self.state)
        egress.register_masque = self.fake_register("2606:4700:110:9000::1")
        self.fake_start({"ok": False, "ip": "", "warp": "", "error": "down"},
                        {"ok": True, "ip": "2606:4700:110:9000::9",
                         "warp": "on"})
        res = egress.ensure()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["action"], "register")
        self.assertEqual(egress.masque_config_64(),
                         "2606:4700:110:9000::")


if __name__ == "__main__":
    unittest.main()
