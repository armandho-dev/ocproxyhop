"""9Router Proxy Pool watchdog + adaptive probe/budget tests."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "guard"))
import guard  # noqa: E402


def make_cfg(**kw):
    cfg = guard.Config(router_base="http://9router:20128",
                       router_password="pw-test",
                       expected_proxy_url="http://opencode:secret@warp-proxy:1080",
                       pool_name="ocproxyhop")
    for k, v in kw.items():
        setattr(cfg, k, v)
    return cfg


class FakeAdmin:
    """Mock 9Router dashboard API: pool/settings/test results are scriptable."""

    def __init__(self, pool=None, bound_id=None, test_results=None):
        self.cookie = "auth_token=fake"
        self.pool = pool
        self.bound_id = bound_id
        self.test_results = list(test_results or [True])
        self.calls = []

    def login(self):
        return True

    def call(self, method, path, body=None, timeout=30):
        self.calls.append((method, path, body))
        if method == "GET" and path == "/api/proxy-pools":
            pools = [self.pool] if self.pool else []
            return 200, {"proxyPools": pools}
        if method == "POST" and path == "/api/proxy-pools":
            self.pool = dict(body, id="pool-1")
            return 201, {"proxyPool": self.pool}
        if method == "PUT" and path.startswith("/api/proxy-pools/"):
            pid = path.rsplit("/", 1)[-1]
            self.pool = dict(body, id=pid)
            return 200, {"proxyPool": self.pool}
        if method == "POST" and path.endswith("/test"):
            ok = self.test_results.pop(0) if self.test_results else True
            if not ok and self.pool:
                # 9Router deactivates the pool when a test fails.
                self.pool = dict(self.pool, isActive=False)
            return 200, {"ok": ok, "status": 200 if ok else 502,
                         "error": "" if ok else "proxy connect failed"}
        if method == "GET" and path == "/api/settings":
            strat = {}
            if self.bound_id is not None:
                strat = {"opencode": {"proxyPoolId": self.bound_id}}
            return 200, {"providerStrategies": strat}
        if method == "PATCH" and path == "/api/settings":
            self.bound_id = (body["providerStrategies"]["opencode"]
                             ["proxyPoolId"])
            return 200, {}
        return 404, {}


def healthy_pool():
    return {"id": "pool-1", "name": "ocproxyhop", "type": "http",
            "proxyUrl": "http://opencode:secret@warp-proxy:1080",
            "isActive": True, "strictProxy": True}


class TestEvaluatePool(unittest.TestCase):
    def test_healthy(self):
        cfg = make_cfg()
        settings = {"providerStrategies": {"opencode": {"proxyPoolId": "pool-1"}}}
        self.assertEqual(guard.evaluate_pool(healthy_pool(), settings, cfg), [])

    def test_missing(self):
        self.assertEqual(guard.evaluate_pool(None, {}, make_cfg()),
                         ["pool_missing"])

    def test_inactive_strict_url_binding(self):
        cfg = make_cfg()
        pool = dict(healthy_pool(), isActive=False, strictProxy=False,
                    proxyUrl="http://other:secret@warp-proxy:1080")
        settings = {"providerStrategies": {"opencode": {"proxyPoolId": "x"}}}
        self.assertEqual(set(guard.evaluate_pool(pool, settings, cfg)),
                         {"pool_inactive", "strict_proxy_off",
                          "proxy_url_mismatch", "binding_wrong"})

    def test_socks5_fallback_url_accepted(self):
        cfg = make_cfg()
        pool = dict(healthy_pool(),
                    proxyUrl="socks5://opencode:secret@warp-proxy:1080")
        settings = {"providerStrategies": {"opencode": {"proxyPoolId": "pool-1"}}}
        self.assertEqual(guard.evaluate_pool(pool, settings, cfg), [])


class TestWatchdogCycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = make_cfg(state_file=os.path.join(self.tmp, "state.json"))
        self.state = guard.HopState()
        self.hops = []

    def hop(self):
        self.hops.append(1)
        return True, {"ok": True}

    def run_wd(self, admin):
        return guard.watchdog_cycle(self.cfg, self.state, admin=admin,
                                    hop_fn=self.hop, now=1000.0)

    def test_healthy_no_repair(self):
        admin = FakeAdmin(pool=healthy_pool(), bound_id="pool-1")
        res = self.run_wd(admin)
        self.assertTrue(res["ok"])
        self.assertEqual(res["repaired"], [])
        self.assertFalse(self.state.watchdog_degraded)
        self.assertEqual(self.hops, [])

    def test_inactive_pool_reactivated(self):
        admin = FakeAdmin(pool=dict(healthy_pool(), isActive=False),
                          bound_id="pool-1")
        res = self.run_wd(admin)
        self.assertTrue(res["ok"])
        self.assertIn("pool_config_fixed", res["repaired"])
        self.assertTrue(admin.pool["isActive"])
        self.assertTrue(admin.pool["strictProxy"])

    def test_binding_repaired(self):
        admin = FakeAdmin(pool=healthy_pool(), bound_id="other-pool")
        res = self.run_wd(admin)
        self.assertTrue(res["ok"])
        self.assertIn("binding_fixed", res["repaired"])
        self.assertEqual(admin.bound_id, "pool-1")

    def test_missing_pool_created_and_bound(self):
        admin = FakeAdmin(pool=None, bound_id=None)
        res = self.run_wd(admin)
        self.assertTrue(res["ok"])
        self.assertIn("pool_created", res["repaired"])
        self.assertIn("binding_fixed", res["repaired"])
        self.assertEqual(admin.bound_id, "pool-1")

    def test_healthy_pool_not_tested_routinely(self):
        # Routine tests are forbidden: a transient test failure deactivates
        # a healthy pool. A healthy pool -> the watchdog never calls test.
        admin = FakeAdmin(pool=healthy_pool(), bound_id="pool-1",
                          test_results=[False])
        res = self.run_wd(admin)
        self.assertTrue(res["ok"])
        self.assertFalse(any(p.endswith("/test") for _m, p, _b in admin.calls))

    def test_test_fail_reactivates_hops_and_recovers(self):
        admin = FakeAdmin(pool=dict(healthy_pool(), isActive=False),
                          bound_id="pool-1", test_results=[False, True])
        res = self.run_wd(admin)
        self.assertTrue(res["ok"])
        self.assertIn("pool_reactivated_after_test", res["repaired"])
        self.assertIn("pool_test_ok_after_hop", res["repaired"])
        self.assertEqual(len(self.hops), 1)
        self.assertTrue(admin.pool["isActive"])  # no direct leak

    def test_test_fail_persistent_degraded_but_fail_closed(self):
        admin = FakeAdmin(pool=dict(healthy_pool(), isActive=False),
                          bound_id="pool-1", test_results=[False, False])
        res = self.run_wd(admin)
        self.assertFalse(res["ok"])
        self.assertTrue(res["degraded"])
        self.assertTrue(self.state.watchdog_degraded)
        # Pool kept active+strict: fail-closed 502, not direct.
        self.assertTrue(admin.pool["isActive"])
        self.assertTrue(admin.pool["strictProxy"])

    def test_no_password_degraded(self):
        cfg = make_cfg(state_file=self.cfg.state_file, router_password="")
        res = guard.watchdog_cycle(cfg, self.state, admin=FakeAdmin(),
                                   hop_fn=self.hop, now=1000.0)
        self.assertTrue(res["degraded"])
        self.assertTrue(self.state.watchdog_degraded)

    def test_login_failure_degraded_no_crash(self):
        class BadAdmin(FakeAdmin):
            def login(self):
                return False
        admin = BadAdmin(pool=healthy_pool(), bound_id="pool-1")
        admin.cookie = ""
        res = self.run_wd(admin)
        self.assertTrue(res["degraded"])


class TestRotateStrategyAndLogs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = make_cfg(state_file=os.path.join(self.tmp, "state.json"))
        self.state = guard.HopState()

    def test_rotate_strategy_detected_and_removed(self):
        admin = FakeAdmin(pool=healthy_pool(), bound_id="pool-1")

        def call(method, path, body=None, timeout=30):
            if method == "GET" and path == "/api/settings":
                return 200, {"providerStrategies": {"opencode": {
                    "proxyPoolId": "pool-1", "rotateStrategy": "round-robin"}}}
            return FakeAdmin.call(admin, method, path, body, timeout)
        admin.call = call
        res = guard.watchdog_cycle(self.cfg, self.state, admin=admin,
                                   hop_fn=lambda: (True, {}), now=1000.0)
        self.assertTrue(res["ok"])
        self.assertIn("binding_fixed", res["repaired"])
        patches = [b for m, p, b in admin.calls
                   if m == "PATCH" and p == "/api/settings"]
        self.assertTrue(patches)
        self.assertNotIn("rotateStrategy",
                         patches[0]["providerStrategies"]["opencode"])

    def test_logs_poll_new_user_error_triggers(self):
        class LogsAdmin(FakeAdmin):
            def call(self, method, path, body=None, timeout=30):
                if "request-details" in path:
                    return 200, {"details": [
                        {"id": "err-1", "provider": "opencode",
                         "model": "oc/x-free", "timestamp": 2090.0}]}
                return super().call(method, path, body, timeout)
        self.state.last_probe_end_at = 1000.0
        self.assertTrue(guard.logs_poll_cycle(
            self.cfg, self.state, admin=LogsAdmin(), now=2100.0))
        self.assertEqual(self.state.logs_poll_ok_at, 2100.0)
        # The same id does not trigger again.
        self.assertFalse(guard.logs_poll_cycle(
            self.cfg, self.state, admin=LogsAdmin(), now=2200.0))

    def test_logs_poll_ignores_stale_user_error(self):
        class LogsAdmin(FakeAdmin):
            def call(self, method, path, body=None, timeout=30):
                if "request-details" in path:
                    return 200, {"details": [
                        {"id": "err-old", "provider": "opencode",
                         "model": "oc/x-free", "timestamp": 1500.0}]}
                return super().call(method, path, body, timeout)
        self.state.last_probe_end_at = 1000.0
        self.assertFalse(guard.logs_poll_cycle(
            self.cfg, self.state, admin=LogsAdmin(), now=2100.0))

    def test_logs_poll_ignores_own_probe_errors(self):
        class LogsAdmin(FakeAdmin):
            def call(self, method, path, body=None, timeout=30):
                if "request-details" in path:
                    return 200, {"details": [
                        {"id": "err-own", "provider": "opencode",
                         "model": "oc/x-free", "timestamp": 1002.0}]}
                return super().call(method, path, body, timeout)
        self.state.last_probe_end_at = 1000.0
        self.assertFalse(guard.logs_poll_cycle(
            self.cfg, self.state, admin=LogsAdmin(), now=1006.0))

    def test_logs_poll_ignores_late_hung_probe_row(self):
        class LogsAdmin(FakeAdmin):
            def call(self, method, path, body=None, timeout=30):
                if "request-details" in path:
                    return 200, {"details": [
                        {"id": "err-late", "provider": "opencode",
                         "model": "oc/x-free", "timestamp": 2150.0}]}
                return super().call(method, path, body, timeout)
        self.state.last_probe_end_at = 2100.0
        self.state.probe_late_error_until = 2200.0
        self.state.probe_late_error_model = "oc/x-free"
        self.assertFalse(guard.logs_poll_cycle(
            self.cfg, self.state, admin=LogsAdmin(), now=2200.0))

    def test_logs_poll_late_probe_window_expires(self):
        class LogsAdmin(FakeAdmin):
            def call(self, method, path, body=None, timeout=30):
                if "request-details" in path:
                    return 200, {"details": [
                        {"id": "err-after", "provider": "opencode",
                         "model": "oc/x-free", "timestamp": 2210.0}]}
                return super().call(method, path, body, timeout)
        self.state.last_probe_end_at = 2100.0
        self.state.probe_late_error_until = 2200.0
        self.state.probe_late_error_model = "oc/x-free"
        self.assertTrue(guard.logs_poll_cycle(
            self.cfg, self.state, admin=LogsAdmin(), now=2220.0))
        self.assertEqual(self.state.probe_late_error_until, 0.0)
        self.assertEqual(self.state.probe_late_error_model, "")

    def test_probe_sends_stable_session_hint(self):
        captured = {}

        def fake_http(method, url, headers=None, body=None, timeout=30):
            captured.update(headers or {})
            return 200, '{"choices":[]}', {}
        orig = guard.http_request
        guard.http_request = fake_http
        try:
            guard.probe_opencode_free(self.cfg, model="oc/x-free")
        finally:
            guard.http_request = orig
        self.assertEqual(captured.get("x-session-id"), "ocproxyhop-probe")
        self.assertNotIn("x-opencode-session", captured)


class TestAdaptiveProbe(unittest.TestCase):
    def test_interval_grows_with_ok_streak_and_caps(self):
        cfg = make_cfg(probe_interval_s=600, probe_interval_max_s=1800)
        self.assertEqual(guard.adaptive_probe_interval(cfg, 0), 600)
        self.assertEqual(guard.adaptive_probe_interval(cfg, 1), 900)
        self.assertEqual(guard.adaptive_probe_interval(cfg, 2), 1200)
        self.assertEqual(guard.adaptive_probe_interval(cfg, 10), 1800)

    def test_budget_blocks_and_resets_next_day(self):
        cfg = make_cfg(probe_daily_budget=2)
        state = guard.HopState()
        day1 = 1764547200.0  # 2025-12-01T00:00:00Z
        ok, _ = guard.probe_budget_ok(cfg, state, now=day1)
        self.assertTrue(ok)
        state.probes_today = 2
        ok, reason = guard.probe_budget_ok(cfg, state, now=day1 + 60)
        self.assertFalse(ok)
        self.assertIn("budget", reason)
        ok, _ = guard.probe_budget_ok(cfg, state, now=day1 + 86400)
        self.assertTrue(ok)
        self.assertEqual(state.probes_today, 0)

    def test_budget_zero_unlimited(self):
        cfg = make_cfg(probe_daily_budget=0)
        state = guard.HopState(probes_today=9999, probe_day="2025-12-01")
        ok, _ = guard.probe_budget_ok(cfg, state, now=1764547200.0)
        self.assertTrue(ok)

    def test_state_roundtrip_extra_fields(self):
        state = guard.HopState(ok_streak=3, probes_today=7,
                               probe_day="2026-12-01", watchdog_degraded=True,
                               last_watchdog_at=123.0)
        back = guard.HopState.from_dict(state.to_dict())
        self.assertEqual(back.ok_streak, 3)
        self.assertEqual(back.probes_today, 7)
        self.assertTrue(back.watchdog_degraded)


if __name__ == "__main__":
    unittest.main()
