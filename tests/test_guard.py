#!/usr/bin/env python3
"""ocproxyhop guard unit tests: stdlib unittest, no Docker or network.

Run:  python3 -m unittest discover -s tests -v
  or: python3 tests/test_guard.py
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "guard"))

import guard  # noqa: E402


class TestClassify(unittest.TestCase):
    def test_ok(self):
        self.assertEqual(guard.classify_response(200, '{"choices":[]}'), "ok")

    def test_429_is_limit(self):
        self.assertEqual(guard.classify_response(429, ""), "limit")

    def test_free_limit_body_is_limit(self):
        body = '{"error":{"message":"Free usage limit reached"}}'
        self.assertEqual(guard.classify_response(400, body), "limit")

    def test_quota_body_is_limit(self):
        self.assertEqual(guard.classify_response(403, "quota exceeded"), "limit")

    def test_auth_not_limit(self):
        self.assertEqual(guard.classify_response(401, "API key required"), "auth")
        self.assertEqual(guard.classify_response(403, "forbidden"), "auth")

    def test_5xx_is_upstream(self):
        self.assertEqual(guard.classify_response(502, "bad gateway"), "upstream")
        self.assertEqual(guard.classify_response(0, ""), "upstream")

    def test_unknown(self):
        self.assertEqual(guard.classify_response(404, "something else"), "unknown")

    def test_model_unavailable_is_unavailable(self):
        # The old free model used to return this 400 upstream.
        body = '{"error":{"type":"server_error","message":"Upstream request failed: Model is unavailable."}}'
        self.assertEqual(guard.classify_response(400, body), "unavailable")

    def test_model_protocol_unsupported_is_unavailable(self):
        body = '{"error":{"type":"ModelProtocolUnsupported","message":"Model does not support this protocol."}}'
        self.assertEqual(guard.classify_response(400, body), "unavailable")

    def test_model_not_found_is_unavailable(self):
        self.assertEqual(guard.classify_response(404, "model not found"), "unavailable")

    def test_unavailable_never_hops(self):
        ok, _ = guard.decide_hop("unavailable", guard.HopState(),
                                 guard.Config(), now=10_000.0)
        self.assertFalse(ok)

    def test_free_usage_limit_error_is_limit(self):
        body = '{"type":"error","error":{"type":"FreeUsageLimitError","message":"Rate limit exceeded"}}'
        self.assertEqual(guard.classify_response(429, body), "limit")

    def test_proxy_strict_is_proxy(self):
        body = "Proxy required but failed (strictProxy=true)"
        self.assertEqual(guard.classify_response(502, body), "proxy")

    def test_gate_is_gate_not_limit(self):
        self.assertEqual(guard.classify_response(403, "FreeTierError"), "gate")
        self.assertEqual(
            guard.classify_response(403, "can only be used from within OpenCode"), "gate")


class TestHelpers(unittest.TestCase):
    def test_choose_free_model_prefers_free_suffix(self):
        ids = ["kr/claude-sonnet-4.5", "oc/big-pickle", "oc/deepseek-v4-flash-free"]
        # deepseek-v4-flash-free is dead upstream and filtered like 9Router.
        self.assertEqual(guard.choose_free_model(ids), "oc/big-pickle")

    def test_choose_free_model_fallback_oc(self):
        self.assertEqual(guard.choose_free_model(["oc/big-pickle"]), "oc/big-pickle")
        self.assertEqual(guard.choose_free_model(["kr/x"]), "")

    def test_choose_free_models_order(self):
        ids = ["oc/union-alpha", "oc/jev-1.13-free", "kr/x", "oc/muse-spark-1.3-contributor-free"]
        self.assertEqual(
            guard.choose_free_models(ids),
            ["oc/jev-1.13-free", "oc/muse-spark-1.3-contributor-free", "oc/union-alpha"])


class TestProbeFallback(unittest.TestCase):
    def setUp(self):
        self.cfg = guard.Config()

    def test_stream_variant_rescues_protocol_model(self):
        # Stream-only model: non-stream returns unavailable, stream returns 429.
        def fake(model, stream):
            if model == "oc/jev-1.13-free" and stream:
                return ("limit", 429, "FreeUsageLimitError", 0)
            return ("unavailable", 400, "ModelProtocolUnsupported", 0)
        cls, status, _s, _r, model, used_stream, _b = guard.probe_with_fallback(
            self.cfg, ["oc/jev-1.13-free"], probe_fn=fake)
        self.assertEqual((cls, status, model, used_stream),
                         ("limit", 429, "oc/jev-1.13-free", True))

    def test_falls_through_dead_models(self):
        calls = []
        def fake(model, stream):
            calls.append((model, stream))
            if model == "oc/dead-free":
                return ("unavailable", 400, "Model is unavailable", 0)
            return ("ok", 200, "{}", 0)
        cls, _st, _s, _r, model, used_stream, _b = guard.probe_with_fallback(
            self.cfg, ["oc/dead-free", "oc/live-free"], probe_fn=fake)
        self.assertEqual((cls, model, used_stream), ("ok", "oc/live-free", False))
        self.assertEqual(calls, [("oc/dead-free", False), ("oc/dead-free", True),
                                 ("oc/live-free", False)])

    def test_all_unavailable(self):
        def fake(model, stream):
            return ("unavailable", 400, "Model is unavailable", 0)
        cls, _st, _s, _r, model, _u, _b = guard.probe_with_fallback(
            self.cfg, ["oc/a-free", "oc/b-free"], probe_fn=fake)
        self.assertEqual((cls, model), ("unavailable", ""))

    def test_clear_verdict_stops_fallback(self):
        calls = []
        def fake(model, stream):
            calls.append(model)
            return ("auth", 401, "API key required", 0)
        cls, _st, _s, _r, _m, _u, _b = guard.probe_with_fallback(
            self.cfg, ["oc/a-free", "oc/b-free"], probe_fn=fake)
        self.assertEqual(cls, "auth")
        self.assertEqual(calls, ["oc/a-free"])

    def test_parse_retry_after(self):
        self.assertEqual(guard.parse_retry_after({"retry-after": "120"}), 120)
        self.assertEqual(guard.parse_retry_after({"retry-after": "99999"}), 1800)
        self.assertEqual(guard.parse_retry_after({}), 0)
        self.assertEqual(guard.parse_retry_after({"retry-after": "Wed, 01 Dec 2026"}), 0)


class TestDecideHop(unittest.TestCase):
    def setUp(self):
        self.cfg = guard.Config(cooldown_s=75, backoff_s=180, max_failed_hops=15)

    def test_hop_on_limit_fresh_state(self):
        ok, _ = guard.decide_hop("limit", guard.HopState(), self.cfg, now=10_000.0)
        self.assertTrue(ok)

    def test_no_hop_when_not_limit(self):
        for cls in ("ok", "auth", "gate", "upstream", "unknown"):
            ok, _ = guard.decide_hop(cls, guard.HopState(), self.cfg, now=10_000.0)
            self.assertFalse(ok, cls)

    def test_hop_on_proxy_failure(self):
        ok, _ = guard.decide_hop("proxy", guard.HopState(), self.cfg, now=10_000.0)
        self.assertTrue(ok)

    def test_hop_on_hang(self):
        ok, _ = guard.decide_hop("hang", guard.HopState(), self.cfg, now=10_000.0)
        self.assertTrue(ok)

    def test_cooldown_blocks(self):
        st = guard.HopState(last_hop_at=10_000.0)
        ok, reason = guard.decide_hop("limit", st, self.cfg, now=10_030.0)
        self.assertFalse(ok)
        self.assertIn("cooldown", reason)

    def test_cooldown_passes(self):
        st = guard.HopState(last_hop_at=10_000.0)
        ok, _ = guard.decide_hop("limit", st, self.cfg, now=10_100.0)
        self.assertTrue(ok)

    def test_backoff_blocks(self):
        st = guard.HopState(last_hop_at=0.0, last_failure_at=10_000.0, failed_hops=1)
        ok, reason = guard.decide_hop("limit", st, self.cfg, now=10_100.0)
        self.assertFalse(ok)
        self.assertIn("backoff", reason)

    def test_max_failed_blocks(self):
        st = guard.HopState(failed_hops=15)
        ok, _ = guard.decide_hop("limit", st, self.cfg, now=99_999.0)
        self.assertFalse(ok)


class TestProbeSession(unittest.TestCase):
    def test_session_name_rotates(self):
        self.assertEqual(guard.probe_session_name(0), "ocproxyhop-probe")
        self.assertEqual(guard.probe_session_name(3), "ocproxyhop-probe-3")

    def test_session_bound_needs_a_different_egress(self):
        st = guard.HopState(last_limit_back_at=5000.0,
                            last_limit_canon="2606:4700:1:2::")
        self.assertFalse(guard.session_bound_limit(
            st, 5002.0, "2606:4700:1:2::"))
        self.assertTrue(guard.session_bound_limit(
            st, 5002.0, "2606:4700:1:3::"))
        self.assertFalse(guard.session_bound_limit(st, 0.0,
                                                   "2606:4700:1:3::"))
        self.assertFalse(guard.session_bound_limit(st, 5002.0, ""))

    def test_same_back_at_on_new_egress_rotates_probe_session(self):
        tmp = tempfile.mkdtemp()
        cfg = guard.Config(router_base="http://9router:20128",
                           probe_model="oc/x-free",
                           state_file=os.path.join(tmp, "state.json"))
        now = 1_764_547_200.0
        back_at = now + 4000
        probes = [
            ("limit", 429, "FreeUsageLimitError", 0, "oc/x-free", False,
             back_at),
            ("limit", 429, "FreeUsageLimitError", 0, "oc/x-free", False,
             back_at),
            ("ok", 200, "{}", 0, "oc/x-free", False, 0.0),
        ]
        sessions = []

        def fake_probe(_cfg, _candidates, probe_fn=None, session_seq=0):
            sessions.append(session_seq)
            return probes.pop(0)

        hops = []

        def fake_hop(_cfg, payload=None):
            hops.append(payload)
            return True, {"ok": True, "old_ip": "2a09:bac5:3a23::1",
                          "new_ip": "2a09:bac5:3a27::1"}

        state = guard.HopState()
        orig = (guard.probe_with_fallback, guard.request_hop,
                guard.fetch_free_models)
        guard.probe_with_fallback = fake_probe
        guard.request_hop = fake_hop
        guard.fetch_free_models = lambda _cfg: []
        try:
            res = guard.probe_cycle(cfg, state, now=now)
        finally:
            (guard.probe_with_fallback, guard.request_hop,
             guard.fetch_free_models) = orig
        self.assertEqual(res["classification"], "ok")
        self.assertEqual(len(hops), 1)
        self.assertEqual(sessions, [0, 0, 1])
        self.assertEqual(state.probe_session_seq, 1)

    def test_ok_probe_is_logged(self):
        tmp = tempfile.mkdtemp()
        cfg = guard.Config(router_base="http://9router:20128",
                           probe_model="oc/x-free",
                           state_file=os.path.join(tmp, "state.json"))
        events = []

        def fake_probe(*_args, **_kwargs):
            return ("ok", 200, "{}", 0, "oc/x-free", False, 0.0)

        state = guard.HopState()
        orig = (guard.probe_with_fallback, guard.fetch_free_models,
                guard.log)
        guard.probe_with_fallback = fake_probe
        guard.fetch_free_models = lambda _cfg: []
        guard.log = lambda _level, event, **_kw: events.append(event)
        try:
            res = guard.probe_cycle(cfg, state, now=1_764_547_200.0)
        finally:
            (guard.probe_with_fallback, guard.fetch_free_models,
             guard.log) = orig
        self.assertEqual(res["classification"], "ok")
        self.assertIn("probe_ok", events)

    def test_probe_timeout_rerolls_hung_egress(self):
        tmp = tempfile.mkdtemp()
        cfg = guard.Config(router_base="http://9router:20128",
                           probe_model="oc/x-free",
                           state_file=os.path.join(tmp, "state.json"))
        now = 1_764_547_200.0
        events = []
        hops = []
        results = [
            ("upstream", 0, "", 0, "oc/x-free", False, 0.0),
            ("ok", 200, "{}", 0, "oc/x-free", False, 0.0),
        ]

        def fake_probe(*_args, **_kwargs):
            return results.pop(0)

        def fake_hop(_cfg, payload=None):
            hops.append(payload)
            return True, {"ok": True, "old_ip": "2a09:bac5:3a23::1",
                          "new_ip": "2a09:bac5:3a27::1"}

        state = guard.HopState()
        orig = (guard.probe_with_fallback, guard.request_hop,
                guard.fetch_free_models, guard.check_health, guard.log)
        guard.probe_with_fallback = fake_probe
        guard.request_hop = fake_hop
        guard.fetch_free_models = lambda _cfg: []
        guard.check_health = lambda _cfg: True
        guard.log = lambda _level, event, **kw: events.append((event, kw))
        try:
            res = guard.probe_cycle(cfg, state, now=now)
        finally:
            (guard.probe_with_fallback, guard.request_hop,
             guard.fetch_free_models, guard.check_health,
             guard.log) = orig

        self.assertEqual(res["classification"], "ok")
        self.assertTrue(res["hopped"])
        self.assertTrue(res["hop_ok"])
        self.assertEqual(len(hops), 1)
        self.assertEqual(hops[0]["reason"], "hang")
        names = [e for e, _ in events]
        self.assertIn("hop_result", names)
        verdicts = [kw for e, kw in events if e == "probe"]
        self.assertEqual(verdicts[0]["classification"], "hang")
        # 9Router writes the abandoned probe's error row at its own 120 s
        # timeout; remember the model and window so it is not a user wall.
        self.assertEqual(state.probe_late_error_model, "oc/x-free")
        self.assertEqual(
            state.probe_late_error_until,
            now + (guard.ROUTER_UPSTREAM_TIMEOUT_S - cfg.probe_timeout_s) + 15)

    def test_probe_timeout_with_router_down_does_not_hop(self):
        tmp = tempfile.mkdtemp()
        cfg = guard.Config(router_base="http://9router:20128",
                           probe_model="oc/x-free",
                           state_file=os.path.join(tmp, "state.json"))
        now = 1_764_547_200.0
        events = []
        hops = []

        def fake_probe(*_args, **_kwargs):
            return ("upstream", 0, "", 0, "", False, 0.0)

        def fake_hop(_cfg, payload=None):
            hops.append(payload)
            return True, {}

        state = guard.HopState()
        orig = (guard.probe_with_fallback, guard.request_hop,
                guard.fetch_free_models, guard.check_health, guard.log)
        guard.probe_with_fallback = fake_probe
        guard.request_hop = fake_hop
        guard.fetch_free_models = lambda _cfg: []
        guard.check_health = lambda _cfg: False
        guard.log = lambda _level, event, **kw: events.append((event, kw))
        try:
            res = guard.probe_cycle(cfg, state, now=now)
        finally:
            (guard.probe_with_fallback, guard.request_hop,
             guard.fetch_free_models, guard.check_health,
             guard.log) = orig

        self.assertEqual(res["classification"], "upstream")
        self.assertFalse(res["hopped"])
        self.assertEqual(hops, [])
        self.assertIn("probe_upstream_error", [e for e, _ in events])

    def test_user_wall_rerolls_before_probing(self):
        tmp = tempfile.mkdtemp()
        cfg = guard.Config(router_base="http://9router:20128",
                           probe_model="oc/x-free",
                           state_file=os.path.join(tmp, "state.json"))
        now = 1_764_547_200.0
        events = []
        probes = []

        def fake_probe(_cfg, candidates, probe_fn=None, session_seq=0):
            probes.append((list(candidates), session_seq))
            return ("ok", 200, "{}", 0, "oc/x-free", False, 0.0)

        hops = []

        def fake_hop(_cfg, payload=None):
            hops.append(payload)
            return True, {"ok": True, "old_ip": "2a09:bac5:3a23::1",
                          "new_ip": "2a09:bac5:3a27::1"}

        state = guard.HopState(last_user_error_model="oc/user-model")
        orig = (guard.probe_with_fallback, guard.request_hop,
                guard.fetch_free_models, guard.log)
        guard.probe_with_fallback = fake_probe
        guard.request_hop = fake_hop
        guard.fetch_free_models = lambda _cfg: []
        guard.log = lambda _level, event, **kw: events.append((event, kw))
        try:
            res = guard.probe_cycle(cfg, state, now=now, trigger="logs")
        finally:
            (guard.probe_with_fallback, guard.request_hop,
             guard.fetch_free_models, guard.log) = orig

        self.assertEqual(res["classification"], "ok")
        self.assertTrue(res["hopped"])
        self.assertTrue(res["hop_ok"])
        self.assertEqual(len(hops), 1)
        self.assertEqual(hops[0]["reason"], "user_wall")
        # The probe runs after the hop, on the fresh egress, once.
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0][1], 0)
        # The user's model is still the first candidate.
        self.assertEqual(probes[0][0][0], "oc/user-model")
        self.assertEqual(state.last_hop_at, now)

        names = [e for e, _ in events]
        self.assertIn("user_wall_reroll", names)
        self.assertIn("hop_result", names)
        self.assertIn("user_wall_egress_ok", names)
        verdict = [kw for e, kw in events if e == "user_wall_egress_ok"][0]
        self.assertTrue(verdict["rerolled"])

    def test_user_wall_reroll_is_debounced_after_a_recent_hop(self):
        tmp = tempfile.mkdtemp()
        cfg = guard.Config(router_base="http://9router:20128",
                           probe_model="oc/x-free",
                           state_file=os.path.join(tmp, "state.json"))
        now = 1_764_547_200.0
        events = []
        hops = []

        def fake_probe(*_args, **_kwargs):
            return ("ok", 200, "{}", 0, "oc/x-free", False, 0.0)

        def fake_hop(_cfg, payload=None):
            hops.append(payload)
            return True, {}

        state = guard.HopState(last_hop_at=now - 3,
                               last_user_error_model="oc/user-model")
        orig = (guard.probe_with_fallback, guard.request_hop,
                guard.fetch_free_models, guard.log)
        guard.probe_with_fallback = fake_probe
        guard.request_hop = fake_hop
        guard.fetch_free_models = lambda _cfg: []
        guard.log = lambda _level, event, **kw: events.append((event, kw))
        try:
            res = guard.probe_cycle(cfg, state, now=now, trigger="logs")
        finally:
            (guard.probe_with_fallback, guard.request_hop,
             guard.fetch_free_models, guard.log) = orig

        self.assertEqual(res["classification"], "ok")
        self.assertFalse(res["hopped"])
        self.assertEqual(hops, [])
        names = [e for e, _ in events]
        self.assertIn("user_wall_hop_skipped", names)
        verdict = [kw for e, kw in events if e == "user_wall_egress_ok"][0]
        self.assertFalse(verdict["rerolled"])

    def test_startup_smoke_rerolls_despite_budget_and_debounce(self):
        tmp = tempfile.mkdtemp()
        cfg = guard.Config(router_base="http://9router:20128",
                           probe_model="oc/x-free",
                           state_file=os.path.join(tmp, "state.json"),
                           probe_daily_budget=1)
        now = 1_764_547_200.0
        events = []
        hops = []

        def fake_probe(*_args, **_kwargs):
            return ("ok", 200, "{}", 0, "oc/x-free", False, 0.0)

        def fake_hop(_cfg, payload=None):
            hops.append(payload)
            return True, {"ok": True, "old_ip": "2a09:bac5:3a23::1",
                          "new_ip": "2a09:bac5:3a27::1"}

        # Already over budget and inside the user-wall debounce window:
        # the smoke verdict must still reroll.
        state = guard.HopState(last_hop_at=now - 3, probes_today=99)
        orig = (guard.probe_with_fallback, guard.request_hop,
                guard.fetch_free_models, guard.log)
        guard.probe_with_fallback = fake_probe
        guard.request_hop = fake_hop
        guard.fetch_free_models = lambda _cfg: []
        guard.log = lambda _level, event, **kw: events.append((event, kw))
        try:
            res = guard.probe_cycle(cfg, state, now=now, trigger="smoke")
        finally:
            (guard.probe_with_fallback, guard.request_hop,
             guard.fetch_free_models, guard.log) = orig

        self.assertEqual(res["classification"], "ok")
        self.assertTrue(res["hopped"])
        self.assertTrue(res["hop_ok"])
        self.assertEqual(len(hops), 1)
        self.assertEqual(hops[0]["reason"], "startup_smoke")
        names = [e for e, _ in events]
        self.assertIn("startup_smoke_reroll", names)
        self.assertIn("startup_smoke_egress_ok", names)
        self.assertNotIn("probe_budget_exhausted", names)

    def test_read_startup_smoke(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "autosetup-state.json")
        cfg = guard.Config(state_file=os.path.join(tmp, "state.json"),
                           autosetup_state_file=path,
                           startup_smoke_max_age_s=900)
        now = 1_764_547_200.0
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"status": "ready", "smoke_verdict": "limit",
                       "pool_id": "pool-1", "updated_at": now - 10}, f)

        self.assertIsNotNone(guard.read_startup_smoke(
            cfg, guard.HopState(), now=now))
        # A hop after autosetup supersedes the smoke verdict.
        self.assertIsNone(guard.read_startup_smoke(
            cfg, guard.HopState(last_hop_at=now), now=now))
        # Stale state must not cause a hop on every guard restart.
        self.assertIsNone(guard.read_startup_smoke(
            cfg, guard.HopState(), now=now + 1000))

        with open(path, "w", encoding="utf-8") as f:
            json.dump({"status": "ready", "smoke_verdict": "ok",
                       "updated_at": now}, f)
        self.assertIsNone(guard.read_startup_smoke(
            cfg, guard.HopState(), now=now))

    def test_user_wall_rerolls_without_a_probe_model(self):
        tmp = tempfile.mkdtemp()
        cfg = guard.Config(router_base="http://9router:20128",
                           state_file=os.path.join(tmp, "state.json"))
        now = 1_764_547_200.0
        hops = []

        def fake_hop(_cfg, payload=None):
            hops.append(payload)
            return True, {"ok": True, "old_ip": "2a09:bac5:3a23::1",
                          "new_ip": "2a09:bac5:3a27::1"}

        state = guard.HopState()
        orig = (guard.request_hop, guard.fetch_free_models)
        guard.request_hop = fake_hop
        guard.fetch_free_models = lambda _cfg: []
        try:
            res = guard.probe_cycle(cfg, state, now=now, trigger="logs")
        finally:
            (guard.request_hop, guard.fetch_free_models) = orig

        self.assertTrue(res["hopped"])
        self.assertTrue(res["hop_ok"])
        self.assertEqual(len(hops), 1)
        self.assertEqual(hops[0]["reason"], "user_wall")
        # Verify the new egress soon instead of waiting a full interval.
        self.assertEqual(res["next_delay_s"], cfg.reprobe_after_hop_s)


class TestRecordHop(unittest.TestCase):
    def test_success_resets_failures_and_burns_prefix(self):
        st = guard.HopState(failed_hops=3)
        guard.record_hop_result(st, True, now=100.0, old_prefix="2606:4700:1:2")
        self.assertEqual(st.failed_hops, 0)
        self.assertEqual(st.total_hops, 1)
        self.assertIn("2606:4700:1:2", st.burnt_prefixes)

    def test_failure_increments(self):
        st = guard.HopState()
        guard.record_hop_result(st, False, now=100.0)
        self.assertEqual(st.failed_hops, 1)
        self.assertEqual(st.last_failure_at, 100.0)

    def test_prefix64(self):
        self.assertEqual(guard.prefix64("2606:4700:4700:1234:5678::1"), "2606:4700:4700:1234::")
        # The compressed form must produce the same /64 (an old split(":")
        # bug returned a different prefix).
        self.assertEqual(guard.prefix64("2606:4700:4700:1234::1"), "2606:4700:4700:1234::")
        self.assertEqual(guard.prefix64("2606:4700::1"), "2606:4700::")
        self.assertEqual(guard.prefix64("104.28.1.2"), "104.28.1.2")
        self.assertEqual(guard.prefix64(""), "")

    def test_stream_200_with_limit_error_is_limit(self):
        # The stream:true variant returns 200 with an error event in the SSE body.
        body = 'data: {"error":{"type":"FreeUsageLimitError","message":"Rate limit exceeded"}}\n\n'
        self.assertEqual(guard.classify_response(200, body), "limit")

    def test_stream_200_normal_is_ok(self):
        body = 'data: {"choices":[{"delta":{"content":"OK"}}]}\n\ndata: [DONE]\n\n'
        self.assertEqual(guard.classify_response(200, body), "ok")

    def test_state_roundtrip(self):
        st = guard.HopState(last_hop_at=1.5, failed_hops=2, burnt_prefixes=["a:b:c:d"])
        st2 = guard.HopState.from_dict(st.to_dict())
        self.assertEqual(st2.last_hop_at, 1.5)
        self.assertEqual(st2.failed_hops, 2)
        self.assertEqual(st2.burnt_prefixes, ["a:b:c:d"])


if __name__ == "__main__":
    unittest.main()
