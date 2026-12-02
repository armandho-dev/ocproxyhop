#!/usr/bin/env python3
"""ocproxyhop guard: watches OpenCode Free limits through 9Router.

How it works, and its limits:
  The guard cannot see user requests in real time. 9Router is not forked
  and exposes no event hook. The available signals are periodic probes
  and polling the 9Router request-details endpoint. A new user error is
  handled immediately: the guard hops first, then probes the new egress.
  A probe is a small request to /v1/chat/completions using an OpenCode
  Free model. If the response indicates a limit (HTTP 429 / "free limit" /
  quota), the guard asks the internal control endpoint for a hop (a new
  WARP MASQUE identity), then probes again to verify the new egress.

  Probes consume free quota. The default interval is therefore loose
  (600 seconds) and can be disabled with PROBE_ENABLED=false if manual
  hops are preferred:
      docker exec ocproxyhop sh -c \\
        'curl -X POST http://127.0.0.1:18080/hop \\
         -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)"'

Probe classification:
  - ok         : HTTP 200 -> no action, reset the failure counter.
  - limit      : HTTP 429 / FreeUsageLimitError / quota
                 -> hop (with cooldown, backoff, and a failure cap).
  - proxy      : "Proxy required but failed (strictProxy=true)"
                 -> a hop may recover a dead tunnel; also inspect the pool.
  - gate       : FreeTierError / "can only be used from within OpenCode"
                 -> IP rotation cannot fix this; log an error, do not hop.
  - unavailable: HTTP 400/404 "Model is unavailable" /
                 ModelProtocolUnsupported / model not found
                 -> the model is unusable right now; try the next free
                    model (and the stream:true variant), do not hop.
  - auth       : HTTP 401/403 -> API key/password problem, do not hop.
  - upstream   : HTTP 5xx / timeout / network error -> back off, do not hop.
  - unknown    : anything else -> log only, do not hop.

Standard library only. No secrets are hardcoded: the 9Router API key and
hop token are read from the environment.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

# 9Router's impersonating client aborts a stalled upstream request here.
# A probe the guard abandoned earlier can still be written to
# request-details at this point, long after the guard moved on.
ROUTER_UPSTREAM_TIMEOUT_S = 120

# --------------------------------------------------------------------------
# Configuration (all from env, see .env.example)
# --------------------------------------------------------------------------


@dataclass
class Config:
    router_base: str = "http://9router:20128"
    router_api_key: str = ""
    # Empty = discover from /v1/models on every probe cycle, with
    # fallback across models (see probe_with_fallback). Set this only
    # to prefer one specific model.
    probe_model: str = ""
    probe_enabled: bool = True
    probe_interval_s: int = 600
    # 9Router's impersonating client gives up at 120s. The guard must
    # classify a hung egress before that, while the user is still waiting.
    # A working 8-token probe answers in seconds.
    probe_timeout_s: int = 75
    hop_url: str = "http://127.0.0.1:18080/hop"
    hop_token: str = ""
    hop_timeout_s: int = 480
    cooldown_s: int = 75          # minimum seconds between hops
    backoff_s: int = 180          # delay after a failed hop / upstream error
    max_failed_hops: int = 15     # consecutive failed hops before stopping
    health_interval_s: int = 30
    # After a hop, probe quickly to verify the new egress is not spent
    # instead of waiting the full interval. 15s lets the new tunnel settle.
    reprobe_after_hop_s: int = 15
    # An egress whose quota returns within this window is waited for,
    # not abandoned.
    wait_for_back_s: int = 150
    # A limit that returns within this window after a successful hop
    # means the new egress is spent ("rewall"): shorten the cooldown to
    # hunt_gap so the next address hunt starts quickly.
    rewall_s: int = 180
    hunt_gap_s: int = 12
    max_hunt_hops: int = 6       # max hops per hunt cycle
    hunt_settle_s: int = 3       # settle time before re-probing a new tunnel
    # Adaptive probing and a daily budget. A probe is a real chat request
    # and consumes bucket quota. The base interval grows while healthy
    # (ok_streak) up to probe_interval_max_s, and the number of probes per
    # UTC day is capped by probe_daily_budget (0 = unlimited).
    probe_interval_max_s: int = 1800
    probe_daily_budget: int = 40
    # 9Router Proxy Pool watchdog. A pool deactivated by a failed test
    # makes the binding leak directly: strictProxy only protects while
    # the pool is active. The watchdog verifies and repairs the pool and
    # binding periodically through the dashboard API.
    watchdog_enabled: bool = True
    watchdog_interval_s: int = 300
    # Polling 9Router request-details as a fast probe trigger. A new user
    # error record triggers an immediate hop and then a probe. The API
    # redacts error bodies, so the poll is only a trigger. 9Router leaves
    # request-details observability off by default; autosetup enables it.
    logs_poll_enabled: bool = True
    logs_poll_interval_s: int = 10
    # Ignore old error rows when the guard starts with an empty seen list.
    # Only a wall this fresh can still be the user's current failure.
    user_wall_recent_s: int = 120
    # A user 429 rerolls first (openhop-style) instead of probing an
    # egress that already told the user "limit". This gap only debounces
    # several error records from the same request.
    user_wall_min_gap_s: int = 12
    # Autosetup state: smoke_verdict=limit means the freshly tested egress
    # is already spent. The guard rerolls before its first probe, even when
    # the daily probe budget is exhausted.
    autosetup_state_file: str = ""
    startup_smoke_max_age_s: int = 900
    router_password: str = ""     # dashboard password (INITIAL_PASSWORD)
    pool_name: str = "ocproxyhop"
    expected_proxy_url: str = ""  # http://user:pass@ocproxyhop:1080
    state_file: str = "/var/lib/ocproxyhop/guard/state.json"

    @classmethod
    def from_env(cls) -> "Config":
        def _int(name: str, default: int) -> int:
            try:
                return int(os.environ.get(name, "") or default)
            except ValueError:
                return default

        return cls(
            router_base=os.environ.get("ROUTER_BASE", cls.router_base).rstrip("/"),
            router_api_key=os.environ.get("NINE_ROUTER_API_KEY", ""),
            probe_model=os.environ.get("PROBE_MODEL", cls.probe_model),
            probe_enabled=os.environ.get("PROBE_ENABLED", "true").lower() != "false",
            probe_interval_s=_int("PROBE_INTERVAL_S", cls.probe_interval_s),
            probe_timeout_s=_int("PROBE_TIMEOUT_S", cls.probe_timeout_s),
            hop_url=os.environ.get("HOP_URL", cls.hop_url),
            hop_token=os.environ.get("HOP_TOKEN", ""),
            hop_timeout_s=_int("HOP_TIMEOUT_S", cls.hop_timeout_s),
            cooldown_s=_int("HOP_COOLDOWN_S", cls.cooldown_s),
            backoff_s=_int("HOP_BACKOFF_S", cls.backoff_s),
            max_failed_hops=_int("MAX_FAILED_HOPS", cls.max_failed_hops),
            health_interval_s=_int("HEALTH_INTERVAL_S", cls.health_interval_s),
            reprobe_after_hop_s=_int("REPROBE_AFTER_HOP_S", cls.reprobe_after_hop_s),
            wait_for_back_s=_int("WAIT_FOR_BACK_S", cls.wait_for_back_s),
            rewall_s=_int("REWALL_S", cls.rewall_s),
            hunt_gap_s=_int("HUNT_GAP_S", cls.hunt_gap_s),
            max_hunt_hops=_int("MAX_HUNT_HOPS", cls.max_hunt_hops),
            hunt_settle_s=_int("HUNT_SETTLE_S", cls.hunt_settle_s),
            probe_interval_max_s=_int("PROBE_INTERVAL_MAX_S", cls.probe_interval_max_s),
            probe_daily_budget=_int("PROBE_DAILY_BUDGET", cls.probe_daily_budget),
            watchdog_enabled=os.environ.get("WATCHDOG_ENABLED", "true").lower() != "false",
            watchdog_interval_s=_int("WATCHDOG_INTERVAL_S", cls.watchdog_interval_s),
            logs_poll_enabled=os.environ.get("LOGS_POLL_ENABLED", "true").lower() != "false",
            logs_poll_interval_s=_int("LOGS_POLL_INTERVAL_S", cls.logs_poll_interval_s),
            user_wall_recent_s=_int("USER_WALL_RECENT_S", cls.user_wall_recent_s),
            user_wall_min_gap_s=_int("USER_WALL_MIN_GAP_S",
                                     cls.user_wall_min_gap_s),
            autosetup_state_file=os.environ.get("AUTOSETUP_STATE_FILE", ""),
            startup_smoke_max_age_s=_int("STARTUP_SMOKE_MAX_AGE_S",
                                         cls.startup_smoke_max_age_s),
            router_password=os.environ.get("ROUTER_PASSWORD", ""),
            pool_name=os.environ.get("POOL_NAME", cls.pool_name),
            expected_proxy_url=os.environ.get("EXPECTED_PROXY_URL", ""),
            state_file=(os.environ.get("GUARD_STATE_FILE")
                        or (os.path.join(os.environ["OC_PROXYHOP_STATE_DIR"],
                                         "guard", "state.json")
                            if os.environ.get("OC_PROXYHOP_STATE_DIR", "").strip()
                            else cls.state_file)),
        )


# --------------------------------------------------------------------------
# Response classification (pure, easy to test)
# --------------------------------------------------------------------------

# QUOTA class (daily free quota exhausted -> hop): strong free/quota markers,
# including the wall patterns seen in practice (credits exhausted,
# resource_exhausted, exceeded your current quota, free-tier usage limit,
# usage limit reached). RATE class (generic per-minute limiter -> wait and
# probe again, hop only if it persists): rate patterns without a free marker.
# "limit" is kept as the quota class name for compatibility with older
# verdicts; "quota" is accepted as an alias.
QUOTA_PATTERNS = (
    "freeusagelimiterror",
    "free usage limit",
    "free usage exceeded",
    "free limit",
    "free-limit",
    "provider.free-limit",
    "insufficient_quota",
    "quota exceeded",
    "quota_exceeded",
    "exceeded your current quota",
    "credits exhausted",
    "resource_exhausted",
    "free-tier usage limit",
    "usage limit reached",
    "used today's free messages",
)

RATE_PATTERNS = (
    "rate limit",
    "rate_limit",
    "ratelimit",
    "too many requests",
    "limit reached",
)

LIMIT_PATTERNS = QUOTA_PATTERNS + RATE_PATTERNS + ("usage limit",)

# OpenCode request-shape gate: IP rotation cannot fix this.
GATE_PATTERNS = (
    "freetiererror",
    "can only be used from within opencode",
)

# Model unavailable / does not support the chat protocol: switch probe
# model, do not hop (IP rotation cannot fix a model).
MODEL_PATTERNS = (
    "modelprotocolunsupported",
    "model does not support",
    "model is unavailable",
    "model not found",
    "no such model",
)

# WARP proxy failed on the 9Router side (strictProxy): inspect the
# container/pool; a hop may recover a dead tunnel.
PROXY_PATTERNS = (
    "proxy required but failed",
    "proxy required but none resolved",
)

# The free model is unusable right now (rotating lineup / protocol
# differences): not a limit signal, not a reason to hop. Try the next
# model; a hop will not revive a dead model.
UNAVAILABLE_PATTERNS = (
    "model is unavailable",
    "model is not available",
    "modelprotocolunsupported",
    "does not support this protocol",
    "model_not_found",
    "model not found",
    "no such model",
    "unknown model",
)


# STRONG limit patterns: specific enough to trust even in a 200 body
# (a streaming SSE response can be 200 while containing a limit event).
STRONG_LIMIT_PATTERNS = (
    "freeusagelimiterror",
    "free usage limit",
    "free usage exceeded",
    "provider.free-limit",
    "insufficient_quota",
    "quota exceeded",
    "quota_exceeded",
    "exceeded your current quota",
    "credits exhausted",
    "resource_exhausted",
    "free-tier usage limit",
    "usage limit reached",
)


def classify_response(status: int, body: str) -> str:
    """Classify a 9Router probe response.

    Returns one of: "ok", "limit" (quota class: daily free quota
    exhausted -> hop), "rate" (generic per-minute limiter -> wait and
    probe again first), "proxy", "gate", "unavailable", "auth",
    "upstream", "unknown". Detection uses the HTTP status plus body
    substrings; the exact client-facing error envelope is not assumed.

    HTTP 200 is not automatically "ok": the stream:true variant returns
    200 with an error event in the SSE body. A strong limit pattern in a
    200 body that also contains an error marker is still a limit.
    """
    text = (body or "").lower()
    # Gate/proxy BEFORE 401: a 401 whose body is a gate/proxy error is
    # not pure auth.
    if any(p in text for p in GATE_PATTERNS):
        return "gate"
    if any(p in text for p in PROXY_PATTERNS):
        return "proxy"
    if status == 401:
        return "auth"
    if status == 200:
        if "error" in text and any(p in text for p in STRONG_LIMIT_PATTERNS):
            return "limit"
        return "ok"
    # Quota (strong marker) wins over rate: "FreeUsageLimitError:
    # Rate limit exceeded" is daily quota, not RPM.
    if any(p in text for p in QUOTA_PATTERNS):
        return "limit"
    if status == 429 or "status=429" in text:
        # A 429 with a generic rate message is a per-minute limiter; a
        # 429 without rate text on the free path is treated as quota
        # (9Router's FreeUsageLimitError envelope can be empty).
        return "rate" if any(p in text for p in RATE_PATTERNS) else "limit"
    if any(p in text for p in RATE_PATTERNS):
        return "rate"
    if status in (400, 404) and any(p in text for p in UNAVAILABLE_PATTERNS):
        return "unavailable"
    if status == 403:
        if any(p in text for p in ("just a moment", "attention required",
                                    "cf-chl", "challenge-platform",
                                    "cloudflare")):
            return "blocked"
        return "auth"
    if status >= 500 or status == 0:
        return "upstream"
    return "unknown"


# --------------------------------------------------------------------------
# Hop decisions (pure, easy to test with a fake clock)
# --------------------------------------------------------------------------


def next_free_reset(now: float | None = None) -> float:
    """Daily free quota reset: 01:05 UTC today, or tomorrow if already past.

    OpenCode counters reset between 00:00 and 01:00 UTC. Using the same day
    (not always tomorrow) matters: the burnt registry must not live 24 hours
    longer just because a hop happened after UTC midnight.
    """
    import calendar
    now = time.time() if now is None else now
    tm = time.gmtime(now)
    ts = calendar.timegm((tm.tm_year, tm.tm_mon, tm.tm_mday, 1, 5, 0, 0, 0, 0))
    return ts if ts > now else ts + 86400


@dataclass
class HopState:
    last_hop_at: float = 0.0
    last_failure_at: float = 0.0
    failed_hops: int = 0
    total_hops: int = 0
    # burnt {prefix: until_epoch}; expires at the daily reset.
    # burnt_prefixes (old list format) is kept as a mirror for read
    # compatibility and migrated to burnt_until on load.
    burnt_until: dict = field(default_factory=dict)
    burnt_prefixes: list = field(default_factory=list)
    last_ok_hop_at: float = 0.0
    spent_streak: int = 0
    pause_until: float = 0.0
    current_canon: str = ""
    # Adaptive probing, daily budget, and watchdog state.
    ok_streak: int = 0
    probes_today: int = 0
    probe_day: str = ""            # UTC date "YYYY-MM-DD" for the probe budget
    watchdog_degraded: bool = False
    last_watchdog_at: float = 0.0
    seen_error_ids: list = field(default_factory=list)
    last_probe_end_at: float = 0.0
    # A probe that hit the 75 s timeout is still running inside 9Router
    # until its 120 s client timeout. Remember the model and the window
    # so that late error row is not mistaken for a new user wall.
    probe_late_error_until: float = 0.0
    probe_late_error_model: str = ""
    logs_poll_ok_at: float = 0.0
    # Streak dedup per egress (hop_since_limit: a successful hop since the
    # last limit verdict) and the last user error model from logs.
    hop_since_limit: bool = False
    last_limit_at: float = 0.0
    streak_canon: str = ""
    # Session-bound detection: the same reset time on two different
    # egresses is the probe chat's own limit, not the IP's. Rotate the
    # probe session hint so the next probe uses a fresh chat.
    last_limit_back_at: float = 0.0
    last_limit_canon: str = ""
    probe_session_seq: int = 0
    last_user_error_model: str = ""

    def prune_burnt(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self.burnt_until = {k: float(v) for k, v in self.burnt_until.items()
                            if float(v or 0) > now}
        self.burnt_prefixes = list(self.burnt_until.keys())[-200:]

    def mark_burnt(self, prefix: str, until: float | None = None,
                   now: float | None = None) -> None:
        now = time.time() if now is None else now
        if not prefix:
            return
        self.prune_burnt(now)
        expiry = next_free_reset(now)
        if until and now < float(until) <= expiry + 3600:
            expiry = float(until)
        self.burnt_until.pop(prefix, None)
        self.burnt_until[prefix] = expiry
        self.burnt_until = dict(list(self.burnt_until.items())[-200:])
        self.burnt_prefixes = list(self.burnt_until.keys())

    def is_burnt(self, prefix: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return float(self.burnt_until.get(prefix, 0) or 0) > now

    def to_dict(self) -> dict:
        return {
            "last_hop_at": self.last_hop_at,
            "last_failure_at": self.last_failure_at,
            "failed_hops": self.failed_hops,
            "total_hops": self.total_hops,
            "burnt_until": self.burnt_until,
            "burnt_prefixes": self.burnt_prefixes[-200:],
            "last_ok_hop_at": self.last_ok_hop_at,
            "spent_streak": self.spent_streak,
            "pause_until": self.pause_until,
            "current_canon": self.current_canon,
            "ok_streak": self.ok_streak,
            "probes_today": self.probes_today,
            "probe_day": self.probe_day,
            "watchdog_degraded": self.watchdog_degraded,
            "last_watchdog_at": self.last_watchdog_at,
            "seen_error_ids": self.seen_error_ids[-50:],
            "last_probe_end_at": self.last_probe_end_at,
            "probe_late_error_until": self.probe_late_error_until,
            "probe_late_error_model": self.probe_late_error_model,
            "logs_poll_ok_at": self.logs_poll_ok_at,
            "hop_since_limit": self.hop_since_limit,
            "last_limit_at": self.last_limit_at,
            "streak_canon": self.streak_canon,
            "last_limit_back_at": self.last_limit_back_at,
            "last_limit_canon": self.last_limit_canon,
            "probe_session_seq": self.probe_session_seq,
            "last_user_error_model": self.last_user_error_model,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "HopState":
        burnt_until = {}
        raw = d.get("burnt_until")
        if isinstance(raw, dict) and raw:
            burnt_until = {str(k): float(v or 0) for k, v in raw.items()}
        else:
            # Migrate the old list format: prefixes without expiry -> next reset.
            reset = next_free_reset()
            burnt_until = {str(p): reset for p in (d.get("burnt_prefixes") or []) if p}
        st = cls(
            last_hop_at=float(d.get("last_hop_at", 0.0)),
            last_failure_at=float(d.get("last_failure_at", 0.0)),
            failed_hops=int(d.get("failed_hops", 0)),
            total_hops=int(d.get("total_hops", 0)),
            burnt_until=burnt_until,
            last_ok_hop_at=float(d.get("last_ok_hop_at", 0.0)),
            spent_streak=int(d.get("spent_streak", 0)),
            pause_until=float(d.get("pause_until", 0.0)),
            current_canon=str(d.get("current_canon", "")),
            ok_streak=int(d.get("ok_streak", 0)),
            probes_today=int(d.get("probes_today", 0)),
            probe_day=str(d.get("probe_day", "")),
            watchdog_degraded=bool(d.get("watchdog_degraded", False)),
            last_watchdog_at=float(d.get("last_watchdog_at", 0.0)),
            seen_error_ids=[str(x) for x in (d.get("seen_error_ids") or [])][-50:],
            last_probe_end_at=float(d.get("last_probe_end_at", 0.0)),
            probe_late_error_until=float(d.get("probe_late_error_until", 0.0)),
            probe_late_error_model=str(d.get("probe_late_error_model", "")),
            logs_poll_ok_at=float(d.get("logs_poll_ok_at", 0.0)),
            hop_since_limit=bool(d.get("hop_since_limit", False)),
            last_limit_at=float(d.get("last_limit_at", 0.0)),
            streak_canon=str(d.get("streak_canon", "")),
            last_limit_back_at=float(d.get("last_limit_back_at", 0.0)),
            last_limit_canon=str(d.get("last_limit_canon", "")),
            probe_session_seq=int(d.get("probe_session_seq", 0)),
            last_user_error_model=str(d.get("last_user_error_model", "")),
        )
        st.prune_burnt()
        return st


def probe_session_name(seq: int) -> str:
    """x-session-id hint for the probe chat. A new seq means a fresh chat."""
    return "ocproxyhop-probe" if seq <= 0 else f"ocproxyhop-probe-{seq}"


def session_bound_limit(state: HopState, back_at: float,
                        current_canon: str) -> bool:
    """True when the same reset time follows a different egress.

    OpenCode can bind the free limit to the chat, not the IP: a probe chat
    that hit the limit stays limited on every new egress. The same back_at
    (+-5s) on a different /64 is that signal. Comparing egresses avoids
    treating a repeated daily reset on the same address as session-bound.
    """
    return bool(
        back_at and state.last_limit_back_at
        and abs(back_at - state.last_limit_back_at) <= 5
        and current_canon and state.last_limit_canon
        and current_canon != state.last_limit_canon)


def decide_hop(classification: str, state: HopState, cfg: Config, now: float) -> tuple[bool, str]:
    """Decide whether a hop may run now. Returns (allowed, reason).

    A limit that returns within REWALL after a successful hop means the
    new egress is spent ("hunting"); the cooldown shortens to HUNT_GAP.
    When the spent streak reaches the cap, pause instead of hopping
    forever.
    """
    if classification == "quota":
        classification = "limit"
    if classification not in ("limit", "proxy", "blocked", "hang"):
        return False, (f"classification={classification}, "
                       "not limit/proxy/blocked/hang")
    # Reset latch: an expired pause clears the counters and allows one
    # trial hop. Without this, failed_hops>=15 would lock hopping forever
    # while egress is spent (a probe never returns ok to reset the latch).
    if state.pause_until and now >= state.pause_until:
        state.failed_hops = 0
        state.spent_streak = 0
        state.pause_until = 0.0
    if state.pause_until and now < state.pause_until:
        return False, f"paused after spent streak ({int(state.pause_until - now)}s left)"
    if state.failed_hops >= cfg.max_failed_hops:
        return False, f"{state.failed_hops} consecutive failed hops (cap {cfg.max_failed_hops})"
    hunting = bool(state.last_ok_hop_at) and (now - state.last_ok_hop_at) <= cfg.rewall_s
    cooldown = cfg.hunt_gap_s if hunting else cfg.cooldown_s
    since_hop = now - state.last_hop_at
    if state.last_hop_at and since_hop < cooldown:
        return False, f"cooldown ({int(cooldown - since_hop)}s left)"
    since_fail = now - state.last_failure_at
    if state.last_failure_at and since_fail < cfg.backoff_s and not hunting:
        return False, f"backoff after failure ({int(cfg.backoff_s - since_fail)}s left)"
    return True, "limit detected, cooldown/backoff passed"


def record_hop_result(state: HopState, ok: bool, now: float, old_prefix: str = "",
                      back_at: float | None = None) -> HopState:
    state.last_hop_at = now
    state.total_hops += 1
    if ok:
        state.failed_hops = 0
        state.last_ok_hop_at = now
        state.hop_since_limit = True
        if old_prefix:
            state.mark_burnt(old_prefix, until=back_at, now=now)
    else:
        state.failed_hops += 1
        state.last_failure_at = now
    return state


def adaptive_probe_interval(cfg: Config, ok_streak: int) -> int:
    """Next probe interval: grow while healthy, save quota.

    A probe is a real chat request that consumes egress bucket quota;
    probing too often can drain the bucket it is protecting. While the
    streak is ok, the interval grows (600 -> 900 -> 1200 -> ... up to
    probe_interval_max_s); the streak resets on any non-ok verdict, so
    wall detection tightens again after a problem. The trade-off is
    explicit: user wall detection can lag by up to this interval; the
    pool watchdog and post-hop re-probe cover part of that gap.
    """
    base = cfg.probe_interval_s
    cap = max(base, cfg.probe_interval_max_s)
    return int(min(cap, base * (1 + 0.5 * max(0, ok_streak))))


def probe_budget_ok(cfg: Config, state: HopState,
                    now: float | None = None,
                    kind: str = "periodic") -> tuple[bool, str]:
    """Daily budget for periodic probes (PROBE_DAILY_BUDGET).

    Only idle periodic probes count against the budget. Log-triggered
    probes (a real user wall) and hunt re-probes are exempt: the budget
    must not block recovery. Counts per UTC date; a new day resets the
    count. Budget 0 = unlimited.
    """
    now = time.time() if now is None else now
    today = time.strftime("%Y-%m-%d", time.gmtime(now))
    if state.probe_day != today:
        state.probe_day = today
        state.probes_today = 0
    if kind != "periodic":
        return True, ""
    if cfg.probe_daily_budget > 0 and state.probes_today >= cfg.probe_daily_budget:
        return False, (f"daily probe budget exhausted "
                       f"({state.probes_today}/{cfg.probe_daily_budget}); "
                       "probing resumes after the 00:00 UTC reset")
    return True, ""


def _sane_back_at(value: float, now: float) -> float:
    """Sane window for back_at: reject <= now-3600 or > now+26 hours.

    Values outside the window (for example a year parsed from an ISO
    string, or a corrupt epoch) return 0 = unknown, so wait-for-back and
    SAME_BACK comparisons never operate on garbage.
    """
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.0
    if now - 3600 < v <= now + 26 * 3600:
        return v
    return 0.0


def _parse_iso_epoch(text: str) -> float:
    """ISO-8601 -> epoch seconds. 0 on failure."""
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def parse_back_at(body: str, headers: dict | None = None,
                  now: float | None = None) -> float:
    """Epoch when the egress quota returns, from a limit response. 0 = unknown.

    OpenCode puts retryAfterMs in the provider.free-limit error
    (back_at = error time + retryAfterMs, in the 00:00-01:00 UTC window
    per address). 9Router may forward that shape, an epoch/ISO value in
    back_at, or a Retry-After header (seconds or HTTP-date); all are read
    defensively and filtered through the sane window (_sane_back_at).
    """
    now = time.time() if now is None else now
    text = body or ""
    import re as _re
    m = _re.search(r'"retryAfterMs"\s*:\s*(\d+)', text)
    if m:
        return _sane_back_at(now + int(m.group(1)) / 1000.0, now)
    m = _re.search(r'"retry_after_ms"\s*:\s*(\d+)', text)
    if m:
        return _sane_back_at(now + int(m.group(1)) / 1000.0, now)
    # Parse the ISO string form of back_at first (an older numeric regex
    # captured the year from an ISO timestamp).
    m = _re.search(r'"(?:back_at|backAt|retry_at|reset_at)"\s*:\s*"([^"]+)"', text)
    if m:
        raw = m.group(1).strip()
        iso = _parse_iso_epoch(raw)
        if iso:
            return _sane_back_at(iso, now)
        try:
            val = float(raw)
        except ValueError:
            val = 0.0
        if val:
            return _sane_back_at(val / 1000.0 if val > 1e12 else val, now)
    m = _re.search(r'"(?:back_at|backAt|retry_at|reset_at)"\s*:\s*([\d.]+)', text)
    if m:
        val = float(m.group(1))
        return _sane_back_at(val / 1000.0 if val > 1e12 else val, now)
    m = _re.search(r'"retryAfter"\s*:\s*(\d+)', text)
    if m:
        val = int(m.group(1))
        return _sane_back_at(now + (val / 1000.0 if val > 100000 else val), now)
    raw_retry = str((headers or {}).get("retry-after", "") or "").strip()
    if raw_retry:
        try:
            return _sane_back_at(now + int(raw_retry), now)
        except ValueError:
            pass
        # HTTP-date form (RFC 9110): "Wed, 21 Oct 2015 07:28:00 GMT".
        try:
            from email.utils import parsedate_to_datetime
            dt = parsedate_to_datetime(raw_retry)
            if dt is not None:
                if dt.tzinfo is None:
                    from datetime import timezone
                    dt = dt.replace(tzinfo=timezone.utc)
                return _sane_back_at(dt.timestamp(), now)
        except Exception:
            pass
    retry = parse_retry_after(headers or {}, cap_s=86400)
    if retry:
        return _sane_back_at(now + retry, now)
    return 0.0


def prefix64(ip: str) -> str:
    """Canonical limit block: IPv4 as-is, IPv6 /64, IPv4-mapped unmapped.

    Identical to egress.canon_egress so the guard and egress use exactly
    the same key in the burnt registry.
    """
    clean = (ip or "").strip().strip("[]").split("%", 1)[0]
    if not clean:
        return ""
    try:
        import ipaddress
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return clean if ":" not in clean else ":".join(clean.split(":")[:4])
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.version == 4:
        return str(addr)
    import ipaddress
    return str(ipaddress.IPv6Network(f"{addr}/64", strict=False).network_address)


# --------------------------------------------------------------------------
# HTTP helpers (stdlib)
# --------------------------------------------------------------------------


def http_request(method: str, url: str, *, headers: dict | None = None,
                 body: bytes | None = None, timeout: int = 30) -> tuple[int, str, dict]:
    """Return (status, body_text, headers_lowercase). Status 0 = network error."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp.read().decode("utf-8", "replace"), hdrs
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        try:
            return e.code, e.read().decode("utf-8", "replace"), hdrs
        except Exception:
            return e.code, "", hdrs
    except Exception:
        return 0, "", {}


def parse_retry_after(headers: dict, cap_s: int = 1800) -> int:
    """Seconds from a Retry-After header (seconds form only; HTTP dates ignored)."""
    raw = (headers or {}).get("retry-after", "")
    try:
        return max(0, min(int(raw), cap_s))
    except (TypeError, ValueError):
        return 0


DEAD_FREE_MODELS = {"deepseek-v4-flash-free"}


def choose_free_models(model_ids: list[str]) -> list[str]:
    """Candidate order for OpenCode Free models from the /v1/models ids.

    Priority: oc/ prefix with a -free suffix (upstream order preserved),
    then any oc/ model. The free lineup changes with upstream, so never
    hardcode the list; read it from /v1/models at runtime. Models that
    upstream has declared dead (deepseek-v4-flash-free) are dropped, just
    like the 9Router filter.
    """
    oc = [m for m in model_ids if m.startswith("oc/")]
    free = [m for m in oc
            if m.endswith("-free") or m == "oc/big-pickle"]
    free = [m for m in free if m.split("/", 1)[-1] not in DEAD_FREE_MODELS]
    rest = [m for m in oc if m not in free]
    return free + rest


def choose_free_model(model_ids: list[str]) -> str:
    """First candidate from choose_free_models, or "" when none exist."""
    models = choose_free_models(model_ids)
    return models[0] if models else ""


def check_health(cfg: Config) -> bool:
    status, _body, _hdrs = http_request("GET", f"{cfg.router_base}/api/health", timeout=10)
    return status == 200


def fetch_free_models(cfg: Config) -> list[str]:
    """Fetch OpenCode Free model candidates from GET /v1/models."""
    headers = {}
    if cfg.router_api_key:
        headers["Authorization"] = f"Bearer {cfg.router_api_key}"
    status, body, _hdrs = http_request("GET", f"{cfg.router_base}/v1/models",
                                       headers=headers, timeout=30)
    if status != 200:
        return []
    try:
        data = json.loads(body)
        ids = [str(m.get("id", "")) for m in data.get("data", []) if isinstance(m, dict)]
    except Exception:
        return []
    return choose_free_models(ids)


def fetch_free_model(cfg: Config) -> str:
    """First candidate from fetch_free_models, or "" when none exist."""
    models = fetch_free_models(cfg)
    return models[0] if models else ""


def probe_opencode_free(cfg: Config, model: str = "",
                        stream: bool = False, session_seq: int = 0) -> tuple[str, int, str, int, float]:
    """One small probe to OpenCode Free through 9Router.

    Returns (classification, http_status, body_snippet, retry_after_s,
    back_at_epoch).
    Free models use different protocols (chat/responses/messages, some
    stream-only), so the caller retries the stream variant when the
    non-stream variant returns "unavailable".
    session_seq rotates the session hint when a limit turns out to be
    bound to the probe chat rather than the egress.
    """
    payload = json.dumps({
        "model": model or cfg.probe_model,
        "messages": [{"role": "user", "content": "reply OK"}],
        "stream": stream,
        "max_tokens": 8,
    }).encode()
    headers = {"Content-Type": "application/json",
               # Session hint: without it the 9Router OpenCode executor
               # mints a new ses_ session per request. The hint stays
               # stable across egresses because quota is per-/64, but it
               # rotates when the same reset time reappears on a new
               # egress (session-bound limit).
               "x-session-id": probe_session_name(session_seq)}
    if cfg.router_api_key:
        headers["Authorization"] = f"Bearer {cfg.router_api_key}"
    status, body, hdrs = http_request(
        "POST", f"{cfg.router_base}/v1/chat/completions",
        headers=headers, body=payload, timeout=cfg.probe_timeout_s,
    )
    classification = classify_response(status, body)
    back_at = parse_back_at(body, hdrs)
    # A generic rate with a far back_at (>1 hour, toward the daily reset)
    # is quota, not RPM: promote it to the quota class ("limit").
    if classification == "rate" and back_at and back_at - time.time() > 3600:
        classification = "limit"
    return (classification, status, body[:500],
            parse_retry_after(hdrs), back_at)


def probe_with_fallback(cfg: Config, candidates: list[str],
                        probe_fn=None, session_seq: int = 0) -> tuple[str, int, str, int, str, bool, float]:
    """Probe candidate models until a usable verdict is found.

    An "unavailable" verdict (dead model / wrong protocol) is not a limit
    signal: try the stream:true variant of the same model, then the next
    model. Any other verdict (ok/limit/proxy/gate/auth/upstream/unknown)
    returns immediately; fallback does not burn quota for a clear verdict.
    Returns (classification, status, snippet, retry_after, verdict_model,
    used_stream, back_at). If every candidate is unavailable, the
    classification is "unavailable" and the model is "".
    """
    if probe_fn is None:
        def probe_fn(model: str, stream: bool):  # noqa: F811
            return probe_opencode_free(cfg, model=model, stream=stream,
                                       session_seq=session_seq)
    last: tuple[str, int, str, int, float] = ("unknown", 0, "no model candidates", 0, 0.0)
    saw_unavailable = False
    for model in candidates:
        for stream in (False, True):
            res = probe_fn(model, stream)
            classification, status, snippet, retry_after = res[:4]
            back_at = float(res[4]) if len(res) > 4 else parse_back_at(snippet)
            last = (classification, status, snippet, retry_after, back_at)
            if classification == "unavailable":
                saw_unavailable = True
                continue
            # A 400/404 without a known pattern is not final either:
            # upstream sometimes returns a generic bad_request for a model
            # that is currently unusable. Try the next candidate.
            if classification == "unknown" and status in (400, 404):
                continue
            return classification, status, snippet, retry_after, model, stream, back_at
    classification, status, snippet, retry_after, back_at = last
    if saw_unavailable:
        classification = "unavailable"
    return classification, status, snippet, retry_after, "", False, back_at


def request_hop(cfg: Config, payload: dict | None = None) -> tuple[bool, dict]:
    """Ask the control endpoint for a WARP hop. Returns (ok, result_json).

    Payload: {"reason": "limit", "back_at": epoch, "spent_streak": n}.
    Control marks the old egress burnt, registers a new MASQUE identity,
    and rejects candidates that are still burnt.
    """
    headers = {"Content-Type": "application/json"}
    if cfg.hop_token:
        headers["Authorization"] = f"Bearer {cfg.hop_token}"
    status, body, _hdrs = http_request(
        "POST", cfg.hop_url, headers=headers,
        body=json.dumps(payload or {}).encode(), timeout=cfg.hop_timeout_s,
    )
    try:
        data = json.loads(body) if body else {}
    except json.JSONDecodeError:
        data = {"raw": body[:500]}
    return (status == 200 and bool(data.get("ok"))), data


# --------------------------------------------------------------------------
# 9Router Proxy Pool watchdog
#
# A failed pool test deactivates the pool (isActive:false), and a provider
# binding that points at an inactive pool leaks DIRECT silently:
# strictProxy is only fail-closed while the pool is active. Setup verifies
# once; this watchdog verifies periodically and repairs through the same
# 9Router dashboard API used by the Go autosetup:
#   POST /api/auth/login {password} -> cookie auth_token
#   GET  /api/proxy-pools           -> {proxyPools: [...]}
#   POST /api/proxy-pools           -> 201 {proxyPool: {id}}
#   PUT  /api/proxy-pools/{id}      -> {name,type,proxyUrl,isActive,strictProxy}
#   POST /api/proxy-pools/{id}/test -> {ok,status,error,...}
#   GET/PATCH /api/settings         -> providerStrategies.opencode.proxyPoolId
# Safe repair order: missing pool -> create; bad config (inactive,
# strictProxy off, wrong URL) -> PUT the fix FIRST (closes the direct-leak
# window), then test; bad binding -> PATCH; test failure -> 9Router may
# deactivate the pool, so PUT it back to active immediately (active+strict
# = fail-closed 502, not a leak), trigger a hop, test once more. If it
# still fails: degraded status and a loud log, never silent.
# --------------------------------------------------------------------------


def _proxy_url_key(url: str) -> tuple[str, str, str, str]:
    """(scheme, user, host, port) for comparing a pool proxyUrl."""
    import urllib.parse as _up
    try:
        p = _up.urlsplit(url or "")
        return (p.scheme.lower(), p.username or "",
                (p.hostname or "").lower(), str(p.port or ""))
    except Exception:
        return ("", "", "", "")


def proxy_url_matches(actual: str, expected: str) -> bool:
    """Does the pool URL match the expected URL? http/socks5 on the same
    host:port and credentials are both accepted (setup uses http as the
    primary scheme; socks5 is a valid fallback)."""
    if not expected:
        return True
    a, e = _proxy_url_key(actual), _proxy_url_key(expected)
    if not a[2] or not e[2]:
        return actual == expected
    return a[1:] == e[1:] and a[0] in ("http", "socks5", "https")


def evaluate_pool(pool: dict | None, settings: dict, cfg: Config) -> list[str]:
    """List of pool/binding problems (pure). Empty = healthy."""
    problems: list[str] = []
    if not pool:
        return ["pool_missing"]
    if pool.get("isActive") is not True:
        problems.append("pool_inactive")
    if pool.get("strictProxy") is not True:
        problems.append("strict_proxy_off")
    if cfg.expected_proxy_url and not proxy_url_matches(
            str(pool.get("proxyUrl", "")), cfg.expected_proxy_url):
        problems.append("proxy_url_mismatch")
    # A noProxy entry containing opencode.ai makes OpenCode traffic skip
    # the pool (direct) undetected; a manual pool can be misconfigured.
    raw_noproxy = pool.get("noProxy") or ""
    entries = (raw_noproxy if isinstance(raw_noproxy, list)
               else str(raw_noproxy).split(","))
    for entry in entries:
        e = str(entry).strip().lower()
        if e in ("opencode.ai", "*.opencode.ai", ".opencode.ai", "*") \
                or e.endswith(".opencode.ai"):
            problems.append("noproxy_blocks_opencode")
            break
    opencode_strat = ((settings.get("providerStrategies") or {})
                      .get("opencode") or {})
    bound = opencode_strat.get("proxyPoolId")
    if str(bound or "") != str(pool.get("id", "")):
        problems.append("binding_wrong")
    # rotateStrategy != "none" makes 9Router IGNORE the proxyPoolId
    # binding and pick a random active pool (auth.js 0.5.123).
    rotate = opencode_strat.get("rotateStrategy")
    if rotate not in (None, "", "none"):
        problems.append("rotate_strategy_set")
    return problems


class RouterAdmin:
    """9Router dashboard API client (login cookie). Can be mocked in tests."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.cookie = ""

    def login(self) -> bool:
        status, body, hdrs = http_request(
            "POST", f"{self.cfg.router_base}/api/auth/login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"password": self.cfg.router_password}).encode(),
            timeout=15)
        raw = hdrs.get("set-cookie", "")
        self.cookie = raw.split(";")[0] if raw else ""
        try:
            data = json.loads(body) if body else {}
        except json.JSONDecodeError:
            data = {}
        return status == 200 and data.get("success") is True and bool(self.cookie)

    def call(self, method: str, path: str, body: dict | None = None,
             timeout: int = 30) -> tuple[int, dict]:
        headers = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode()
        status, text, _hdrs = http_request(
            method, f"{self.cfg.router_base}{path}",
            headers=headers, body=payload, timeout=timeout)
        if status == 401 and self.login():
            headers["Cookie"] = self.cookie
            status, text, _hdrs = http_request(
                method, f"{self.cfg.router_base}{path}",
                headers=headers, body=payload, timeout=timeout)
        try:
            data = json.loads(text) if text else {}
        except json.JSONDecodeError:
            data = {}
        return status, data if isinstance(data, dict) else {}


def _pool_body(cfg: Config, proxy_url: str) -> dict:
    return {"name": cfg.pool_name, "type": "http", "proxyUrl": proxy_url,
            "noProxy": "localhost,127.0.0.1,.internal",
            "isActive": True, "strictProxy": True}


def watchdog_cycle(cfg: Config, state: HopState, admin=None,
                   hop_fn=None, now: float | None = None) -> dict:
    """One pool watchdog cycle. Returns {ok, problems, repaired, degraded}.

    admin/hop_fn can be injected for tests. Never raises to the caller:
    an API failure becomes degraded + a log entry.
    """
    now = time.time() if now is None else now
    state.last_watchdog_at = now
    result = {"ok": False, "problems": [], "repaired": [], "degraded": False}
    if not cfg.router_password:
        result["degraded"] = True
        state.watchdog_degraded = True
        log("error", "watchdog_no_password",
            note="ROUTER_PASSWORD is empty; the pool watchdog cannot log in "
                 "to the dashboard. A deactivated pool will leak directly "
                 "undetected. Set ROUTER_PASSWORD (= INITIAL_PASSWORD) in "
                 "the guard environment.")
        save_state(cfg.state_file, state)
        return result
    admin = admin or RouterAdmin(cfg)
    hop_fn = hop_fn or (lambda: request_hop(cfg, {"reason": "proxy"}))
    try:
        if not admin.cookie and not admin.login():
            raise RuntimeError("9Router dashboard login failed")
        _s, pools_doc = admin.call("GET", "/api/proxy-pools")
        pool = None
        for p in pools_doc.get("proxyPools", []):
            if isinstance(p, dict) and p.get("name") == cfg.pool_name:
                pool = p
                break
        _s, settings = admin.call("GET", "/api/settings")
        problems = evaluate_pool(pool, settings, cfg)
        result["problems"] = list(problems)
        expected_url = cfg.expected_proxy_url or str((pool or {}).get("proxyUrl", ""))
        if "pool_missing" in problems:
            log("error", "watchdog_pool_missing",
                note=f"pool {cfg.pool_name} is missing; the OpenCode Free "
                     "binding without a pool means direct. Recreating the pool.")
            s, created = admin.call("POST", "/api/proxy-pools",
                                    _pool_body(cfg, expected_url))
            pool = created.get("proxyPool") or {}
            if s not in (200, 201) or not pool.get("id"):
                raise RuntimeError(f"create pool failed http={s}")
            result["repaired"].append("pool_created")
            problems = evaluate_pool(pool, settings, cfg)
        pool_id = str(pool.get("id", ""))
        config_problems = [p for p in problems
                           if p not in ("binding_wrong", "rotate_strategy_set")]
        if config_problems:
            if "pool_inactive" in config_problems:
                log("error", "watchdog_pool_inactive_leak",
                    note="inactive pool detected; while inactive, the "
                         "OpenCode Free binding can leak directly. "
                         "Reactivating now (active+strictProxy = fail-closed).")
            s, _d = admin.call("PUT", f"/api/proxy-pools/{pool_id}",
                               _pool_body(cfg, expected_url))
            if s not in (200, 201):
                raise RuntimeError(f"PUT pool failed http={s}")
            result["repaired"].append("pool_config_fixed")
            if "proxy_url_mismatch" in config_problems:
                log("warn", "watchdog_pool_url_changed",
                    note="pool proxyUrl repaired. The 9Router wreq proxy "
                         "client caches credentials per host:port; if chat "
                         "returns 502 'proxy authorization required', "
                         "restart 9Router (docker compose restart 9router).")
        if "binding_wrong" in problems or "rotate_strategy_set" in problems:
            strategies = dict(settings.get("providerStrategies") or {})
            opencode = dict(strategies.get("opencode") or {})
            opencode["proxyPoolId"] = pool_id
            opencode.pop("rotateStrategy", None)
            strategies["opencode"] = opencode
            s, _d = admin.call("PATCH", "/api/settings",
                               {"providerStrategies": strategies})
            if s != 200:
                raise RuntimeError(f"PATCH settings failed http={s}")
            result["repaired"].append("binding_fixed")
            log("error", "watchdog_binding_fixed",
                note="providerStrategies.opencode.proxyPoolId repaired to "
                     f"pool {cfg.pool_name} (rotateStrategy removed: any "
                     "value other than 'none' makes 9Router ignore the "
                     "binding).")
        # Test the pool ONLY as a repair step (new/deactivated/config
        # fixed): a transient test failure deactivates a healthy pool on
        # the 9Router side (test route: isActive=result.ok), so a routine
        # test every cycle would create the leak window this watchdog is
        # meant to close. A dead egress on a healthy pool is caught by the
        # chat probe (502).
        needs_test = bool(result["repaired"])
        test = {"ok": True}
        if needs_test:
            _s, test = admin.call("POST", f"/api/proxy-pools/{pool_id}/test",
                                  timeout=60)
        if needs_test and test.get("ok") is not True:
            log("error", "watchdog_pool_test_failed",
                error=str(test.get("error", ""))[:200],
                status=test.get("status"),
                note="pool test failed; reactivating the pool "
                     "(fail-closed) and triggering a hop.")
            admin.call("PUT", f"/api/proxy-pools/{pool_id}",
                       _pool_body(cfg, expected_url))
            result["repaired"].append("pool_reactivated_after_test")
            hop_ok, _res = hop_fn()
            result["repaired"].append("hop_triggered" if hop_ok else "hop_failed")
            _s, test2 = admin.call("POST", f"/api/proxy-pools/{pool_id}/test",
                                   timeout=60)
            if test2.get("ok") is not True:
                admin.call("PUT", f"/api/proxy-pools/{pool_id}",
                           _pool_body(cfg, expected_url))
                raise RuntimeError("pool test still failing after hop; "
                                   "pool kept active+strict "
                                   "(fail-closed 502, not a direct leak)")
            result["repaired"].append("pool_test_ok_after_hop")
        result["ok"] = True
        state.watchdog_degraded = False
        if result["repaired"]:
            log("warn", "watchdog_repaired", repaired=result["repaired"],
                problems=result["problems"])
        else:
            log("info", "watchdog_ok", pool=cfg.pool_name)
    except Exception as e:
        result["degraded"] = True
        state.watchdog_degraded = True
        log("error", "watchdog_degraded", error=str(e)[:300],
            note="watchdog could not verify/repair the pool. Check the pool "
                 "in the 9Router dashboard; an inactive pool means OpenCode "
                 "Free can leak directly.")
    save_state(cfg.state_file, state)
    return result


def _parse_detail_ts(value) -> float:
    """Timestamp record requestDetails -> epoch detik (defensif)."""
    if isinstance(value, (int, float)):
        return float(value) / 1000.0 if float(value) > 1e12 else float(value)
    text = str(value or "").strip()
    if not text:
        return 0.0
    try:
        return float(text) / 1000.0 if float(text) > 1e12 else float(text)
    except ValueError:
        pass
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def logs_poll_cycle(cfg: Config, state: HopState, admin=None,
                    now: float | None = None) -> bool:
    """Poll request-details: a new user error -> True (reroll + probe).

    Error records come from GET /api/usage/request-details
    ?provider=opencode&status=error (dashboard cookie; the API redacts
    error bodies, so this is only a trigger). Errors from the guard's own
    probe are filtered out: timestamp <= last_probe_end_at + 5s grace
    (9Router flushes in batches of ~5s). A hung probe keeps running
    inside 9Router until its 120 s timeout, so a late row for that probe
    model is also ignored. Ids already seen do not trigger again. A poll
    failure returns False + a warn log, never a crash.
    """
    now = time.time() if now is None else now
    admin = admin or RouterAdmin(cfg)
    try:
        if not admin.cookie and not admin.login():
            log("warn", "logs_poll_login_failed")
            return False
        status, data = admin.call(
            "GET", "/api/usage/request-details?provider=opencode"
                   "&status=error&page=1&pageSize=5", timeout=15)
        if status != 200:
            log("warn", "logs_poll_failed", http_status=status)
            return False
        details = data.get("details") or []
        if not state.logs_poll_ok_at:
            # One startup line proves the poll can log in and read the
            # dashboard API. Without it, a silent poll is indistinguishable
            # from a working poll that has no new errors.
            log("info", "logs_poll_ready", details=len(details),
                note="request-details is readable; a new user error triggers "
                     "a reroll")
            state.logs_poll_ok_at = now
        seen = set(state.seen_error_ids)
        trigger = False
        newest_model = ""
        for rec in details:
            if not isinstance(rec, dict):
                continue
            rid = str(rec.get("id", ""))
            if not rid or rid in seen:
                continue
            seen.add(rid)
            ts = _parse_detail_ts(rec.get("timestamp"))
            # Only a fresh error can still be the user's current wall.
            # Without this, a first start (empty seen list) would replay
            # stale rows from earlier in the day and hop for nothing.
            if not ts or now - ts > cfg.user_wall_recent_s:
                continue
            # Errors during the guard's own probe window (or its flush)
            # are not new user signals.
            if ts and state.last_probe_end_at and ts <= state.last_probe_end_at + 5:
                continue
            # A hung probe is still in flight inside 9Router until its
            # 120 s timeout. Its late error row matches the probe model
            # and lands inside this window; it is not a user wall.
            if (ts and state.probe_late_error_until
                    and ts <= state.probe_late_error_until
                    and state.probe_late_error_model
                    and str(rec.get("model", "")).strip()
                    == state.probe_late_error_model):
                log("info", "logs_probe_late_error_ignored",
                    detail_id=rid, model=state.probe_late_error_model,
                    ts=ts)
                continue
            trigger = True
            # Details are newest first: keep the model of the newest error.
            if not newest_model:
                newest_model = str(rec.get("model", "")).strip()
            log("warn", "logs_user_error_detected", detail_id=rid,
                model=str(rec.get("model", "")), ts=ts or None,
                note="new OpenCode Free error in request-details; "
                     "rerolling the egress before the probe")
        if newest_model:
            state.last_user_error_model = newest_model
        if (state.probe_late_error_until
                and now > state.probe_late_error_until):
            state.probe_late_error_until = 0.0
            state.probe_late_error_model = ""
        state.seen_error_ids = list(seen)[-50:]
        save_state(cfg.state_file, state)
        return trigger
    except Exception as e:
        log("warn", "logs_poll_error", error=str(e)[:200])
        return False


# --------------------------------------------------------------------------
# Persistent state + structured logs
# --------------------------------------------------------------------------


def load_state(path: str) -> HopState:
    try:
        with open(path, encoding="utf-8") as f:
            return HopState.from_dict(json.load(f))
    except Exception:
        return HopState()


def save_state(path: str, state: HopState) -> None:
    # Atomic + fsync: the guard burnt registry lives in the guard-state
    # volume (/var/lib/ocproxyhop/guard/state.json) and must survive a
    # guard/container restart with its 01:05 UTC reset TTL. The temp file
    # is unique per process so writers cannot clobber each other.
    try:
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        import tempfile
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-",
                                   suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(state.to_dict(), f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass  # best-effort directory fsync
    except Exception as e:  # a failed state save must not kill the guard
        log("warn", "state_save_failed", error=str(e))


def log(level: str, event: str, **kw) -> None:
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "level": level, "event": event, **kw}
    print(json.dumps(rec, ensure_ascii=False), flush=True)


def _reroll_for_user_wall(cfg: Config, state: HopState,
                          now: float, *, source: str = "user",
                          enforce_gap: bool = True
                          ) -> tuple[bool, dict] | None:
    """Hop before probing when a request already hit the free limit.

    Probing the current egress first answers the wrong question: the egress
    can be healthy while the user's request is already blocked. openhop
    rerolls on the limit and verifies the new address afterwards; the guard
    does the same. Returns (ok, result), or None when the reroll is debounced.

    source="smoke" is the autosetup smoke verdict: the egress was already
    spent before the guard started, so the 12 s debounce must not keep it.
    """
    is_smoke = source == "smoke"
    prefix = "startup_smoke" if is_smoke else "user_wall"
    reason = "startup_smoke" if is_smoke else "user_wall"
    user_model = state.last_user_error_model or None
    if (enforce_gap and state.last_hop_at
            and now - state.last_hop_at < cfg.user_wall_min_gap_s):
        log("warn", f"{prefix}_hop_skipped", reason="recent_hop",
            since_hop_s=int(now - state.last_hop_at),
            user_model=user_model,
            note="a hop just ran; probing the current egress instead of "
                 "burning another identity")
        return None
    if state.last_failure_at and now - state.last_failure_at < cfg.backoff_s:
        log("warn", f"{prefix}_hop_skipped", reason="hop_backoff",
            backoff_left_s=int(cfg.backoff_s - (now - state.last_failure_at)),
            user_model=user_model,
            note="the last hop failed; probing the current egress while the "
                 "hop endpoint backs off")
        return None
    if state.pause_until and now < state.pause_until:
        log("warn", f"{prefix}_hop_skipped", reason="pause",
            pause_left_s=int(state.pause_until - now),
            user_model=user_model,
            note="the egress hunt is paused after repeated spent addresses; "
                 "probing the current egress")
        return None
    if state.failed_hops >= cfg.max_failed_hops:
        log("warn", f"{prefix}_hop_skipped", reason="failed_hop_cap",
            failed_hops=state.failed_hops,
            user_model=user_model,
            note="the failed-hop cap is reached; probing the current egress")
        return None
    log("warn", f"{prefix}_reroll",
        reason="smoke_limit" if is_smoke else "user_error",
        user_model=user_model,
        note=("the startup smoke hit the free limit; getting a new egress "
              "before probing" if is_smoke else
              "a user request failed; getting a new egress before probing"))
    ok, result = request_hop(cfg, {
        "reason": reason,
        "spent_streak": state.spent_streak})
    old_prefix = prefix64(str(result.get("old_ip", "")))
    record_hop_result(state, ok, now, old_prefix)
    if ok and result.get("new_ip"):
        state.current_canon = prefix64(str(result["new_ip"]))
    save_state(cfg.state_file, state)
    log("info" if ok else "error", "hop_result", ok=ok,
        provider=result.get("provider"), old_ip=result.get("old_ip"),
        new_ip=result.get("new_ip"), failed_hops=state.failed_hops,
        hunt_hops=1, reason=reason)
    return ok, result


def probe_cycle(cfg: Config, state: HopState, last_working_model: str = "",
                now: float | None = None, trigger: str = "periodic",
                user_model: str = "") -> dict:
    """One probe cycle (+ hop on limit). Used by run() and mocked e2e tests.

    Returns a dict: classification, http_status, model_used, used_stream,
    hopped (bool), hop_ok (bool|None), next_delay_s, last_working_model.
    After a hop, next_delay = reprobe_after_hop_s (verify the new egress
    is not spent quickly) instead of the full interval.
    trigger="logs" (a user wall from request-details) rerolls first, then
    probes the new egress; it is exempt from the probe budget.
    trigger="smoke" (autosetup's smoke got a free-limit verdict) does the
    same without the 12 s user-wall debounce. trigger="periodic" counts
    against the budget. user_model (the last user error model) is placed
    at the front of the candidates.
    """
    real_clock = now is None
    now = time.time() if now is None else now
    candidates: list[str] = []
    for m in [user_model or state.last_user_error_model, cfg.probe_model,
              last_working_model, *fetch_free_models(cfg)]:
        if m and m not in candidates:
            candidates.append(m)
    if not candidates:
        log("warn", "probe_model_missing",
            note="PROBE_MODEL is empty and /v1/models returned no oc/* model; "
                 "probe skipped")
        hopped = False
        hop_ok: bool | None = None
        if trigger in ("logs", "smoke"):
            # A limit is still actionable without a probe model: reroll
            # now, verify on the next cycle when the catalog is readable.
            pre = _reroll_for_user_wall(
                cfg, state, now, source="smoke" if trigger == "smoke" else "user",
                enforce_gap=trigger != "smoke")
            if pre is not None:
                hop_ok = pre[0]
                hopped = True
        return {"classification": "unknown", "http_status": 0, "model_used": "",
                "used_stream": False, "hopped": hopped, "hop_ok": hop_ok,
                "next_delay_s": (cfg.reprobe_after_hop_s if hopped
                                 else cfg.probe_interval_s),
                "last_working_model": last_working_model}
    # Probe budget: only idle periodic cycles count; log/smoke-triggered
    # cycles (a real user wall or an already-spent startup smoke) are never
    # blocked by the budget.
    budget_ok, budget_reason = probe_budget_ok(cfg, state, now, kind=trigger)
    if not budget_ok:
        log("warn", "probe_budget_exhausted", note=budget_reason,
            probes_today=state.probes_today)
        save_state(cfg.state_file, state)
        return {"classification": "unknown", "http_status": 0, "model_used": "",
                "used_stream": False, "hopped": False, "hop_ok": None,
                "next_delay_s": int(max(60, next_free_reset(now) - now)),
                "last_working_model": last_working_model,
                "budget_exhausted": True}
    if trigger == "periodic":
        state.probes_today += 1
    # Reset the latch at cycle start too (decide_hop repeats it): an
    # expired pause clears the counters and allows a trial hop.
    if state.pause_until and now >= state.pause_until:
        state.failed_hops = 0
        state.spent_streak = 0
        state.pause_until = 0.0
    hopped = False
    hop_ok: bool | None = None
    hunt_hops = 0
    user_wall_hopped = False
    classification, status, snippet, retry_after = "unknown", 0, "", 0
    model_used, used_stream, back_at = "", False, 0.0
    next_delay = cfg.probe_interval_s
    rate_retried = False
    # A user error is the one signal that this egress is not serving the
    # user right now. openhop rerolls first and verifies with its own chat
    # afterwards; probing an egress that already failed the user's request
    # only delays the reroll. The autosetup smoke is the same signal one
    # step earlier: the egress was already spent before the guard started.
    if trigger in ("logs", "smoke"):
        pre = _reroll_for_user_wall(
            cfg, state, now, source="smoke" if trigger == "smoke" else "user",
            enforce_gap=trigger != "smoke")
        if pre is not None:
            ok, _result = pre
            hopped = True
            hop_ok = ok
            hunt_hops = 1
            user_wall_hopped = bool(ok)
            if ok:
                if real_clock:
                    time.sleep(cfg.hunt_settle_s)
                    now = time.time()
                else:
                    now += cfg.hunt_settle_s
    while True:
        (classification, status, snippet, retry_after,
         model_used, used_stream, back_at) = probe_with_fallback(
            cfg, candidates, session_seq=state.probe_session_seq)
        if classification == "upstream" and status == 0 and not snippet.strip():
            # No HTTP response at all. 9Router's impersonating client can
            # stall on a half-dead tunnel while the egress still answers the
            # pool test; that egress is useless to the user. A reachable
            # 9Router that never answered is a hung egress, not a generic
            # upstream error, and a hop is the only recovery.
            if check_health(cfg):
                classification = "hang"
        if classification == "quota":
            classification = "limit"
        if classification == "hang" and model_used:
            # The probe timed out locally, but 9Router keeps the upstream
            # request alive until its own 120 s timeout and only then
            # writes an error row. Remember the model and window so that
            # row is not mistaken for a new user wall after the hop.
            state.probe_late_error_until = (
                now + max(0, ROUTER_UPSTREAM_TIMEOUT_S - cfg.probe_timeout_s)
                + 15)
            state.probe_late_error_model = model_used
        if classification in ("ok", "limit") and model_used:
            last_working_model = model_used
        if classification == "ok":
            state.spent_streak = 0
            state.failed_hops = 0
            state.pause_until = 0.0
            state.ok_streak += 1
            save_state(cfg.state_file, state)
            # Adaptive interval: a healthy streak probes less often
            # (saves bucket quota).
            next_delay = max(adaptive_probe_interval(cfg, state.ok_streak),
                             retry_after)
            # Successful probes are logged too: without this, a healthy
            # guard is indistinguishable from a hung one in the logs.
            log("info", "probe_ok", http_status=status, model=model_used,
                stream=used_stream, ok_streak=state.ok_streak,
                next_delay_s=int(next_delay), trigger=trigger,
                user_model=state.last_user_error_model or None)
            # A user error triggered this cycle. If the reroll ran, this
            # probe verified the new egress; if it was debounced, this is
            # the egress the user is already on. Either way the next step
            # is on the client side (retry / new chat), not another hop.
            if trigger == "logs":
                if user_wall_hopped:
                    note = ("the user request failed and the guard "
                            "rerolled; this new egress answered the probe. "
                            "Retry the request. If this chat stays limited, "
                            "start a new chat or switch free model.")
                else:
                    note = ("the user request failed but the reroll was "
                            "debounced; this egress answered the probe. "
                            "Retry, or start a new chat if the same chat "
                            "stays limited.")
                log("warn", "user_wall_egress_ok",
                    rerolled=user_wall_hopped,
                    user_model=state.last_user_error_model or None,
                    probe_model=model_used, note=note)
            elif trigger == "smoke":
                log("warn", "startup_smoke_egress_ok",
                    rerolled=user_wall_hopped,
                    probe_model=model_used,
                    note=("the autosetup smoke hit the free limit and the "
                          "guard rerolled; this egress answered the probe. "
                          "Retry the request."))
            break
        state.ok_streak = 0
        # Rate class (generic RPM): wait 30-60s and probe again ONCE in
        # this cycle; hop only if the rate persists or turns into quota.
        # Hopping for RPM burns identities.
        if classification == "rate" and not rate_retried:
            rate_retried = True
            wait_s = retry_after if 30 <= retry_after <= 60 else 45
            if back_at and 0 < back_at - now <= cfg.wait_for_back_s:
                wait_s = int(back_at - now) + 5
            log("info", "rate_wait_reprobe", wait_s=wait_s,
                note="generic per-minute rate: wait and probe once more; "
                     "hop only if it persists or becomes quota")
            if real_clock:
                time.sleep(wait_s)
                now = time.time()
            else:
                now += wait_s
            continue
        if classification == "rate":
            # Rate persisted after the wait: treat it as quota.
            log("warn", "rate_persisted",
                note="rate persisted after wait+reprobe; "
                     "treated as a limit (hop allowed)")
            classification = "limit"
        if classification in ("limit", "blocked", "hang"):
            canon_now = state.current_canon or state.streak_canon
            # Session-bound limit: the same reset time reappeared after a
            # hop. The egress changed but the probe chat did not, so the
            # chat itself is limited; rotate the session hint and probe
            # again on this egress instead of burning more IPs.
            if classification == "limit" and session_bound_limit(
                    state, back_at, canon_now):
                state.probe_session_seq += 1
                state.last_limit_back_at = 0.0
                state.last_limit_canon = ""
                log("warn", "probe_session_bound",
                    note="same reset time on a new egress: probe chat is "
                         "limited; rotating probe session and re-probing "
                         "without a hop",
                    back_at=back_at or None,
                    probe_session_seq=state.probe_session_seq)
                save_state(cfg.state_file, state)
                continue
            # Remember this reset time per egress for the check above.
            # The same back_at on the SAME egress is just the daily reset.
            state.last_limit_back_at = back_at or 0.0
            state.last_limit_canon = canon_now
            # Dedup the streak per egress: it only grows when a
            # successful hop happened since the last limit/hang verdict,
            # or the egress canon changed. Repeated verdicts on the same
            # egress without a hop do not grow it.
            if state.spent_streak <= 0:
                state.spent_streak = 1
            elif state.hop_since_limit or (
                    canon_now and state.streak_canon
                    and canon_now != state.streak_canon):
                state.spent_streak += 1
            state.hop_since_limit = False
            state.last_limit_at = now
            if canon_now:
                state.streak_canon = canon_now
        log("info", "probe", classification=classification, http_status=status,
            retry_after_s=retry_after, back_at=back_at or None,
            spent_streak=state.spent_streak, model=model_used, stream=used_stream,
            candidates=candidates, hunt_hops=hunt_hops)
        next_delay = max(cfg.probe_interval_s, retry_after)
        if classification not in ("limit", "proxy", "blocked", "hang"):
            break
        # Wait-for-back: an egress whose quota returns shortly is waited
        # for and re-probed, not abandoned.
        if classification == "limit" and back_at and 0 < back_at - now <= cfg.wait_for_back_s:
            next_delay = int(back_at - now) + 5
            log("info", "wait_for_back", wait_s=next_delay,
                note="egress quota returns soon; wait and probe again without hopping")
            save_state(cfg.state_file, state)
            break
        if classification in ("limit", "hang") and state.spent_streak >= cfg.max_failed_hops:
            state.pause_until = now + cfg.backoff_s
            log("error", "spent_pause",
                note=f"{state.spent_streak} spent/hung egresses in a row; pausing {cfg.backoff_s}s "
                     "before the next hunt")
        allowed, reason = decide_hop(classification, state, cfg, now)
        if not allowed:
            log("warn", "hop_skipped", reason=reason, body=snippet[:200])
            # Schedule the next probe for when a hop is allowed again,
            # not after the full interval. A failed hop owns a longer
            # backoff; do not re-probe every hunt_gap through it.
            hunting = bool(state.last_ok_hop_at) and (
                now - state.last_ok_hop_at) <= cfg.rewall_s
            backoff_left = (cfg.backoff_s - (now - state.last_failure_at)
                            if state.last_failure_at else 0)
            if backoff_left > 0 and not hunting:
                next_delay = max(1, int(backoff_left))
            else:
                waits = [cfg.hunt_gap_s]
                if state.pause_until and now < state.pause_until:
                    waits.append(int(state.pause_until - now))
                if state.last_hop_at:
                    waits.append(int(cfg.cooldown_s - (now - state.last_hop_at)))
                next_delay = max(1, min(w for w in waits if w > 0) if any(w > 0 for w in waits) else cfg.hunt_gap_s)
            save_state(cfg.state_file, state)
            break
        log("warn", "limit_detected", body=snippet[:200])
        ok, result = request_hop(cfg, {
            "reason": "limit" if classification in ("limit", "blocked") else classification,
            "back_at": back_at or 0,
            "spent_streak": state.spent_streak})
        hopped = True
        hop_ok = ok
        hunt_hops += 1
        old_prefix = prefix64(str(result.get("old_ip", "")))
        record_hop_result(state, ok, now, old_prefix,
                          back_at=back_at or None)
        # Backfill the egress canon for the first limit when the guard
        # started without a known egress: the hop result names the old IP.
        if (ok and old_prefix and state.last_limit_back_at
                and not state.last_limit_canon):
            state.last_limit_canon = old_prefix
        if ok and result.get("new_ip"):
            state.current_canon = prefix64(str(result["new_ip"]))
        save_state(cfg.state_file, state)
        log("info" if ok else "error", "hop_result", ok=ok,
            provider=result.get("provider"), old_ip=result.get("old_ip"),
            new_ip=result.get("new_ip"), failed_hops=state.failed_hops,
            hunt_hops=hunt_hops)
        if not ok:
            if state.failed_hops >= cfg.max_failed_hops:
                log("error", "hop_gave_up",
                    note="failed-hop cap reached; guard stops hopping, probing continues")
            next_delay = cfg.backoff_s
            break
        rate_retried = False
        if hunt_hops >= cfg.max_hunt_hops:
            next_delay = cfg.reprobe_after_hop_s
            break
        # Hunt within the same cycle: probe the new egress right after it
        # settles instead of waiting for the next cycle.
        if real_clock:
            time.sleep(cfg.hunt_settle_s)
            now = time.time()
        else:
            now += cfg.hunt_settle_s + cfg.hunt_gap_s
    if classification == "auth":
        log("error", "probe_auth_failed",
            note="check NINE_ROUTER_API_KEY / REQUIRE_API_KEY; no hop performed")
    elif classification == "gate":
        log("error", "probe_gate_rejected",
            note="FreeTierError/OpenCode gate rejected the request shape; "
                 "IP rotation cannot fix this - check the 9Router/executor version",
            body=snippet[:200])
    elif classification == "hang":
        log("warn", "probe_hang", http_status=status,
            note="the probe got no HTTP response from a reachable 9Router; "
                 "the egress tunnel is hung. The next allowed hop rerolls it. "
                 "If this repeats while the trace URL stays healthy, "
                 "set MASQUE_HTTP2=1.")
    elif classification == "upstream":
        log("warn", "probe_upstream_error", http_status=status)
    elif classification == "unavailable":
        log("error", "probe_models_unavailable",
            note="all free model candidates returned unavailable; "
                 "no hop performed - check the OpenCode Free lineup "
                 "in the 9Router dashboard", body=snippet[:200])
    return {"classification": classification, "http_status": status,
            "model_used": model_used, "used_stream": used_stream,
            "hopped": hopped, "hop_ok": hop_ok, "next_delay_s": int(next_delay),
            "last_working_model": last_working_model, "back_at": back_at,
            "spent_streak": state.spent_streak,
            "hunt_hops": hunt_hops}

def touch_heartbeat(cfg: Config) -> None:
    """Write the heartbeat file for the Docker HEALTHCHECK."""
    try:
        path = os.path.join(os.path.dirname(cfg.state_file) or ".", "heartbeat")
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(str(int(time.time())))
    except Exception:
        pass


def read_startup_smoke(cfg: Config, state: HopState,
                       now: float | None = None) -> dict | None:
    """Return autosetup state when its smoke says the egress is spent.

    Autosetup writes smoke_verdict=limit just before the supervisor starts
    the guard. 9Router's request-details observability may not have flushed
    that request yet, so the guard treats the file as a first-class signal:
    reroll before the first probe, even when the daily probe budget is
    exhausted. A hop after the state write supersedes it.
    """
    path = cfg.autosetup_state_file
    if not path:
        return None
    now = time.time() if now is None else now
    try:
        with open(path, encoding="utf-8") as f:
            st = json.load(f)
    except Exception:
        return None
    if str(st.get("status") or "") != "ready":
        return None
    if str(st.get("smoke_verdict") or "") != "limit":
        return None
    try:
        updated = float(st.get("updated_at") or 0)
    except (TypeError, ValueError):
        return None
    if not updated or now - updated > cfg.startup_smoke_max_age_s:
        return None
    if state.last_hop_at and state.last_hop_at >= updated:
        return None
    return st


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------


def run(cfg: Config) -> int:
    state = load_state(cfg.state_file)
    log("info", "guard_start", router=cfg.router_base,
        model=cfg.probe_model or "auto (/v1/models + fallback)",
        probe_enabled=cfg.probe_enabled, probe_interval_s=cfg.probe_interval_s)
    if not cfg.router_api_key:
        log("warn", "no_router_api_key",
            note="NINE_ROUTER_API_KEY is empty; probes will fail auth if 9Router REQUIRE_API_KEY=true")
    if not cfg.hop_token:
        log("warn", "no_hop_token", note="HOP_TOKEN is empty; the egress control endpoint must reject requests without a token")

    last_health_ok: bool | None = None
    last_working_model = ""  # last model that returned ok/limit
    next_probe = 0.0
    next_watchdog = 0.0
    next_logs_poll = 0.0
    startup_trigger = ""
    smoke = read_startup_smoke(cfg, state)
    if smoke is not None:
        startup_trigger = "smoke"
        log("warn", "startup_smoke_limit",
            pool=smoke.get("pool_id") or None,
            smoke_verdict=smoke.get("smoke_verdict"),
            note="autosetup's smoke already hit the free limit; rerolling "
                 "before the first probe (budget-exempt)")
    admin = RouterAdmin(cfg) if (cfg.watchdog_enabled or cfg.logs_poll_enabled) else None
    if cfg.watchdog_enabled and not cfg.router_password:
        log("error", "watchdog_no_password",
            note="ROUTER_PASSWORD is empty; the pool watchdog cannot log in "
                 "to the dashboard. A deactivated pool will leak directly "
                 "undetected. Set ROUTER_PASSWORD in the guard environment.")

    while True:
        now = time.time()
        touch_heartbeat(cfg)

        healthy = check_health(cfg)
        if healthy != last_health_ok:
            log("info" if healthy else "error", "router_health", ok=healthy)
            last_health_ok = healthy
        if not healthy:
            time.sleep(cfg.health_interval_s)
            continue

        if cfg.watchdog_enabled and now >= next_watchdog:
            watchdog_cycle(cfg, state, admin=admin, now=now)
            next_watchdog = time.time() + cfg.watchdog_interval_s

        probe_now = cfg.probe_enabled and now >= next_probe
        probe_trigger = "periodic"
        if startup_trigger:
            probe_now = cfg.probe_enabled
            probe_trigger = startup_trigger
        if cfg.logs_poll_enabled and cfg.router_password and now >= next_logs_poll:
            if logs_poll_cycle(cfg, state, admin=admin, now=now):
                probe_now = cfg.probe_enabled
                # The startup smoke is the same wall one step earlier;
                # keep its label and debounce exemption.
                if probe_trigger != "smoke":
                    probe_trigger = "logs"
            next_logs_poll = time.time() + cfg.logs_poll_interval_s

        if probe_now:
            # No `now` here: let probe_cycle use the real clock so rate
            # waits and post-hop settle actually sleep in production.
            result = probe_cycle(cfg, state, last_working_model,
                                 trigger=probe_trigger,
                                 user_model=state.last_user_error_model)
            startup_trigger = ""
            last_working_model = result["last_working_model"]
            state.last_probe_end_at = time.time()
            save_state(cfg.state_file, state)
            next_probe = time.time() + result["next_delay_s"]

        # Sleep until the nearest scheduled check, not a fixed 30 s. The
        # request-details poll is the fast path for a user hitting the wall;
        # a 30 s sleep would silently halve its configured 20 s cadence.
        sleep_for = max(1, min(cfg.health_interval_s, 30))
        if cfg.logs_poll_enabled and cfg.router_password:
            sleep_for = min(sleep_for, max(1, cfg.logs_poll_interval_s))
        if cfg.probe_enabled:
            sleep_for = min(sleep_for, max(1, cfg.probe_interval_s))
        time.sleep(sleep_for)


def main() -> int:
    cfg = Config.from_env()
    try:
        return run(cfg)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
