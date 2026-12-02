#!/usr/bin/env python3
"""WARP MASQUE egress for ocproxyhop.

Only one path is supported: Cloudflare WARP through `usque` (MASQUE
Connect-IP). It exposes a local SOCKS5 endpoint that the front proxy
forwards 9Router's OpenCode traffic to.

Why one path: OpenCode's free tier is limited per egress IP (IPv6 /64).
The reliable fix is rotating the WARP identity, not stacking fallback
providers. Tor/custom/WireGuard/multi-instance made the old code hard to
reason about and hid failures.

State lives in $WARP_STATE_DIR (default /var/lib/ocproxyhop/warp):
  upstreams.json     read by the Go front proxy
  egress-state.json  active provider, health, burnt /64 blocks, epoch
  masque/config.json usque registration (never print its contents)
  masque/usque.pid   running usque process

Fail-closed: if usque is not healthy, the front proxy returns an error.
There is no direct egress path.
"""

from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time

# ---------------------------------------------------------------------------
# Paths and environment
# ---------------------------------------------------------------------------


def _default_state_dir() -> str:
    base = os.environ.get("OC_PROXYHOP_STATE_DIR", "").strip()
    return os.path.join(base, "warp") if base else "/var/lib/ocproxyhop/warp"


STATE_DIR = os.environ.get("WARP_STATE_DIR") or _default_state_dir()
UPSTREAMS_FILE = os.environ.get(
    "UPSTREAMS_FILE", os.path.join(STATE_DIR, "upstreams.json"))
EGRESS_STATE_FILE = os.environ.get(
    "EGRESS_STATE_FILE", os.path.join(STATE_DIR, "egress-state.json"))

MASQUE_DIR = os.path.join(STATE_DIR, "masque")
MASQUE_CONFIG = os.path.join(MASQUE_DIR, "config.json")
MASQUE_PID_FILE = os.path.join(MASQUE_DIR, "usque.pid")
MASQUE_LOG = os.path.join(MASQUE_DIR, "usque.log")
HOP_LOCK = os.path.join(STATE_DIR, "masque.lock")

USQUE_BIN = os.environ.get("USQUE_BIN", "usque")
CURL_BIN = os.environ.get("CURL_BIN", "curl")
MASQUE_SOCKS_PORT = int(os.environ.get("MASQUE_SOCKS_PORT", "40000"))
TRACE_URL = os.environ.get(
    "TRACE_URL", "https://cloudflare.com/cdn-cgi/trace")
# The origin the proxy exists for. Used to reject a hop whose tunnel works
# for Cloudflare but cannot carry the user's actual request.
TARGET_URL = os.environ.get("TARGET_URL", "https://opencode.ai/")
RESET_HOUR_UTC = 1
RESET_MINUTE_UTC = 5


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "")
    if not raw:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_json(path: str, data: dict) -> None:
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def canon_egress(ip: str) -> str:
    """Quota bucket key: IPv4 as-is, IPv6 as its /64 network."""
    clean = (ip or "").strip().strip("[]").split("%", 1)[0]
    if not clean:
        return ""
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return clean if ":" not in clean else ":".join(clean.split(":")[:4])
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.version == 4:
        return str(addr)
    return str(ipaddress.IPv6Network(f"{addr}/64", strict=False).network_address)


def prefix64(ip: str) -> str:
    return canon_egress(ip)


def next_free_reset(now: float | None = None) -> float:
    """Next ~01:05 UTC. OpenCode's per-IP counters reset between 00:00 and 01:00 UTC."""
    now = time.time() if now is None else now
    tm = time.gmtime(now)
    today = time.struct_time((tm.tm_year, tm.tm_mon, tm.tm_mday,
                              RESET_HOUR_UTC, RESET_MINUTE_UTC, 0,
                              tm.tm_wday, tm.tm_yday, tm.tm_isdst))
    import calendar
    ts = calendar.timegm(today)
    return ts if ts > now else ts + 86400


def _sane_until(value: float, now: float) -> float:
    """Keep expiry in a believable window: not already expired, at most 26h out."""
    if not value or value <= now - 60 or value > now + 26 * 3600:
        return next_free_reset(now)
    return value


def prune_burnt(state: dict, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    burnt = {
        str(k): float(v)
        for k, v in (state.get("burnt") or {}).items()
        if str(k) and float(v or 0) > now
    }
    state["burnt"] = dict(sorted(burnt.items(), key=lambda kv: kv[1])[-400:])
    return state


def mark_burnt(state: dict, ip: str, until: float | None = None,
               now: float | None = None) -> str:
    """Record a spent quota bucket; returns the canonical key ('' if none)."""
    now = time.time() if now is None else now
    key = canon_egress(ip)
    if not key:
        return ""
    state.setdefault("burnt", {})[key] = _sane_until(
        float(until or 0), now)
    prune_burnt(state, now)
    return key


def is_burnt(state: dict, ip: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    key = canon_egress(ip)
    if not key:
        return False
    return float((state.get("burnt") or {}).get(key, 0) or 0) > now


def bump_epoch(state: dict) -> int:
    state["epoch"] = int(state.get("epoch", 0) or 0) + 1
    return state["epoch"]


def load_state(path: str | None = None, now: float | None = None) -> dict:
    state = _read_json(path or EGRESS_STATE_FILE)
    state.setdefault("active_provider", "masque")
    state.setdefault("health", "degraded")
    state.setdefault("burnt", {})
    state.setdefault("epoch", 0)
    state.setdefault("provider_canon", {})
    state.setdefault("repair_failures", 0)
    state.setdefault("last_repair_at", 0.0)
    state.setdefault("last_ip", "")
    state.setdefault("last_error", "")
    prune_burnt(state, now)
    return state


def save_state(state: dict, path: str | None = None,
               now: float | None = None) -> None:
    prune_burnt(state, now)
    _write_json(path or EGRESS_STATE_FILE, state)


class _Busy(Exception):
    """Another repair/hop is already running."""


class _Lock:
    """mkdir-based lock with a stale-owner timeout."""

    def __init__(self, path: str, stale_s: int = 1800):
        self.path = path
        self.stale_s = stale_s
        self.held = False

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        try:
            os.mkdir(self.path)
            self.held = True
            with open(os.path.join(self.path, "owner"), "w", encoding="utf-8") as f:
                f.write(str(int(time.time())))
            return self
        except FileExistsError:
            try:
                age = time.time() - os.path.getmtime(
                    os.path.join(self.path, "owner"))
            except OSError:
                age = self.stale_s + 1
            if age > self.stale_s:
                try:
                    for name in os.listdir(self.path):
                        os.unlink(os.path.join(self.path, name))
                    os.rmdir(self.path)
                    os.mkdir(self.path)
                    self.held = True
                    return self
                except OSError:
                    pass
            raise _Busy(f"another repair/hop is running ({self.path})")

    def __exit__(self, *_exc):
        if self.held:
            try:
                os.unlink(os.path.join(self.path, "owner"))
            except OSError:
                pass
            try:
                os.rmdir(self.path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# usque process
# ---------------------------------------------------------------------------


class Upstream:
    def __init__(self, kind: str, host: str, port: int, user: str = "",
                 password: str = "", label: str = ""):
        self.kind = kind
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.label = label

    def to_dict(self) -> dict:
        return {"kind": self.kind, "host": self.host, "port": self.port,
                "user": self.user, "password": self.password,
                "label": self.label}

    @classmethod
    def from_dict(cls, data: dict) -> "Upstream":
        return cls(str(data.get("kind", "socks5")),
                   str(data.get("host", "")), int(data.get("port", 0)),
                   str(data.get("user", "")), str(data.get("password", "")),
                   str(data.get("label", "")))


def masque_config_64(config_path: str | None = None) -> str:
    """Canonical /64 of the usque device address, or '' if unreadable."""
    doc = _read_json(config_path or MASQUE_CONFIG)
    return canon_egress(str(doc.get("ipv6", "")))


def masque_upstream_proxy() -> str:
    return os.environ.get("MASQUE_UPSTREAM_PROXY", "").strip()


def masque_env() -> dict:
    env = dict(os.environ)
    if masque_upstream_proxy():
        shim_port = os.environ.get("MASQUE_SHIM_PORT", "18081")
        proxy = f"http://127.0.0.1:{shim_port}"
        env.update({"HTTPS_PROXY": proxy, "https_proxy": proxy,
                    "HTTP_PROXY": proxy, "http_proxy": proxy})
    else:
        for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
                    "http_proxy", "ALL_PROXY", "all_proxy"):
            env.pop(key, None)
    return env


def masque_args() -> list[str]:
    args = [USQUE_BIN, "-c", MASQUE_CONFIG, "socks",
            "-b", "127.0.0.1", "-p", str(MASQUE_SOCKS_PORT)]
    if (_env_bool("MASQUE_HTTP2") or masque_upstream_proxy()):
        args.append("--http2")
    if _env_bool("MASQUE_INSECURE"):
        args.append("--insecure")
    return args


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def masque_pid() -> int:
    try:
        with open(MASQUE_PID_FILE, encoding="utf-8") as f:
            return int(f.read().strip() or 0)
    except (OSError, ValueError):
        return 0


def masque_running() -> bool:
    return _pid_alive(masque_pid())


def stop_masque() -> None:
    pid = masque_pid()
    if not pid:
        return
    for sig in (15, 9):
        try:
            os.kill(pid, sig)
        except OSError:
            return
        for _ in range(20):
            if not _pid_alive(pid):
                try:
                    os.unlink(MASQUE_PID_FILE)
                except OSError:
                    pass
                return
            time.sleep(0.1)


def start_masque() -> bool:
    if masque_running():
        return True
    os.makedirs(MASQUE_DIR, exist_ok=True)
    try:
        log = open(MASQUE_LOG, "ab")
        proc = subprocess.Popen(masque_args(), stdout=log, stderr=log,
                                start_new_session=True, env=masque_env())
        with open(MASQUE_PID_FILE, "w", encoding="utf-8") as f:
            f.write(str(proc.pid))
        return True
    except Exception as exc:
        _write_json(os.path.join(MASQUE_DIR, "last-error.json"),
                    {"error": str(exc)[:300], "ts": int(time.time())})
        return False


def register_masque(config_path: str) -> bool:
    os.makedirs(os.path.dirname(config_path) or ".", exist_ok=True)
    # usque's register subcommand prompts interactively when the target config
    # already exists ("overwrite? y/n"). A retry would then fail (or hang on a
    # TTY) instead of registering. Every registration writes a complete new
    # config, so start from a clean target.
    try:
        os.unlink(config_path)
    except OSError:
        pass
    try:
        proc = subprocess.run(
            [USQUE_BIN, "-c", config_path, "register", "-a",
             "-n", "ocproxyhop-masque"],
            capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            _write_json(os.path.join(MASQUE_DIR, "last-register.json"),
                        {"error": (proc.stderr or proc.stdout)[-500:],
                         "ts": int(time.time())})
            return False
        return bool(masque_config_64(config_path))
    except Exception as exc:
        _write_json(os.path.join(MASQUE_DIR, "last-register.json"),
                    {"error": str(exc)[:500], "ts": int(time.time())})
        return False


# ---------------------------------------------------------------------------
# Egress verification
# ---------------------------------------------------------------------------


def verify_target_curl(port: int | None = None,
                       timeout_s: int = 12) -> dict:
    """Check the actual OpenCode origin through a SOCKS egress.

    The trace URL proves WARP is up; it does not prove this egress can reach
    the target the user needs. Any HTTP response counts, including 403/429:
    those still prove the tunnel reached opencode.ai. A CONNECT or TLS
    failure does not.
    """
    port = MASQUE_SOCKS_PORT if port is None else port
    try:
        proc = subprocess.run(
            [CURL_BIN, "-sS", "--socks5-hostname",
             f"127.0.0.1:{port}", "--max-time", str(timeout_s),
             "-o", os.devnull, "-I", TARGET_URL],
            capture_output=True, text=True, timeout=timeout_s + 3)
        if proc.returncode != 0:
            return {"ok": False,
                    "error": (proc.stderr or "").strip()[:200]}
        return {"ok": True, "error": ""}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}


def verify_egress_curl(port: int | None = None,
                       timeout_s: int = 10) -> dict:
    port = MASQUE_SOCKS_PORT if port is None else port
    try:
        proc = subprocess.run(
            [CURL_BIN, "-fsS", "--socks5-hostname",
             f"127.0.0.1:{port}", "--max-time", str(timeout_s), TRACE_URL],
            capture_output=True, text=True, timeout=timeout_s + 3)
        if proc.returncode != 0:
            return {"ok": False, "warp": "", "ip": "",
                    "error": (proc.stderr or "").strip()[:200]}
        fields = {}
        for line in proc.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key] = value
        ip = fields.get("ip", "")
        warp = fields.get("warp", "")
        return {"ok": bool(ip) and warp in ("on", "plus"),
                "warp": warp, "ip": ip, "error": "" if ip else "no ip"}
    except Exception as exc:
        return {"ok": False, "warp": "", "ip": "", "error": str(exc)[:200]}


def status(now: float | None = None) -> dict:
    """Live probe for /status.

    Read-only: it never writes egress-state.json. Persisting a probe result
    here raced with a concurrent hop/repair and could roll the epoch or health
    back to a pre-hop snapshot. The reconciler owns state writes.
    """
    now = time.time() if now is None else now
    state = load_state(now=now)
    egress = verify_egress_curl() if masque_running() else {
        "ok": False, "warp": "", "ip": "", "error": "usque not running"}
    health = "healthy" if egress.get("ok") else "degraded"
    return {"ok": bool(egress.get("ok")), "active_provider": "masque",
            "health": health, "egress": egress,
            "burnt": state.get("burnt", {}), "epoch": state.get("epoch", 0)}


def recheck_health(now: float | None = None) -> dict:
    return status(now=now)


def write_upstreams(port: int | None = None) -> dict:
    port = MASQUE_SOCKS_PORT if port is None else port
    doc = {
        "mode": "masque",
        "advertise_host": "127.0.0.1",
        "providers": {
            "masque": {"upstreams": [
                Upstream("socks5", "127.0.0.1", port,
                         label="masque-1").to_dict()
            ] if port else []},
        },
    }
    _write_json(UPSTREAMS_FILE, doc)
    return {"ok": True, "masque_port": port}


def init_state(health: str = "degraded",
               now: float | None = None) -> dict:
    state = load_state(now=now)
    state["active_provider"] = "masque"
    state["health"] = health
    save_state(state, now=now)
    return {"ok": True, "active_provider": "masque", "health": health}


# ---------------------------------------------------------------------------
# Repair / hop
# ---------------------------------------------------------------------------


def _start_and_wait(timeout_s: int = 30) -> dict:
    if not start_masque():
        return {"ok": False, "warp": "", "ip": "", "error": "start usque failed"}
    deadline = time.time() + timeout_s
    last = {"ok": False, "warp": "", "ip": "", "error": "not ready"}
    while time.time() < deadline:
        last = verify_egress_curl()
        if last.get("ok"):
            return last
        if not masque_running():
            return {"ok": False, "warp": "", "ip": "",
                    "error": "usque exited during startup"}
        time.sleep(2)
    return last


def ensure(force: bool = False, now: float | None = None) -> dict:
    """Keep usque alive and healthy; register a new identity after repeated failures."""
    now = time.time() if now is None else now
    state = load_state(now=now)
    try:
        with _Lock(HOP_LOCK):
            current = status(now=now)["egress"] if masque_running() else {
                "ok": False, "warp": "", "ip": "", "error": "usque not running"}
            if current.get("ok") and not force:
                old = str(state.get("last_ip", ""))
                new = str(current.get("ip", ""))
                if old and new and canon_egress(old) != canon_egress(new):
                    bump_epoch(state)
                state["health"] = "healthy"
                state["last_ip"] = new
                state["repair_failures"] = 0
                state["last_error"] = ""
                state["provider_canon"]["masque"] = canon_egress(new)
                save_state(state, now=now)
                return {"ok": True, "action": "none", "egress": current}

            failures = int(state.get("repair_failures", 0) or 0) + 1
            state["repair_failures"] = failures
            state["last_repair_at"] = now
            # The front proxy holds new CONNECTs while health is degraded.
            # Publish the outage before usque is stopped so a repair is not
            # mistaken for a dead egress.
            state["health"] = "degraded"
            save_state(state, now=now)

            # Step 1: same identity, fresh process.
            stop_masque()
            after = _start_and_wait(25)
            if after.get("ok"):
                old = str(state.get("last_ip", ""))
                new = str(after.get("ip", ""))
                if old and new and canon_egress(old) != canon_egress(new):
                    bump_epoch(state)
                state.update({"health": "healthy", "last_ip": new,
                              "repair_failures": 0, "last_error": "",
                              "active_provider": "masque"})
                state["provider_canon"]["masque"] = canon_egress(new)
                save_state(state, now=now)
                return {"ok": True, "action": "restart", "egress": after}

            # Step 2: the tunnel or its registration is dead. New identity.
            # A missing config (first boot) cannot be fixed by a restart, so
            # register immediately instead of waiting for a second failure.
            if failures >= 2 or force or not os.path.isfile(MASQUE_CONFIG):
                staging = MASQUE_CONFIG + ".new"
                old_64 = masque_config_64()
                registered = False
                for attempt in range(1, 5):
                    if not register_masque(staging):
                        continue
                    new_64 = masque_config_64(staging)
                    if new_64 and old_64 and new_64 == old_64 and attempt < 4:
                        continue
                    try:
                        os.replace(staging, MASQUE_CONFIG)
                    except OSError:
                        continue
                    registered = True
                    break
                if registered:
                    stop_masque()
                    after = _start_and_wait(35)
                    if after.get("ok"):
                        new = str(after.get("ip", ""))
                        bump_epoch(state)
                        state.update({"health": "healthy", "last_ip": new,
                                      "repair_failures": 0, "last_error": "",
                                      "active_provider": "masque"})
                        state["provider_canon"]["masque"] = canon_egress(new)
                        save_state(state, now=now)
                        return {"ok": True, "action": "register",
                                "egress": after}

            state["health"] = "degraded"
            state["last_error"] = str(after.get("error", ""))[:300]
            save_state(state, now=now)
            return {"ok": False, "action": "failed", "egress": after,
                    "repair_failures": failures}
    except _Busy as exc:
        # Another repair/hop owns the state file. Do not write a stale copy
        # here; the owner is about to publish the result.
        return {"ok": False, "action": "busy", "error": str(exc)}


def masque_hop(state: dict | None = None, back_at: float = 0.0,
               max_register_tries: int = 4,
               now: float | None = None) -> dict:
    """Register a new WARP identity, restart usque, verify a fresh non-burnt /64."""
    now = time.time() if now is None else now
    state = state if state is not None else load_state(now=now)
    try:
        lock = _Lock(HOP_LOCK)
        lock.__enter__()
    except _Busy as exc:
        return {"ok": False, "provider": "masque", "error": str(exc)}
    try:
        old_64 = masque_config_64()
        before = verify_egress_curl(timeout_s=8) if masque_running() else {}
        old_ip = str(before.get("ip", ""))
        old_canon = canon_egress(old_ip)
        backup = MASQUE_CONFIG + ".bak"
        staging = MASQUE_CONFIG + ".new"
        had_config = os.path.isfile(MASQUE_CONFIG)
        if had_config:
            try:
                with open(MASQUE_CONFIG, "rb") as src, \
                        open(backup, "wb") as dst:
                    dst.write(src.read())
            except OSError as exc:
                return {"ok": False, "provider": "masque",
                        "old_ip": old_ip, "new_ip": "",
                        "error": f"config backup failed: {exc}"}

        def rollback(error: str) -> dict:
            if had_config and os.path.isfile(backup):
                try:
                    os.replace(backup, MASQUE_CONFIG)
                except OSError:
                    pass
                # The old tunnel is about to be restarted; publish the
                # outage first so new CONNECTs are held instead of failing.
                state["health"] = "degraded"
                save_state(state, now=now)
                stop_masque()
                after = _start_and_wait(20)
                if after.get("ok"):
                    state["health"] = "healthy"
                    state["last_ip"] = str(after.get("ip", ""))
                    state["last_error"] = error[:300]
                    state["provider_canon"]["masque"] = canon_egress(
                        str(after.get("ip", "")))
                else:
                    state["health"] = "degraded"
                    state["last_error"] = error[:300]
                save_state(state)
            else:
                state["health"] = "degraded"
                state["last_error"] = error[:300]
                save_state(state)
            return {"ok": False, "provider": "masque", "old_ip": old_ip,
                    "new_ip": "", "error": error}

        last_error = ""
        for attempt in range(1, max_register_tries + 1):
            if not register_masque(staging):
                last_error = "new MASQUE registration failed"
                continue
            new_64 = masque_config_64(staging)
            if new_64 and old_64 and new_64 == old_64 and attempt < max_register_tries:
                last_error = f"same device /64 ({new_64}); registering again"
                continue
            try:
                os.replace(staging, MASQUE_CONFIG)
            except OSError as exc:
                return rollback(f"installing the new config failed: {exc}")
            # The old usque is about to be stopped; tell the front proxy to
            # hold new CONNECTs until the new identity is verified.
            state["health"] = "degraded"
            save_state(state, now=now)
            stop_masque()
            after = _start_and_wait(35)
            new_ip = str(after.get("ip", ""))
            new_canon = canon_egress(new_ip)
            target = (verify_target_curl() if after.get("ok")
                      else {"ok": False, "error": "tunnel not up"})
            if (after.get("ok") and after.get("warp") in ("on", "plus")
                    and target.get("ok")
                    and new_ip and (not old_canon or new_canon != old_canon)
                    and not is_burnt(state, new_ip, now)):
                if old_canon:
                    mark_burnt(state, old_canon, until=back_at or None, now=now)
                state["active_provider"] = "masque"
                state["health"] = "healthy"
                state["last_ip"] = new_ip
                state["last_error"] = ""
                state["repair_failures"] = 0
                state["provider_canon"]["masque"] = new_canon
                bump_epoch(state)
                save_state(state, now=now)
                return {"ok": True, "provider": "masque",
                        "old_ip": old_ip, "new_ip": new_ip,
                        "old_prefix": old_canon, "new_prefix": new_canon,
                        "error": "", "attempts": attempt,
                        "device_64_old": old_64,
                        "device_64_new": new_64}
            last_error = (
                f"new egress did not pass verification "
                f"(warp={after.get('warp')!r} ip={new_ip!r} "
                f"target={target.get('error') or 'ok'} "
                f"burnt={is_burnt(state, new_ip, now)})")
            if attempt < max_register_tries:
                continue
        return rollback(last_error or "MASQUE hop failed")
    finally:
        lock.__exit__(None, None, None)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _cli_write_upstreams(args: list[str]) -> int:
    port = int(args[0]) if args and args[0].isdigit() else MASQUE_SOCKS_PORT
    print(json.dumps(write_upstreams(port)))
    return 0


def _cli_init_state(args: list[str]) -> int:
    health = args[0] if args else "degraded"
    print(json.dumps(init_state(health)))
    return 0


def _cli_recheck(args: list[str]) -> int:
    print(json.dumps(recheck_health()))
    return 0


def _cli_ensure(args: list[str]) -> int:
    force = "--force" in args
    result = ensure(force=force)
    print(json.dumps(result))
    return 0 if result.get("ok") else 1


def _cli_hop(args: list[str]) -> int:
    back_at = 0.0
    burnt: list[str] = []
    i = 0
    while i < len(args):
        if args[i] == "--back-at" and i + 1 < len(args):
            try:
                back_at = float(args[i + 1])
            except ValueError:
                back_at = 0.0
            i += 2
        elif args[i] == "--burnt" and i + 1 < len(args):
            burnt = [p for p in args[i + 1].split(",") if p]
            i += 2
        else:
            i += 1
    state = load_state()
    now = time.time()
    for item in burnt:
        mark_burnt(state, item, until=back_at or None, now=now)
    save_state(state, now=now)
    result = masque_hop(state=state, back_at=back_at, now=now)
    print(json.dumps(result))
    return 0 if result.get("ok") else 1


def _cli_status(args: list[str]) -> int:
    print(json.dumps(status()))
    return 0


def _cli_profile_64(args: list[str]) -> int:
    print(masque_config_64(args[0] if args else None))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("pakai: egress.py write-upstreams|init-state|recheck-health|"
              "ensure|hop|status|profile-64 ...", file=sys.stderr)
        return 2
    cmd, args = argv[0], argv[1:]
    if cmd == "write-upstreams":
        return _cli_write_upstreams(args)
    if cmd == "init-state":
        return _cli_init_state(args)
    if cmd == "recheck-health":
        return _cli_recheck(args)
    if cmd == "ensure":
        return _cli_ensure(args)
    if cmd == "hop":
        return _cli_hop(args)
    if cmd == "status":
        return _cli_status(args)
    if cmd == "profile-64":
        return _cli_profile_64(args)
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
