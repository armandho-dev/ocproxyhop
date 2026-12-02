#!/usr/bin/env python3
"""Internal control endpoint for the WARP MASQUE egress.

Endpoints (bound to CONTROL_HOST:CONTROL_PORT, never published):
  GET  /healthz  -> 200 when the tunnel is verified healthy, 503 otherwise.
                    Read-only: only the reconciler probes the tunnel.
  GET  /status   -> live egress probe + burnt /64 registry + epoch.
  POST /hop      -> rotate to a fresh WARP identity and verify the new /64.
                    Body (optional):
                      {"reason": "limit", "back_at": 176..., "burnt_ip": "..."}

The reconciler runs in a background thread: it keeps usque alive, repairs a
dead tunnel, and registers a new identity only after repeated failures. It
never logs a healthy heartbeat, so a 1 s Docker healthcheck cannot spam the
container log.

Security: when HOP_TOKEN is set every endpoint except /healthz requires
`Authorization: Bearer <token>`. The entrypoint refuses to start without one
unless ALLOW_NO_HOP_TOKEN=1 is set for local development.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import egress  # noqa: E402

PORT = int(os.environ.get("CONTROL_PORT", "18080"))
HOST = os.environ.get("CONTROL_HOST", "0.0.0.0")
TOKEN = os.environ.get("HOP_TOKEN", "")
ENSURE_OK_S = int(os.environ.get("CONTROL_ENSURE_OK_S", "60"))
ENSURE_BAD_S = int(os.environ.get("CONTROL_ENSURE_BAD_S", "10"))
REPAIR_LOG_EVERY_S = int(os.environ.get("CONTROL_REPAIR_LOG_EVERY_S", "600"))

_stop = threading.Event()
_hop_lock = threading.Lock()
_last_health = ""
_last_repair_log = 0.0


def log(event: str, **kw) -> None:
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "component": "control", "event": event, **kw}
    print(json.dumps(rec, ensure_ascii=False), flush=True)


def _health_from_state(state: dict) -> str:
    return "healthy" if state.get("health") == "healthy" else "degraded"


def reconcile_once() -> None:
    global _last_health, _last_repair_log
    if not _hop_lock.acquire(blocking=False):
        return
    try:
        result = egress.ensure()
        state = egress.load_state()
        health = _health_from_state(state)
        if health != _last_health:
            log("egress_health", health=health,
                ip=state.get("last_ip", ""),
                error=state.get("last_error", ""))
            _last_health = health
        action = str(result.get("action", ""))
        if action and action != "none":
            now = time.time()
            if now - _last_repair_log >= REPAIR_LOG_EVERY_S:
                _last_repair_log = now
                log("egress_repaired", action=action, ok=bool(result.get("ok")),
                    ip=(result.get("egress") or {}).get("ip", ""),
                    error=str(result.get("error", ""))[:200])
    except Exception as exc:  # a broken reconciler must not kill the endpoint
        log("reconcile_error", error=str(exc)[:300])
    finally:
        _hop_lock.release()


def reconciler() -> None:
    while not _stop.is_set():
        reconcile_once()
        after = egress.load_state()
        interval = ENSURE_OK_S if _health_from_state(after) == "healthy" else ENSURE_BAD_S
        # Wake up promptly when a hop is requested, but never spin.
        _stop.wait(max(2, interval))


def request_hop(payload: dict) -> dict:
    reason = str(payload.get("reason") or "")
    back_at = 0.0
    try:
        back_at = float(payload.get("back_at") or 0)
    except (TypeError, ValueError):
        back_at = 0.0
    now = time.time()
    state = egress.load_state(now=now)
    if reason in ("limit", "hang", "user_wall", "startup_smoke"):
        burnt_ip = str(payload.get("burnt_ip") or state.get("last_ip", ""))
        if burnt_ip:
            egress.mark_burnt(state, burnt_ip, until=back_at or None, now=now)
            egress.save_state(state, now=now)
    result = egress.masque_hop(state=state, back_at=back_at, now=now)
    result.setdefault("provider", "masque")
    result.setdefault("active_provider", "masque")
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "ocproxyhop-control"
    sys_version = ""

    def log_request(self, code="-", size="-"):
        # Docker polls /healthz continuously; logging it is pure noise.
        if self.path == "/healthz":
            return
        super().log_request(code, size)

    def log_message(self, fmt, *args):
        if self.path == "/healthz":
            return
        sys.stderr.write("[control] " + (fmt % args) + "\n")
        sys.stderr.flush()

    def _send(self, status: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        if not TOKEN:
            return True
        return self.headers.get("Authorization", "") == f"Bearer {TOKEN}"

    def do_GET(self):
        if self.path == "/healthz":
            state = egress.load_state()
            healthy = state.get("health") == "healthy"
            return self._send(200 if healthy else 503, {
                "ok": healthy,
                "health": _health_from_state(state),
                "active_provider": "masque",
                "epoch": state.get("epoch", 0),
            })
        if not self._authorized():
            return self._send(401, {"ok": False, "error": "unauthorized"})
        if self.path == "/status":
            return self._send(200, egress.status())
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if not self._authorized():
            return self._send(401, {"ok": False, "error": "unauthorized"})
        if self.path != "/hop":
            return self._send(404, {"ok": False, "error": "not found"})
        payload: dict = {}
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                payload = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(payload, dict):
                    raise ValueError("body must be an object")
        except Exception:
            return self._send(400, {"ok": False, "error": "invalid JSON body"})
        if not _hop_lock.acquire(blocking=False):
            return self._send(409, {"ok": False, "error": "another hop is running"})
        try:
            result = request_hop(payload)
        finally:
            _hop_lock.release()
        return self._send(200 if result.get("ok") else 502, result)


def main() -> int:
    if not TOKEN and os.environ.get("ALLOW_NO_HOP_TOKEN") != "1":
        log("missing_token",
            error="HOP_TOKEN is empty; the entrypoint must refuse to start")
        return 2
    thread = threading.Thread(target=reconciler, name="warp-reconciler",
                              daemon=True)
    thread.start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True

    def _shutdown(_signum, _frame):
        _stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    log("control_start", listen=f"{HOST}:{PORT}",
        auth="on" if TOKEN else "off")
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        _stop.set()
        server.server_close()
        # usque runs in its own session so a crashed control cannot take the
        # tunnel down; on a clean stop, take it down explicitly.
        try:
            egress.stop_masque()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
