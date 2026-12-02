#!/bin/sh
# ocproxyhop egress entrypoint — WARP MASQUE only.
#
# Started by the Go supervisor as the "egress" child. It writes the upstream
# document the Go front proxy reads, then runs control.py in the foreground.
# control.py owns the reconcile loop: keep usque alive, repair a dead tunnel,
# rotate to a fresh WARP identity after repeated failures or a quota hop.
#
# There is no direct path and no fallback provider. If usque is not healthy,
# /healthz is 503 and the front proxy refuses every connection (fail-closed).
set -eu

WARP_STATE_DIR="${WARP_STATE_DIR:-${OC_PROXYHOP_STATE_DIR:+$OC_PROXYHOP_STATE_DIR/warp}}"
WARP_STATE_DIR="${WARP_STATE_DIR:-/var/lib/ocproxyhop/warp}"
OC_PROXYHOP_HOME="${OC_PROXYHOP_HOME:-/opt/ocproxyhop}"
USQUE_BIN="${USQUE_BIN:-usque}"
MASQUE_SOCKS_PORT="${MASQUE_SOCKS_PORT:-40000}"
CONTROL_HOST="${CONTROL_HOST:-127.0.0.1}"
CONTROL_PORT="${CONTROL_PORT:-18080}"

export WARP_STATE_DIR OC_PROXYHOP_HOME USQUE_BIN MASQUE_SOCKS_PORT
export CONTROL_HOST CONTROL_PORT

log() { echo "[egress] $*"; }
fail() { echo "[egress] ERROR: $*" >&2; exit 1; }

if [ -z "${HOP_TOKEN:-}" ] && [ "${ALLOW_NO_HOP_TOKEN:-}" != "1" ]; then
  fail "HOP_TOKEN kosong. Set HOP_TOKEN (openssl rand -hex 32), atau ALLOW_NO_HOP_TOKEN=1 hanya untuk dev lokal."
fi

mkdir -p "$WARP_STATE_DIR" || fail "tidak bisa membuat $WARP_STATE_DIR"
if ! (umask 077; touch "$WARP_STATE_DIR/.writable-test" 2>/dev/null); then
  fail "$WARP_STATE_DIR tidak bisa ditulis user $(id -un) (uid $(id -u)). Volume harus dimiliki user runtime ocproxyhop."
fi
rm -f "$WARP_STATE_DIR/.writable-test"
umask 077

if ! command -v "$USQUE_BIN" >/dev/null 2>&1; then
  log "PERINGATAN: binary $USQUE_BIN tidak ditemukan — egress akan degraded (fail-closed) sampai image diperbaiki"
fi
if [ -n "${MASQUE_UPSTREAM_PROXY:-}" ]; then
  log "MASQUE_UPSTREAM_PROXY=$MASQUE_UPSTREAM_PROXY (mode HTTP/2 + proxy hulu)"
  python3 "$OC_PROXYHOP_HOME/masque_shim.py" &
  SHIM_PID=$!
  # usque connects to the shim immediately on start; wait for the listen socket
  # instead of racing it with a "connection refused".
  i=0
  shim_ready=0
  while [ "$i" -lt 50 ]; do
    if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(0 if s.connect_ex(('127.0.0.1', ${MASQUE_SHIM_PORT:-18081})) == 0 else 1)"; then
      shim_ready=1
      break
    fi
    if ! kill -0 "$SHIM_PID" 2>/dev/null; then
      fail "masque_shim berhenti saat start"
    fi
    i=$((i + 1))
    sleep 0.1
  done
  [ "$shim_ready" = "1" ] || fail "masque_shim tidak listen di 127.0.0.1:${MASQUE_SHIM_PORT:-18081}"
fi

# The Go front proxy reads this document on every connection. Writing it before
# control starts means the first connection already knows the MASQUE SOCKS port.
python3 "$OC_PROXYHOP_HOME/egress.py" write-upstreams "$MASQUE_SOCKS_PORT" >/dev/null \
  || fail "gagal menulis upstreams.json"
# Preserve the burnt /64 registry and epoch across restarts; only the live
# health verdict is reset so a stale "healthy" cannot outlive a container boot.
python3 "$OC_PROXYHOP_HOME/egress.py" init-state degraded >/dev/null \
  || fail "gagal menulis egress-state.json"

log "WARP MASQUE saja: SOCKS 127.0.0.1:$MASQUE_SOCKS_PORT, control $CONTROL_HOST:$CONTROL_PORT"
exec python3 "$OC_PROXYHOP_HOME/control.py"
