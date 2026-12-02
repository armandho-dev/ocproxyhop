#!/bin/sh
# Diagnose the WARP MASQUE egress.
#   ./scripts/diagnose-egress.sh          # host (published port 1080)
#   ./scripts/diagnose-egress.sh docker   # from inside the container
set -eu

cd "$(dirname "$0")/.."
[ -f .env ] && . ./.env

MODE="${1:-host}"
CONTAINER="${OC_PROXYHOP_CONTAINER:-ocproxyhop}"
TRACE_URL="${TRACE_URL:-https://cloudflare.com/cdn-cgi/trace}"
TARGET_URL="${TARGET_URL:-https://opencode.ai/}"

verdict() { echo ""; echo "== RESULT: $* =="; }

udp_dns_test() {
  # A failed UDP DNS query strongly suggests outbound UDP is blocked. A
  # successful query does not prove the WARP port is open.
  python3 - <<'PYEOF'
import socket, struct, sys
def query(server):
    packet = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in b"cloudflare.com".split(b"."):
        packet += bytes([len(part)]) + part
    packet += b"\x00" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4)
    try:
        s.sendto(packet, (server, 53))
        data, _ = s.recvfrom(512)
        return len(data) > 12
    except Exception:
        return False
    finally:
        s.close()
ok = query("1.1.1.1") or query("8.8.8.8")
print("UDP-DNS-OK" if ok else "UDP-DNS-FAILED")
sys.exit(0 if ok else 1)
PYEOF
}

if [ "$MODE" = "docker" ]; then
  command -v docker >/dev/null 2>&1 || {
    echo "docker not found; run without arguments for host mode." >&2
    exit 1
  }
  docker inspect "$CONTAINER" >/dev/null 2>&1 || {
    echo "container '$CONTAINER' not found (set OC_PROXYHOP_CONTAINER)." >&2
    exit 1
  }

  echo "== egress status (control 127.0.0.1:18080) =="
  docker exec "$CONTAINER" sh -c \
    'curl -fsS -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)" \
       http://127.0.0.1:18080/status' 2>/dev/null || echo "(status did not respond)"

  echo ""
  echo "== Docker discovery (socket group must match DOCKER_GID) =="
  docker exec "$CONTAINER" sh -c \
    'ls -ln /var/run/docker.sock 2>/dev/null; id' 2>/dev/null || true
  docker exec "$CONTAINER" sh -c \
    'curl -fsS --unix-socket /var/run/docker.sock http://localhost/version 2>/dev/null | head -c 200' \
    2>/dev/null || echo "(Docker socket is not accessible from the container)"

  echo ""
  echo "== trace through the front proxy (127.0.0.1:1080) =="
  TRACE=$(docker exec "$CONTAINER" sh -c \
    'curl -fsS -x http://127.0.0.1:1080 \
       -U "${PROXY_USER:-ocproxyhop}:${PROXY_PASS:-$(cat /var/lib/ocproxyhop/proxy-pass 2>/dev/null)}" \
       --max-time 20 "$0"' "$TRACE_URL" 2>/dev/null || echo '')
  echo "$TRACE" | grep -E '^(ip|warp|colo)=' || echo "(front proxy returned no egress)"

  echo ""
  echo "== opencode.ai through the front proxy =="
  TARGET_CODE=$(docker exec "$CONTAINER" sh -c \
    'curl -sS -o /dev/null -w "%{http_code}" -x http://127.0.0.1:1080 \
       -U "${PROXY_USER:-ocproxyhop}:${PROXY_PASS:-$(cat /var/lib/ocproxyhop/proxy-pass 2>/dev/null)}" \
       --max-time 25 "$0"' "$TARGET_URL" 2>/dev/null || echo '000')
  echo "HTTP $TARGET_CODE"
  [ "$TARGET_CODE" = "000" ] && echo "(opencode.ai CONNECT failed)"

  echo ""
  echo "== usque process =="
  docker exec "$CONTAINER" sh -c \
    'ps -o pid,etime,args 2>/dev/null | grep "[u]sque" || echo "(usque is not running)"'

  echo ""
  echo "== recent usque log =="
  docker exec "$CONTAINER" sh -c \
    'tail -n 8 /var/lib/ocproxyhop/warp/masque/usque.log 2>/dev/null || echo "(no log yet)"'

  echo ""
  echo "== outbound UDP test (DNS from the container) =="
  UDP_OUT=$(docker exec "$CONTAINER" python3 -c "
import socket, struct
packet = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0)
for part in b'cloudflare.com'.split(b'.'):
    packet += bytes([len(part)]) + part
packet += b'\x00' + struct.pack('>HH', 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
try:
    s.sendto(packet, ('1.1.1.1', 53)); s.recvfrom(512); print('UDP-DNS-OK')
except Exception as e:
    print('UDP-DNS-FAILED', e)
" 2>/dev/null || echo "UDP-DNS-FAILED (exec failed)")
  echo "$UDP_OUT"
  echo ""

  if echo "$TRACE" | grep -q '^warp=on$' && [ "$TARGET_CODE" != "000" ]; then
    verdict "WARP MASQUE egress is healthy and opencode.ai is reachable (HTTP $TARGET_CODE)."
  elif echo "$TRACE" | grep -q '^warp=on$'; then
    verdict "WARP answers the trace URL, but opencode.ai CONNECT failed. Check the front proxy CONNECT log; set MASQUE_HTTP2=1 and redeploy, then retry."
  elif echo "$UDP_OUT" | grep -q 'UDP-DNS-FAILED'; then
    verdict "Outbound UDP appears blocked. Set MASQUE_HTTP2=1 (TCP/443), or MASQUE_UPSTREAM_PROXY if the network requires an HTTP proxy."
  elif [ -z "$TRACE" ]; then
    verdict "The front proxy returned no egress. Check: docker logs $CONTAINER; egress status and usque log above."
  else
    verdict "Egress responds but is not WARP (warp is not on). Check the usque log and front proxy credentials."
  fi
else
  PROXY_HOST="${PROXY_PUBLISH_ADDR:-127.0.0.1}"
  case "$PROXY_HOST" in 0.0.0.0|"") PROXY_HOST=127.0.0.1 ;; esac
  PROXY="http://${PROXY_HOST}:${PROXY_PUBLISH_PORT:-1080}"
  USER="${PROXY_USER:-ocproxyhop}"
  PASS="${PROXY_PASS:-}"
  if [ -z "$PASS" ] && command -v docker >/dev/null 2>&1; then
    PASS=$(docker exec "$CONTAINER" cat /var/lib/ocproxyhop/proxy-pass 2>/dev/null || true)
  fi

  echo "== trace through the front proxy ($PROXY) =="
  if [ -n "$PASS" ]; then
    TRACE=$(curl -fsS -x "$PROXY" -U "$USER:$PASS" --max-time 20 \
      "$TRACE_URL" 2>/dev/null || echo '')
  else
    TRACE=$(curl -fsS -x "$PROXY" -U "$USER:" --max-time 20 \
      "$TRACE_URL" 2>/dev/null || echo '')
  fi
  echo "$TRACE" | grep -E '^(ip|warp|colo)=' || echo "(front proxy did not respond from the host)"

  echo ""
  echo "== opencode.ai through the front proxy =="
  if [ -n "$PASS" ]; then
    TARGET_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -x "$PROXY" -U "$USER:$PASS" \
      --max-time 25 "$TARGET_URL" 2>/dev/null || echo '000')
  else
    TARGET_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -x "$PROXY" -U "$USER:" \
      --max-time 25 "$TARGET_URL" 2>/dev/null || echo '000')
  fi
  echo "HTTP $TARGET_CODE"
  [ "$TARGET_CODE" = "000" ] && echo "(opencode.ai CONNECT failed)"

  echo ""
  echo "== outbound UDP test (DNS from the host) =="
  UDP_OUT=$(udp_dns_test || true)
  echo "$UDP_OUT"
  echo ""

  if echo "$TRACE" | grep -q '^warp=on$' && [ "$TARGET_CODE" != "000" ]; then
    verdict "WARP MASQUE egress is healthy and opencode.ai is reachable (HTTP $TARGET_CODE)."
  elif echo "$TRACE" | grep -q '^warp=on$'; then
    verdict "WARP answers the trace URL, but opencode.ai CONNECT failed. Check the front proxy CONNECT log; set MASQUE_HTTP2=1 and redeploy, then retry."
  elif echo "$UDP_OUT" | grep -q 'UDP-DNS-FAILED'; then
    verdict "Outbound UDP appears blocked. Set MASQUE_HTTP2=1 (TCP/443), or MASQUE_UPSTREAM_PROXY. For container checks: ./scripts/diagnose-egress.sh docker"
  elif [ -z "$TRACE" ]; then
    verdict "The front proxy did not respond. Check the container and published port, or run: ./scripts/diagnose-egress.sh docker"
  else
    verdict "Egress responds but warp is not on. Check the usque log: ./scripts/diagnose-egress.sh docker"
  fi
fi
