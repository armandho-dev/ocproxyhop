#!/bin/sh
# diagnose-egress.sh — diagnosis egress WARP MASQUE (satu-satunya jalur).
#
# Cara pakai:
#   ./scripts/diagnose-egress.sh           # dari host (port publish 1080)
#   ./scripts/diagnose-egress.sh docker    # lewat container (paling lengkap)
#
# Keadaan yang dibedakan:
#   A. UDP keluar diblokir jaringan -> MASQUE HTTP/3 gagal; pakai
#      MASQUE_HTTP2=1 (TCP/443) atau MASQUE_UPSTREAM_PROXY.
#   B. usque/control mati         -> cek log container, restart.
#   C. Tunnel hidup tapi egress tidak sehat (handshake/endpoint) ->
#      cek log usque; WARP tetap fail-closed.
#   D. Sehat                     -> trace lewat front proxy memberi warp=on.
set -eu

cd "$(dirname "$0")/.."
[ -f .env ] && . ./.env

MODE="${1:-host}"
CONTAINER="${OC_PROXYHOP_CONTAINER:-ocproxyhop}"
TRACE_URL="${TRACE_URL:-https://cloudflare.com/cdn-cgi/trace}"

verdict() { echo ""; echo "== KESIMPULAN: $* =="; }

udp_dns_test() {
  # UDP DNS yang gagal adalah bukti kuat UDP keluar diblokir. UDP DNS
  # yang berhasil tidak membuktikan port WARP terbuka, tapi membuktikan
  # UDP tidak diblokir total.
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
print("UDP-DNS-OK" if ok else "UDP-DNS-GAGAL")
sys.exit(0 if ok else 1)
PYEOF
}

if [ "$MODE" = "docker" ]; then
  command -v docker >/dev/null 2>&1 || {
    echo "docker tidak ditemukan; jalankan tanpa argumen untuk mode host." >&2
    exit 1
  }
  docker inspect "$CONTAINER" >/dev/null 2>&1 || {
    echo "container '$CONTAINER' tidak ditemukan (set OC_PROXYHOP_CONTAINER)." >&2
    exit 1
  }

  echo "== status egress (control 127.0.0.1:18080) =="
  docker exec "$CONTAINER" sh -c \
    'curl -fsS -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)" \
       http://127.0.0.1:18080/status' 2>/dev/null || echo "(status tidak menjawab)"

  echo ""
  echo "== trace lewat front proxy (127.0.0.1:1080) =="
  TRACE=$(docker exec "$CONTAINER" sh -c \
    'curl -fsS -x http://127.0.0.1:1080 \
       -U "${PROXY_USER:-ocproxyhop}:${PROXY_PASS:-$(cat /var/lib/ocproxyhop/proxy-pass 2>/dev/null)}" \
       --max-time 20 "$0"' "$TRACE_URL" 2>/dev/null || echo '')
  echo "$TRACE" | grep -E '^(ip|warp|colo)=' || echo "(front proxy tidak memberi egress)"

  echo ""
  echo "== proses usque =="
  docker exec "$CONTAINER" sh -c \
    'ps -o pid,etime,args 2>/dev/null | grep "[u]sque" || echo "(usque tidak berjalan)"'

  echo ""
  echo "== log usque terakhir =="
  docker exec "$CONTAINER" sh -c \
    'tail -n 8 /var/lib/ocproxyhop/warp/masque/usque.log 2>/dev/null || echo "(belum ada log)"'

  echo ""
  echo "== uji UDP keluar (DNS UDP dari container) =="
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
    print('UDP-DNS-GAGAL', e)
" 2>/dev/null || echo "UDP-DNS-GAGAL (exec gagal)")
  echo "$UDP_OUT"
  echo ""

  if echo "$TRACE" | grep -q '^warp=on$'; then
    verdict "D. Egress WARP MASQUE sehat (warp=on)."
  elif echo "$UDP_OUT" | grep -q 'UDP-DNS-GAGAL'; then
    verdict "A. UDP keluar tampaknya diblokir. Set MASQUE_HTTP2=1 (TCP/443), atau MASQUE_UPSTREAM_PROXY bila jaringan memaksa HTTP proxy."
  elif [ -z "$TRACE" ]; then
    verdict "B/C. Front proxy tidak memberi egress. Cek: docker logs $CONTAINER; status egress dan log usque di atas."
  else
    verdict "C. Egress menjawab tapi bukan WARP (warp bukan on). Cek log usque dan kredensial front proxy."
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

  echo "== trace lewat front proxy ($PROXY) =="
  if [ -n "$PASS" ]; then
    TRACE=$(curl -fsS -x "$PROXY" -U "$USER:$PASS" --max-time 20 \
      "$TRACE_URL" 2>/dev/null || echo '')
  else
    TRACE=$(curl -fsS -x "$PROXY" -U "$USER:" --max-time 20 \
      "$TRACE_URL" 2>/dev/null || echo '')
  fi
  echo "$TRACE" | grep -E '^(ip|warp|colo)=' || echo "(front proxy tidak menjawab dari host)"

  echo ""
  echo "== uji UDP keluar (DNS UDP dari host) =="
  UDP_OUT=$(udp_dns_test || true)
  echo "$UDP_OUT"
  echo ""

  if echo "$TRACE" | grep -q '^warp=on$'; then
    verdict "D. Egress WARP MASQUE sehat (warp=on)."
  elif echo "$UDP_OUT" | grep -q 'UDP-DNS-GAGAL'; then
    verdict "A. UDP keluar tampaknya diblokir. Set MASQUE_HTTP2=1 (TCP/443), atau MASQUE_UPSTREAM_PROXY. Untuk diagnosis container: ./scripts/diagnose-egress.sh docker"
  elif [ -z "$TRACE" ]; then
    verdict "B. Front proxy tidak menjawab. Cek container + port publish, atau jalankan: ./scripts/diagnose-egress.sh docker"
  else
    verdict "C. Egress menjawab tapi warp bukan on. Cek log usque: ./scripts/diagnose-egress.sh docker"
  fi
fi
