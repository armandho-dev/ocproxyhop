#!/bin/sh
# update-proxy.sh — update image ocproxyhop-proxy dengan aman.
#
# Image ini dibangun lokal (bukan dari registry), jadi tidak ada
# auto-update bawaan Docker/Watchtower untuknya. Script ini adalah
# jalur update-nya:
#   1. simpan image berjalan sebagai ocproxyhop-proxy:prev (rollback)
#   2. build ulang (--pull: base Alpine + paket apk terbaru)
#   3. recreate container, tunggu healthcheck hijau
#   4. verifikasi pool: jalankan autosetup di dalam container
#      (idempoten — pool + binding + test pool 9Router harus ok)
#   5. gagal di langkah mana pun -> rollback ke :prev, exit 1
#
# Pakai:
#   ./scripts/update-proxy.sh                  # update sekarang
#   ./scripts/update-proxy.sh --check-versions # cek versi binary pin
#   LOG_FILE=/var/log/ocproxyhop-update.log ./scripts/update-proxy.sh
#
# Auto-update berkala: lihat examples/autoupdate/ (cron/systemd).
# Update 9Router-nya sendiri terpisah: stack 9Router lo cukup
# `docker compose pull && docker compose up -d` — image ini tidak
# perlu rebuild karenanya. Sesudah update 9Router, jalankan script
# ini sekali untuk memverifikasi pool masih lolos test.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
COMPOSE="docker compose -f docker-compose.proxy.yml"
IMAGE=ocproxyhop-proxy:latest
PREV=ocproxyhop-proxy:prev
CONTAINER=ocproxyhop
WAIT_S=${UPDATE_WAIT_S:-240}

log() {
  msg="[update-proxy] $(date '+%Y-%m-%d %H:%M:%S') $*"
  echo "$msg"
  [ -n "${LOG_FILE:-}" ] && echo "$msg" >> "$LOG_FILE" || true
}

check_versions() {
  log "versi ter-pin di proxy-image/Dockerfile vs rilis GitHub terbaru:"
  for spec in "USQUE Diniboy1123/usque"; do
    set -- $spec
    pinned=$(sed -n "s/^ARG $1_VERSION=//p" proxy-image/Dockerfile | head -1)
    latest=$(curl -fsSL "https://api.github.com/repos/$2/releases/latest" \
      | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1 || true)
    [ -z "$latest" ] && latest="(gagal cek — jaringan/API)"
    if [ "$pinned" = "$latest" ]; then
      log "  $1: $pinned (terbaru)"
    else
      log "  $1: pin=$pinned terbaru=$latest — bump ARG *_VERSION + *_SHA256 di Dockerfile untuk update"
    fi
  done
  log "catatan: binary sengaja ter-pin SHA-256; script ini tidak"
  log "mengganti pin sendiri (unduhan tanpa verifikasi = risiko)."
}

wait_healthy() {
  waited=0
  while [ "$waited" -lt "$WAIT_S" ]; do
    status=$(docker inspect -f '{{.State.Health.Status}}' "$CONTAINER" 2>/dev/null || echo missing)
    if [ "$status" = "healthy" ]; then
      if docker exec "$CONTAINER" curl -fsS http://127.0.0.1:18080/healthz >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 5
    waited=$((waited + 5))
  done
  return 1
}

verify_pool() {
  # autosetup idempoten: pool ada, ter-bind, test pool 9Router ok.
  docker exec "$CONTAINER" /usr/local/bin/ocproxyhop autosetup
}

rollback() {
  log "ROLLBACK ke $PREV ..."
  docker tag "$PREV" "$IMAGE"
  $COMPOSE up -d --no-build
  if wait_healthy; then
    log "rollback ok — versi sebelumnya sehat lagi."
  else
    log "rollback TIDAK sehat — cek: $COMPOSE logs -f"
  fi
}

case "${1:-}" in
  --check-versions) check_versions; exit 0 ;;
  "") ;;
  *) echo "pakai: $0 [--check-versions]" >&2; exit 2 ;;
esac

command -v docker >/dev/null 2>&1 || { log "docker tidak ditemukan"; exit 1; }
$COMPOSE config -q
log "compose valid."

if docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker tag "$IMAGE" "$PREV"
  log "image berjalan disimpan sebagai $PREV."
else
  log "belum ada image lama — update = build pertama (tanpa rollback)."
fi

log "build ulang (--pull) ..."
if ! $COMPOSE build --pull; then
  log "build gagal — container lama tidak disentuh."
  exit 1
fi

log "recreate container ..."
$COMPOSE up -d

if wait_healthy; then
  log "healthcheck hijau; verifikasi pool ..."
  if verify_pool; then
    log "update SUKSES: pool terverifikasi di 9Router."
    check_versions || true
    exit 0
  fi
  log "verifikasi pool gagal."
else
  log "healthcheck tidak hijau dalam ${WAIT_S} dtk."
  $COMPOSE logs --tail 50 || true
fi

if docker image inspect "$PREV" >/dev/null 2>&1; then
  rollback
fi
exit 1
