# Auto-update ocproxyhop-proxy

Image `ocproxyhop-proxy` dibangun lokal dari source ini, jadi Docker
tidak meng-update-nya sendiri. Auto-update = jadwalkan
`scripts/update-proxy.sh`: ia build ulang, recreate, memverifikasi pool
di 9Router, dan rollback otomatis ke image sebelumnya bila gagal.

## Cron (paling sederhana)

```cron
# Minggu 04:00 — update + verifikasi pool, log ke file
0 4 * * 0  cd /path/ke/ocproxyhop && LOG_FILE=$HOME/ocproxyhop-update.log ./scripts/update-proxy.sh
```

## systemd timer

Salin `ocproxyhop-update.service` + `ocproxyhop-update.timer` ke
`/etc/systemd/system/`, sesuaikan `WorkingDirectory` dan `User`,
lalu:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ocproxyhop-update.timer
systemctl list-timers ocproxyhop-update.timer
```

## Yang ter-update dan yang tidak

- Ter-update tiap run: base Alpine + paket apk (python3, curl) dari
  branch Alpine yang ter-pin, binary Go `ocproxyhop`, dan kode
  Python egress/guard di repo ini.
- Tidak ter-update sendiri: binary `usque` sengaja ter-pin versi +
  SHA-256. `./scripts/update-proxy.sh --check-versions` melaporkan
  bila ada rilis lebih baru; bump `ARG USQUE_VERSION` +
  `USQUE_SHA256` di `proxy-image/Dockerfile` untuk mengambilnya.
- 9Router terpisah: update stack 9Router sendiri
  (`docker compose pull && docker compose up -d`), lalu jalankan
  `update-proxy.sh` sekali untuk memverifikasi pool masih lolos
  test di versi 9Router baru. Bila API Proxy Pools 9Router berubah,
  verifikasi ini gagal keras dan rollback — bukan bocor direct,
  karena pool `strictProxy` membuat chat gagal 502, bukan lewat
  jalur langsung.
