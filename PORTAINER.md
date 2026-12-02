# ocproxyhop di Portainer — panduan lengkap

Satu image headless yang menjadi Proxy Pool untuk 9Router. Traffic
**OpenCode Free** dari 9Router keluar lewat **WARP MASQUE**, dan identitas
WARP dirotasi otomatis saat free limit terdeteksi. Stack 9Router lo tidak
diubah dan provider lain tetap direct.

Image: `ghcr.io/armandho-dev/ocproxyhop-proxy:latest` (private).
Gambaran umum: [README.md](README.md). Detail internal:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```
klien lo -> 9Router (provider OpenCode Free built-in)
         -> Proxy Pool "ocproxyhop"
            http://ocproxyhop:<pass>@ocproxyhop:1080  (Strict ON)
         -> container ocproxyhop
            front proxy + WARP MASQUE (usque)
         -> opencode.ai
```

## Prasyarat

1. **9Router sudah jalan** di Docker yang sama, container bernama
   `9router`, port 20128. Tidak perlu network external: ocproxyhop
   menemukan 9Router lewat Docker socket dan otomatis gabung ke
   network-nya. Bila socket tidak tersedia, port 1080 dipublish ke host
   sebagai fallback.
2. **Akses Docker socket.** Compose memasang
   `/var/run/docker.sock:ro`; isi `DOCKER_GID` dengan GID grup docker di
   host: `stat -c '%g' /var/run/docker.sock` (default `999`). Tanpa
   socket, auto-join dilewati dan fallback publish tetap bekerja.
3. **PAT GitHub** untuk pull image private dari GHCR:
   GitHub → Settings → Developer settings → Personal access tokens →
   Generate (classic) → scope `read:packages` saja.
4. **Password dashboard 9Router** saat ini. Bila masih default
   `123456`, ganti dulu lewat dashboard lokal, karena 9Router memaksa
   ganti password untuk login remote dengan default.

## Langkah 1 — Daftarkan GHCR di Portainer

Portainer → **Registries** → **Add registry** → **Custom registry**:

- Registry URL: `ghcr.io`
- Username: `armandho-dev`
- Password: PAT `read:packages`

Simpan. Alternatif: `docker login ghcr.io` di host VM; Portainer memakai
kredensial Docker host yang sama.

## Langkah 2 — Buat stack

Portainer → **Stacks** → **Add stack**:

- Name: `ocproxyhop`
- Build method: **Web editor** → paste isi
  `docker-compose.portainer.yml`.
- **Environment variables**:

  | Variabel | Isi | Wajib? |
  |---|---|---|
  | `ROUTER_PASSWORD` | password dashboard 9Router | Ya (mode auto) |
  | `ROUTER_BASE` | `http://9router:20128` (default; biarkan kosong bila container 9Router bernama `9router`) | Tidak |
  | `DOCKER_GID` | GID grup docker host (default `999`) | Disarankan |
  | `DOCKER_DISCOVERY` | `true` (default); `false` = lewati socket, pakai fallback publish | Tidak |
  | `PROXY_HOST` | paksa host di URL pool; kosong = auto | Tidak |
  | `HOST_IP` | IP host untuk fallback URL pool | Tidak |
  | `PROXY_URL` | URL pool lengkap; isi bila port publish host bukan 1080 | Tidak |
  | `FRONT_GRACE_S` | tahan CONNECT baru saat hop/repair (default 20 detik, `0` = mati) | Tidak |
  | `PROXY_PUBLISH_ADDR` / `PROXY_PUBLISH_PORT` | bind port fallback (default `0.0.0.0:1080`) | Tidak |
  | `MASQUE_HTTP2` | `1` = MASQUE lewat TCP/443 (bila UDP diblokir) | Tidak |
  | `MASQUE_UPSTREAM_PROXY` | `http://host:port` bila jaringan memaksa HTTP proxy | Tidak |
  | `MASQUE_INSECURE` | `1` = matikan pinning TLS MASQUE (hanya jaringan intersepsi tepercaya) | Tidak |
  | `OPENCODE_SYNC_ENABLED` / `OPENCODE_SYNC_INTERVAL_S` | sync model + header (default `true` / `21600`) | Tidak |
  | `PROBE_INTERVAL_S` / `PROBE_INTERVAL_MAX_S` | interval probe guard (default 600 / 1800 detik) | Tidak |
  | `PROBE_DAILY_BUDGET` | batas probe per hari UTC (default 40, `0` = tanpa batas) | Tidak |
  | `WATCHDOG_INTERVAL_S` | interval watchdog pool (default 300 detik) | Tidak |
  | `PROXY_PASS` | password front proxy; kosong = dibuat otomatis | Tidak |
  | `HOP_TOKEN` | token hop manual; kosong = dibuat otomatis | Tidak |
  | `AUTOSETUP_ENABLED` | `true` (default) = auto-connect; `false` = mode manual | Tidak |
  | `NINE_ROUTER_API_KEY` | API key 9Router untuk guard (mode manual) | Mode manual |
  | `OC_IMAGE_TAG` | tag image GHCR; kosong = `latest` | Tidak |

- **Deploy the stack.**

## Langkah 3 — Verifikasi auto-connect

Portainer → container `ocproxyhop` → **Logs**. Urutan yang wajar:

1. discovery: container 9Router ditemukan, network di-join (atau log
   fallback publish bila socket tidak ada).
2. `egress_health healthy`: usque tersambung, trace memberi `warp=on`.
3. autosetup: pool `ocproxyhop` dibuat/diperbaiki, ter-bind ke OpenCode
   Free, test pool 200, `strictProxy` aktif.
4. `[opencode-sync]`: daftar model free dan header klien disamakan dengan
   katalog upstream (mungkin tanpa log bila tidak ada perubahan).
5. guard jalan: probe berkala + watchdog pool (`watchdog_ok`).

Lalu di dashboard 9Router:

1. **Providers → OpenCode Free → Connect** (sekali saja).
2. **Proxy Pools**: pool `ocproxyhop` ada, Active ON, Strict Proxy ON,
   ter-bind ke OpenCode Free.
3. **Models**: model `oc/*-free` yang aktif muncul.
4. Chat dengan model `oc/*-free` harus menjawab normal.

Tes roll IP (bukti akhir): chat sampai kena 429
`FreeUsageLimitError`, catat `back_at`-nya, tunggu guard hop (atau hop
manual di bawah), lalu chat lagi. Jawaban 200 sesudah hop = roll IP
bekerja. Bila 429 berulang dengan `back_at` sama di beberapa egress,
limit bukan murni per-IP; tunggu reset harian atau mulai sesi baru.

## Mode manual (tanpa auto-connect)

Set `AUTOSETUP_ENABLED=false`, deploy, lalu buat pool sendiri di
dashboard 9Router → **Proxy Pools → Add**:

- Name: `ocproxyhop`, Type: `http`
- Proxy URL: `http://ocproxyhop:<PROXY_PASS>@ocproxyhop:1080`
  (host = nama container setelah auto-join. Bila memakai fallback
  publish, ganti host dengan IP host:
  `http://ocproxyhop:<PROXY_PASS>@<IP-host>:1080`. Password dari env,
  atau dari volume: Portainer → container → Console →
  `cat /var/lib/ocproxyhop/proxy-pass`)
- No Proxy: `localhost,127.0.0.1,.internal`
- Active: **ON**, Strict Proxy: **ON** (default form OFF — wajib
  dinyalakan; tanpa strict, chat bocor direct saat proxy mati)
- Simpan → **Test** harus 200 → bind pool hanya ke **OpenCode Free**.

Guard butuh API key 9Router: isi `NINE_ROUTER_API_KEY` (dashboard →
API Keys). Watchdog butuh `ROUTER_PASSWORD`; tanpa itu set
`WATCHDOG_ENABLED=false`.

## Hop manual & diagnosis

Portainer → container `ocproxyhop` → **Console**:

```sh
# status egress + IP + daftar burnt
curl -s -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)" \
  http://127.0.0.1:18080/status

# hop sekarang
curl -s -X POST http://127.0.0.1:18080/hop \
  -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)" \
  -H "Content-Type: application/json" -d '{"reason":"manual"}'

# cek warp=on lewat front proxy
curl -s -x http://127.0.0.1:1080 -U "$PROXY_USER:$PROXY_PASS" \
  https://www.cloudflare.com/cdn-cgi/trace | grep -E 'warp=|ip='
```

Dari host:

```bash
./scripts/diagnose-egress.sh          # trace + uji UDP dari host
./scripts/diagnose-egress.sh docker   # status, log usque, trace, UDP
```

Token/password auto-generate tersimpan di volume
`/var/lib/ocproxyhop/` (`hop-token`, `proxy-pass`, 0600). `/healthz`
tidak di-log agar healthcheck Docker tidak membanjiri log.

## Update

Image baru terbit tiap push ke repo (tag `latest` + tag SHA). Update di
Portainer: stack `ocproxyhop` → **Update the stack** dengan **Re-pull
image** dicentang → deploy ulang. Volume state (registrasi WARP,
blacklist burnt, token, kredensial) bertahan.

Rollback: set `OC_IMAGE_TAG` ke tag SHA sebelumnya lalu deploy ulang.
Build lokal: `./scripts/update-proxy.sh` (build + verifikasi pool +
rollback otomatis).

## Troubleshooting

- **Pool test gagal / 502.** Egress belum sehat atau
  `ROUTER_PASSWORD` salah. 502 dengan strictProxy adalah perilaku benar
  (fail-closed, tidak bocor direct). Cek log dan
  `./scripts/diagnose-egress.sh docker`.
- **`warp=off` / tunnel tidak naik.** Jaringan memblokir UDP. Set
  `MASQUE_HTTP2=1` (TCP/443). Bila jaringan memaksa HTTP proxy, isi
  `MASQUE_UPSTREAM_PROXY=http://host:port`.
- **429 terus sesudah hop.** Guard menandai bucket burnt dan berburu
  egress lain; setelah beberapa hop gagal ia pause. Kalau `back_at` sama
  persis di beberapa egress, limit bukan murni per-IP — tunggu reset
  sekitar 01:05 UTC.
- **Model free tidak muncul.** Sync butuh `ROUTER_PASSWORD` dan akses
  keluar ke `opencode.ai`. Cek log `[opencode-sync]`. Sync hanya
  menghapus baris yang pernah ditambahkannya; baris buatan user tidak
  disentuh.
- **Chat provider lain ikut lambat.** Tidak mungkin dari stack ini —
  pool hanya ter-bind ke OpenCode Free. Cek binding di dashboard.
- **Container restart loop.** Biasanya 9Router belum sehat, atau
  socket/GID Docker salah; autosetup retry otomatis. Bila memakai
  fallback publish, pastikan port 1080 terjangkau dari 9Router. Bila
  port 20128 tidak dipublish dan socket tidak dipakai, isi
  `ROUTER_BASE` dengan alamat yang bisa dijangkau container.
- **`mustChangePassword`.** Ganti password default 9Router dulu lewat
  dashboard lokal, lalu isi password baru di `ROUTER_PASSWORD`.

## Catatan keamanan & batas

- Mount Docker socket (walau `:ro`) memberi container akses API Docker
  host — cukup untuk inspect/connect network, dan secara umum setara
  kontrol Docker. Kalau tidak sesuai kebijakan, set
  `DOCKER_DISCOVERY=false`, jangan mount socket, dan pakai fallback
  publish + `PROXY_HOST`/`HOST_IP`.
- Port 1080 dipublish ke host hanya sebagai fallback (default
  `0.0.0.0:1080`). Front proxy mewajibkan auth; batasi
  `PROXY_PUBLISH_ADDR=127.0.0.1` bila 9Router dan ocproxyhop satu host,
  atau tutup port di firewall. Jalur utama tetap DNS internal setelah
  auto-join network 9Router.
- Roll IP untuk melewati free limit OpenCode bisa melanggar ToS dan
  membuat akses dibatasi. Jangan pakai untuk kerja kritis atau data
  perusahaan.
- Bukti runtime sebelumnya berasal dari implementasi sebelum
  penyederhanaan WARP-only. Kode saat ini lolos unit test, tetapi build
  image + rantai live wajib diverifikasi ulang sekali di mesin lo.
  Checklist: [TEST-REPORT.md](TEST-REPORT.md).
