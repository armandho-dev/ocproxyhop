# ocproxyhop

Proxy egress khusus **OpenCode Free** untuk **9Router ori** — tanpa fork,
tanpa mengubah kode 9Router. Satu image headless yang saat start otomatis
mendaftar sebagai Proxy Pool bawaan 9Router, mengikat pool itu hanya ke
provider OpenCode Free, dan merotasi identitas **WARP MASQUE** saat kuota
gratis per-IP habis.

Image: `ghcr.io/armandho-dev/ocproxyhop-proxy:latest` (private).

> ⚠️ **Peringatan jujur:** ini alat untuk mengakali limit gratis OpenCode
> dengan rotasi IP egress. Itu bisa melanggar Terms of Service OpenCode dan
> membuat akses/akun dibatasi. Jangan pakai untuk kerjaan yang tidak boleh
> terganggu, dan jangan pakai dengan data perusahaan. Pakai atas risiko
> sendiri.

## Arsitektur

```
tool lo (OpenCode / Claude Code / dll)
  -> 9Router ori :20128            (stack lo, tidak diubah)
  -> provider OpenCode Free saja:
       Proxy Pool "ocproxyhop"     http://ocproxyhop:<pass>@ocproxyhop:1080
       strictProxy: true           (fail-closed)
  -> container ocproxyhop
       front proxy :1080           SOCKS5 + HTTP CONNECT, auth wajib
       egress WARP MASQUE          usque -> Cloudflare WARP
  -> opencode.ai
  provider 9Router lain: direct, tidak lewat proxy ini
```

Tidak ada fallback direct. Kalau tunnel WARP mati, koneksi OpenCode Free
gagal (502), bukan diam-diam keluar dari IP asli.

## Yang dilakukan container

- **Auto-connect ke 9Router.** Menemukan container 9Router lewat Docker
  socket, ikut network-nya, lalu login dashboard dan membuat/memperbaiki
  Proxy Pool `ocproxyhop` (Active + Strict Proxy ON), mengikatnya hanya ke
  provider **OpenCode Free**, dan membuat API key guard.
- **WARP hanya lewat MASQUE.** `usque` registrasi identitas WARP, membuka
  SOCKS5 lokal untuk front proxy. Reconcile loop menjaga proses tetap
  hidup, memperbaiki tunnel mati, dan registrasi ulang setelah gagal
  beruntun.
- **Hop saat kuota habis.** Guard mendeteksi `429 FreeUsageLimitError`
  (dari polling request-details dan probe), meminta `/hop`, lalu
  memverifikasi egress baru benar-benar `warp=on` dan `/64`-nya berbeda
  serta belum masuk daftar burnt.
- **Sinkron katalog model.** Daftar model OpenCode Free di dashboard
  9Router disamakan dengan katalog upstream
  `https://opencode.ai/zen/v1/models`, dan header `x-opencode-client:
  desktop` dipasang lewat provider overrides. Hanya baris yang pernah
  ditambahkan program ini yang dihapus.
- **Watchdog pool.** Pool + binding dicek tiap 5 menit; pool yang
  terhapus/non-aktif/strictProxy mati/URL berubah/binding salah
  diperbaiki supaya tidak ada jalur bocor direct.

## Quick start

### 1. Portainer (jalur utama)

Panduan lengkap: **[PORTAINER.md](PORTAINER.md)**. Ringkas:

1. Portainer → Registries → Custom: `ghcr.io`, user `armandho-dev`,
   password = PAT GitHub scope `read:packages`.
2. Stacks → Add stack → Web editor: paste
   [`docker-compose.portainer.yml`](docker-compose.portainer.yml).
3. Isi env `ROUTER_PASSWORD` (password dashboard 9Router lo). Sisanya
   default.
4. Deploy. Container mencari 9Router lewat Docker socket dan gabung ke
   network-nya; stack 9Router tidak perlu diubah.
5. Di dashboard 9Router: **Providers → OpenCode Free → Connect** (sekali).

Prasyarat: 9Router sudah jalan di Docker yang sama, container bernama
`9router`, port 20128. Bila password dashboard masih default `123456`,
ganti dulu di dashboard — 9Router memaksa ganti password default untuk
akses remote.

### 2. Build lokal

```bash
cp .env.proxy.example .env     # isi ROUTER_PASSWORD
docker compose -f docker-compose.proxy.yml up -d --build
docker compose -f docker-compose.proxy.yml logs -f
```

Log sehat kira-kira: `egress_health healthy` → autosetup `ready` →
`watchdog_ok`. `PROXY_PASS` dan `HOP_TOKEN` boleh kosong; keduanya dibuat
otomatis dan disimpan di volume `ocproxyhop-state`. Port 1080 juga
dipublish ke host sebagai fallback bila Docker socket tidak bisa dipakai.

### 3. Image GHCR tanpa Portainer

```bash
docker login ghcr.io             # PAT read:packages, sekali saja
cp .env.proxy.example .env       # isi ROUTER_PASSWORD
docker compose -f docker-compose.portainer.yml up -d
```

## Cara kerja hop (dan batasnya)

- **Kuota OpenCode dihitung per blok egress.** IPv6 dihitung per `/64`,
  IPv4 per alamat, dan reset harian sekitar 01:05 UTC. Hop hanya menolong
  kalau mendarat di bucket yang belum spent hari itu.
- Guard menyimpan **registry burnt** per `/64` sampai `back_at` dari
  upstream atau reset berikutnya. Kandidat burnt ditolak; kalau limit
  muncul lagi sesudah hop sukses, guard berburu hop berikutnya (maks 6
  per siklus, jeda 12 detik) lalu berhenti 3 menit setelah 15 hop gagal.
- Setelah hop, guard probe ulang ±15 detik untuk memastikan egress baru
  tidak langsung kena limit. Request yang sudah gagal **tidak di-retry**
  oleh guard; hop menolong request berikutnya.
- Front proxy menahan CONNECT baru sampai `FRONT_GRACE_S` detik (default
  20) saat egress melaporkan degraded/rotating. Kalau tunnel siap lebih
  cepat, request langsung diteruskan; kalau tidak, request tetap gagal
  tertutup (502) dan tidak pernah direct. Koneksi yang sedang streaming
  saat usque di-restart tetap terputus dan harus diulang.
- Probe berkala default 600 detik, memanjang sampai 1800 detik saat sehat,
  dengan anggaran 40 probe/hari UTC. Probe memakai kuota, jadi intervalnya
  sengaja longgar.
- Pool yang non-aktif atau strictProxy mati adalah kebocoran direct.
  Watchdog mengaktifkan ulang dan mempertahankan mode fail-closed walau
  perbaikan gagal.
- **Tidak ada jaminan lolos limit.** Kalau semua bucket yang didapat sudah
  spent, atau limit ternyata terikat hal lain (session/fingerprint),
  rotasi IP tidak menyelesaikannya. Guard akan berhenti dan log alasannya.

## Konfigurasi

Variabel utama (lengkapnya di `.env.proxy.example` dan komentar compose):

| Variabel | Default | Keterangan |
|---|---|---|
| `ROUTER_BASE` | `http://9router:20128` | Alamat 9Router; discovery Docker mencoba network-nya lalu `host.docker.internal` |
| `ROUTER_PASSWORD` | — | Password dashboard 9Router; wajib untuk autosetup, sync, dan watchdog |
| `AUTOSETUP_ENABLED` | `true` | `false` = buat pool manual; lihat mode manual |
| `NINE_ROUTER_API_KEY` | dibuat otomatis | API key guard; wajib diisi pada mode manual |
| `PROXY_USER` / `PROXY_PASS` | `ocproxyhop` / otomatis | Kredensial front proxy (masuk URL pool) |
| `HOP_TOKEN` | otomatis | Bearer token control `/hop`; disimpan di volume |
| `PROXY_HOST` / `HOST_IP` | — | Paksa host di URL pool; kosong = auto-discovery |
| `PROXY_URL` | — | URL pool lengkap; isi bila port publish host bukan 1080 |
| `FRONT_GRACE_S` | `20` | Tahan CONNECT baru selama hop/repair (detik); `0` = mati |
| `DOCKER_DISCOVERY` / `DOCKER_GID` | `true` / `999` | Akses Docker socket; isi GID host bila beda |
| `PROXY_PUBLISH_ADDR` / `PROXY_PUBLISH_PORT` | `0.0.0.0` / `1080` | Port fallback ke host |
| `MASQUE_HTTP2` | — | `1` = MASQUE lewat TCP/443 (jaringan blokir UDP) |
| `MASQUE_UPSTREAM_PROXY` | — | `http://host:port` bila jaringan memaksa HTTP proxy |
| `MASQUE_INSECURE` | — | `1` = matikan pinning TLS (hanya jaringan intersepsi tepercaya) |
| `OPENCODE_SYNC_ENABLED` | `true` | Sinkron model free + header ke 9Router |
| `OPENCODE_SYNC_INTERVAL_S` | `21600` | Interval sync (detik); minimum efektif 5 menit |
| `PROBE_ENABLED` / `PROBE_INTERVAL_S` | `true` / `600` | Probe guard dan interval dasar |
| `PROBE_DAILY_BUDGET` | `40` | Batas probe periodik per hari UTC (`0` = tanpa batas) |
| `WATCHDOG_ENABLED` / `WATCHDOG_INTERVAL_S` | `true` / `300` | Verifikasi pool + binding |
| `OC_IMAGE_TAG` | `latest` | Tag image GHCR (isi SHA sebelumnya untuk rollback) |

Secret tidak boleh di-commit. `.env`, isi volume state (identitas WARP,
token, kredensial), dan API key 9Router adalah data sensitif.

## Mode manual (tanpa auto-connect)

Set `AUTOSETUP_ENABLED=false` dan isi `NINE_ROUTER_API_KEY`, lalu buat
pool sendiri di dashboard 9Router → **Proxy Pools → Add**:

- Name: `ocproxyhop`, Type: `http`
- Proxy URL: `http://ocproxyhop:<PROXY_PASS>@ocproxyhop:1080`
  (host = nama container setelah auto-join; bila memakai fallback publish,
  ganti dengan IP host + port publish)
- No Proxy: `localhost,127.0.0.1,.internal`
- **Active: ON, Strict Proxy: ON** (default form OFF — wajib dinyalakan)
- **Test** harus 200 → bind pool hanya ke provider **OpenCode Free**

Password auto-generate ada di volume:
`docker exec ocproxyhop cat /var/lib/ocproxyhop/proxy-pass`.
Watchdog tetap butuh `ROUTER_PASSWORD`; tanpa itu set
`WATCHDOG_ENABLED=false`.

## Operasional

```bash
# status egress + IP + daftar burnt (token dibaca dari volume)
docker exec ocproxyhop sh -c \
  'curl -s -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)" \
   http://127.0.0.1:18080/status'

# hop manual
docker exec ocproxyhop sh -c \
  'curl -s -X POST http://127.0.0.1:18080/hop \
   -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)" \
   -H "Content-Type: application/json" -d "{\"reason\":\"manual\"}"'

# cek warp=on lewat front proxy
docker exec ocproxyhop sh -c \
  'curl -s -x http://127.0.0.1:1080 \
   -U "$PROXY_USER:$PROXY_PASS" \
   https://www.cloudflare.com/cdn-cgi/trace' | grep -E 'warp=|ip='

# diagnosis lengkap (host atau container)
./scripts/diagnose-egress.sh
./scripts/diagnose-egress.sh docker
```

Token dan password tersimpan di `/var/lib/ocproxyhop/hop-token` dan
`/var/lib/ocproxyhop/proxy-pass` (0600). `/healthz` sengaja tidak
di-log agar healthcheck Docker tidak membanjiri log.

## Update

- **Portainer / GHCR:** stack → *Update the stack* + centang *Re-pull
  image* (atau `docker compose -f docker-compose.portainer.yml pull`).
  Rollback: set `OC_IMAGE_TAG` ke tag SHA sebelumnya.
- **Build lokal:** `./scripts/update-proxy.sh` — build ulang, recreate,
  verifikasi pool, rollback otomatis ke image `:prev` bila gagal.
  `--check-versions` membandingkan pin `usque` dengan rilis upstream.
- **9Router:** update di stack terpisah. Sesudahnya jalankan
  `update-proxy.sh` atau autosetup sekali untuk memastikan API pool masih
  cocok. Versi yang diuji: **0.5.123**. Bila API berubah, verifikasi gagal
  keras dan chat tetap fail-closed (502), bukan bocor direct.

## Troubleshooting

- **Pool test gagal / chat 502.** Egress belum sehat atau
  `ROUTER_PASSWORD` salah. 502 dengan strictProxy adalah perilaku benar.
  Cek `docker logs ocproxyhop` dan `./scripts/diagnose-egress.sh docker`.
- **`warp=off` / tunnel tidak naik.** Jaringan memblokir UDP. Set
  `MASQUE_HTTP2=1` (TCP/443). Bila jaringan memaksa HTTP proxy, isi
  `MASQUE_UPSTREAM_PROXY=http://host:port`.
- **429 terus sesudah hop.** Bucket baru juga spent; guard berburu sendiri
  sampai batas lalu pause. Kalau `back_at` sama persis di beberapa egress,
  limit bukan murni per-IP — tunggu reset atau mulai sesi baru.
- **Model free tidak muncul / daftar basi.** Sync butuh
  `ROUTER_PASSWORD` dan akses keluar ke `opencode.ai`. Cek log
  `[opencode-sync]`; interval default 6 jam. Sync hanya mengelola baris
  yang ditambahkannya sendiri.
- **Container restart loop.** Biasanya 9Router belum sehat, atau
  socket/GID Docker salah. Autosetup retry otomatis. Bila memakai
  fallback publish, pastikan port 1080 terjangkau dari 9Router.
- **`mustChangePassword`.** Ganti password default 9Router dulu lewat
  dashboard lokal, lalu isi password baru di `ROUTER_PASSWORD`.

## Status tes

Saat ini: **51 unit test Go** (`go test ./...`) dan **93 unit test
Python** (`python3 -m unittest discover -s tests`) hijau, plus `go vet`.
Tes mencakup front proxy SOCKS5/HTTP CONNECT/auth/relay/epoch, supervisor,
autosetup 9Router, sync model/header, guard/klasifikasi/hop, watchdog,
egress MASQUE (hop/rollback/repair), dan shim CONNECT.

Yang **belum** diverifikasi ulang di mesin ini: build image Docker dan
rantai live 9Router → front → WARP → opencode.ai. Repo ini tidak punya
Docker/IPv6 lokal. Bukti runtime sebelumnya (9Router 0.5.123, MASQUE
`warp=on`, hop `/64`, pool auto-register) berasal dari implementasi
sebelum penyederhanaan; kode WARP-only ini wajib diuji ulang sekali di
container. Checklist dan detail: [TEST-REPORT.md](TEST-REPORT.md).

## Struktur repo

```
ocproxyhop/
├── cmd/ocproxyhop/               # entrypoint Go: supervisor, front, autosetup
├── internal/                     # config, discovery, router, proxy, supervisor, state
├── warp-proxy/                   # egress MASQUE, control hop, shim, entrypoint
├── guard/                        # probe, klasifikasi limit, hop, watchdog
├── proxy-image/Dockerfile        # satu-satunya image
├── docker-compose.portainer.yml  # produksi: paste ke Portainer
├── docker-compose.proxy.yml      # build lokal
├── scripts/                      # diagnose + update
├── examples/                     # config OpenCode + autoupdate
├── tests/                        # unit test Python
├── docs/ARCHITECTURE.md
├── PORTAINER.md
└── TEST-REPORT.md
```

## Lisensi & atribusi

Teknik rotasi egress diadaptasi dari [openhop](https://openhop.cfd) (MIT):
rotasi identitas, verifikasi egress, probe, dan blacklist bucket burnt.
Bagian yang terikat OpenCode Desktop lokal tidak dipakai karena tidak ada
padanannya di jalur API 9Router. 9Router adalah proyek `decolua/9router`
(MIT), dipakai apa adanya. Binary `usque` (`Diniboy1123/usque`) ter-pin
versi + SHA-256. ocproxyhop tidak berafiliasi dengan OpenCode, Cloudflare,
atau 9Router.
