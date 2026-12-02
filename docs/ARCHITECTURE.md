# Arsitektur ocproxyhop (v1, WARP-only)

Dokumen ini menjelaskan komponen, alur data, dan batas desain. Prinsip
utamanya: **hanya traffic OpenCode Free yang diproksikan**, **hanya WARP
MASQUE yang menjadi egress**, dan **tidak ada fallback direct**.

## 1. Bentuk sistem

```
┌──────────────────────────────────────────────────────────────────┐
│ container ocproxyhop                                             │
│                                                                  │
│  supervisor Go                                                   │
│   ├─ front proxy Go        :1080  SOCKS5 + HTTP CONNECT, auth     │
│   ├─ egress (Python)       control :18080 (loopback)             │
│   │    └─ usque            SOCKS5 127.0.0.1:40000 -> WARP        │
│   ├─ autosetup Go          dashboard API 9Router                 │
│   ├─ sync Go               model + header 9Router                │
│   └─ guard Python          probe, hop, watchdog pool             │
└──────────────────────────────────────────────────────────────────┘
            ▲                                   │
            │ CONNECT (hanya provider OpenCode) │ WARP MASQUE
      9Router ori :20128                       ▼
            ▲                              opencode.ai
            │
       tool klien
```

9Router tetap apa adanya. Integrasinya lewat fitur bawaan **Proxy Pools**
dan **provider overrides**, bukan patch kode.

## 2. Startup

1. Supervisor membuat/membaca secret yang hilang:
   `proxy-pass` dan `hop-token` di volume state (0600).
2. Child **egress** dijalankan. `entrypoint.sh`:
   - menulis `upstreams.json` (satu upstream SOCKS5 `masque-1`),
   - menulis `egress-state.json` dengan health `degraded` (registry burnt
     dan epoch lama dipertahankan),
   - menjalankan `control.py` di foreground.
3. Child **front** dijalankan. Front sudah listen di `:1080`, tetapi
   koneksi gagal selama tunnel belum sehat (fail-closed).
4. `control.py` reconcile: cek proses usque dan trace `warp=on` lewat
   SOCKS. Bila config belum ada (boot pertama), registrasi identitas WARP
   baru. Bila tunnel mati, restart proses; setelah gagal beruntun,
   registrasi identitas baru.
5. Supervisor menunggu `/healthz` egress 200, lalu menjalankan
   **autosetup**: discovery 9Router → login → pool `ocproxyhop`
   (Active + Strict) → bind provider OpenCode → test pool → API key
   guard → smoke.
6. **Guard** dimulai, lalu **sync** model/header langsung sekali dan
   diulang tiap interval.

## 3. Alur koneksi OpenCode

1. Tool klien memanggil 9Router. 9Router memilih provider OpenCode Free.
2. Karena provider itu punya `proxyPoolId`, 9Router membuka koneksi ke
   pool `http://ocproxyhop:<pass>@ocproxyhop:1080`.
3. Front proxy memeriksa auth, lalu membuka SOCKS5 ke
   `127.0.0.1:40000` (usque) dan meneruskan target asli (hostname tetap
   diteruskan; DNS diselesaikan di sisi egress).
4. usque membawa paket lewat tunnel MASQUE ke WARP; egress keluar dari
   alamat WARP (IPv6).
5. Relay menutup tunnel bila **epoch** berubah (hop) atau idle 10 menit,
   supaya koneksi lama tidak terus memakai IP lama.
6. Saat egress melaporkan `degraded` (hop/repair), front menahan CONNECT
   baru sampai `FRONT_GRACE_S` detik (default 20). Bila tunnel siap lebih
   cepat request diteruskan; bila tidak, hasilnya tetap 502 fail-closed.
   Stream yang sudah berjalan saat usque di-restart tetap terputus.

Provider 9Router lain tidak punya `proxyPoolId`, jadi tetap direct.
`strictProxy: true` berarti bila proxy gagal, request OpenCode Free
gagal — bukan jatuh ke IP asli.

## 4. Deteksi kuota dan hop

Sinyal utama:

- **Polling request-details** dashboard 9Router. Error baru dari request
  user memicu probe klasifikasi cepat.
- **Probe berkala** ke `/v1/chat/completions` dengan model free yang
  tersedia. Probe memakai kuota, jadi intervalnya adaptif (600 → 1800
  detik) dan dibatasi 40/hari UTC.

Klasifikasi penting:

| Kelas | Arti | Aksi |
|---|---|---|
| `ok` | 200 | reset streak |
| `limit` / `quota` | 429, `FreeUsageLimitError`, quota | hop |
| `rate` | 429 generik / per-menit | tunggu, probe ulang, hop hanya bila bertahan |
| `proxy` | `strictProxy` gagal | hop boleh, periksa pool |
| `gate` | `FreeTierError` / khusus OpenCode | jangan hop |
| `unavailable` | model mati | coba model free lain, jangan hop |
| `auth` | 401/403 | jangan hop |
| `upstream` | 5xx/timeout | backoff, jangan hop |

Hop (`POST /hop`, bearer `HOP_TOKEN`):

1. Backup `masque/config.json`; catat IP dan `/64` lama.
2. `usque register -a` ke config staging. Tolak bila `/64` device sama
   (kecuali percobaan terakhir).
3. Pasang config baru, restart usque, trace lewat SOCKS.
4. Sukses hanya bila trace `warp=on`/`plus`, IP baru berbeda `/64` dari
   lama, dan bucket baru tidak ada di registry burnt.
5. Tandai bucket lama burnt sampai `back_at` upstream atau reset ±01:05
   UTC, naikkan **epoch**, simpan state.
6. Gagal di langkah mana pun: kembalikan config lama dan restart usque.

Guard lalu probe ulang ±15 detik. Limit lagi = bucket baru spent; guard
berburu hop berikutnya (maks 6, jeda 12 detik). Setelah 15 hop gagal
beruntun ia pause 3 menit dan log alasannya.

**Batas:** kuota free dihitung per blok egress (IPv6 `/64`, IPv4 per
alamat). Hop tidak menolong bila semua bucket yang didapat sudah spent,
atau bila limit sebenarnya terikat sesi/fingerprint. Tidak ada klaim
bahwa rotasi IP pasti melewati limit.

## 5. Sinkron model dan header

Katalog upstream dibaca dari
`https://opencode.ai/zen/v1/models` dengan header
`x-opencode-client: desktop` dan User-Agent klien OpenCode (Cloudflare
menolak request tanpa User-Agent). Request ini **direct** dan hanya membawa
metadata, bukan traffic user; tujuannya supaya sync tetap jalan saat
tunnel sedang dirotasi.

Filter yang dipakai sama dengan resolver 9Router: id berakhiran `-free`
atau `big-pickle`, dan `deepseek-v4-flash-free` dikecualikan karena sudah
mati di upstream. Katalog kosong dianggap error (schema berubah / diblokir),
bukan "semua model dihapus", supaya sync tidak menghapus baris yang masih
valid.

Penulisan ke 9Router:

- Model ditulis lewat `POST /api/models/custom` (bukan catalog-sync).
- Hanya baris `providerAlias: oc`, `type: llm` yang pernah ditambahkan
  program ini yang dihapus. Baris buatan user tidak disentuh.
- Header `x-opencode-client: desktop` ditulis lewat
  `PUT /api/providers/opencode/overrides`, dengan mempertahankan override
  lain milik user. Nama header dicocokkan tanpa membedakan huruf besar/kecil
  supaya tidak muncul dua entri yang saling menimpa.

State kepemilikan disimpan di `<state>/opencode-sync.json`.

## 6. Watchdog pool

Setiap 300 detik guard login dashboard dan memeriksa:

- pool ada dan Active,
- `strictProxy` ON,
- URL pool cocok dengan kredensial/host saat ini,
- binding `providerStrategies.opencode.proxyPoolId` menunjuk pool ini.

Pool non-aktif atau strict mati = potensi bocor direct. Watchdog
mengaktifkan ulang dan memperbaiki binding. Bila test pool tetap gagal
sesudah hop, pool **tetap** Active + Strict: request gagal 502, bukan
keluar direct.

## 7. State dan file runtime

Semua di volume `/var/lib/ocproxyhop`:

| Path | Isi |
|---|---|
| `proxy-pass`, `hop-token` | secret front/control (0600) |
| `warp/masque/config.json` | registrasi usque (jangan dicetak) |
| `warp/masque/usque.log` | log tunnel |
| `warp/upstreams.json` | dokumen upstream untuk front |
| `warp/egress-state.json` | health, IP, epoch, registry burnt |
| `guard/state.json` | state probe/burnt/hop guard |
| `autosetup-state.json`, `guard-api-key.json` | hasil setup 9Router |
| `opencode-sync.json` | baris model/header yang dikelola |
| `supervisor-heartbeat` | healthcheck (tanpa password) |

Registry burnt dibatasi 400 entri dan kedaluwarsa di reset harian.
Epoch naik setiap hop/identitas baru; front memakainya untuk memutus
tunnel lama.

## 8. Kenapa WARP MASQUE

- WARP memberi alamat egress yang bisa diperbarui dengan registrasi baru,
  tanpa perlu VPN pihak ketiga.
- MASQUE berjalan di userspace lewat `usque`; tidak perlu TUN,
  `NET_ADMIN`, atau `--privileged`. Cocok untuk container biasa.
- Default HTTP/3 (UDP/443). Untuk jaringan yang memblokir UDP, `usque`
  bisa dipaksa HTTP/2 lewat TCP/443 (`MASQUE_HTTP2=1`). Bila jaringan
  memaksa HTTP proxy, `masque_shim.py` menulis ulang CONNECT ke endpoint
  MASQUE dan meneruskan lewat proxy tersebut.
- Komponen lain (Tor, WireGuard/wgcf, proxy custom, multi-instance)
  dihapus dari v1 karena menambah jalur yang sulit diverifikasi dan
  menyamarkan kegagalan. Satu jalur yang gagal keras lebih aman.

## 9. Risiko dan batas yang dinyatakan

- Ini alat untuk melewati limit gratis; bisa melanggar ToS OpenCode.
- WARP adalah layanan Cloudflare; ketersediaan dan kebijakannya di luar
  kendali proyek ini.
- API dashboard 9Router bisa berubah antar versi. Versi yang diuji:
  0.5.123. Perubahan API membuat autosetup/sync/watchdog gagal keras;
  chat tetap fail-closed.
- `usque` ter-pin versi + SHA-256. Update manual, tidak auto-download.
- Image tidak otomatis memberi jaminan `warp=on`; jaringan yang memblokir
  UDP dan TCP 443 sekaligus tidak bisa dipakai.
- Bukti runtime harus dilakukan di mesin dengan Docker + akses WARP;
  repo ini hanya membuktikan unit test dan logika.
