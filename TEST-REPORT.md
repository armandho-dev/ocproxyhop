# Laporan tes ocproxyhop v1 (WARP-only)

Tanggal: 2026-12-02. Dokumen ini sengaja pendek: status yang berlaku
sekarang, bukti yang ada, dan hal yang **belum** dibuktikan.

## 1. Status saat ini

| Pemeriksaan | Hasil |
|---|---|
| `gofmt -l cmd internal` | bersih |
| `go vet ./...` | lolos |
| `go test ./...` | **51 test hijau** |
| `python3 -m unittest discover -s tests` | **93 test hijau** |
| `python3 -m py_compile` (egress, control, shim, guard) | lolos |
| `sh -n` (entrypoint, diagnose) | lolos |
| Build image Docker | **belum** (tidak ada Docker di mesin ini) |
| Rantai live 9Router → WARP → opencode.ai | **belum** untuk kode ini |

Tes Go mencakup: config/discovery, client + autosetup 9Router (mock),
front proxy SOCKS5/HTTP CONNECT/auth/relay/epoch/fail-closed,
siklus hidup supervisor, dan sync model/header (mock dashboard +
upstream).

Tes Python mencakup: guard (klasifikasi 429/limit/rate/proxy/gate/
unavailable/auth/upstream), keputusan hop + burnt registry, watchdog
pool/binding, persistence state, egress MASQUE (config `/64`, hop,
rollback, repair, registry burnt), dan shim CONNECT.

## 2. Bukti historis (sebelum penyederhanaan)

Bukti berikut berasal dari implementasi multi-egress/varian sebelumnya
dan **tidak otomatis berlaku** untuk kode WARP-only sekarang. Dipakai
sebagai petunjuk, bukan klaim akhir:

- 9Router 0.5.123: login cookie, Proxy Pools, test pool, binding
  `providerStrategies.opencode.proxyPoolId`, API key, custom models, dan
  provider overrides sudah dicocokkan dengan API asli.
- WARP MASQUE lewat `usque`: trace `warp=on`, registrasi ulang mengubah
  `/64`, dan hop dengan verifikasi egress pernah terbukti di VM.
- Pool auto-register + test 200 + strictProxy + pemulihan pool oleh
  watchdog pernah terbukti terhadap 9Router 0.5.123.
- Fail-closed: front proxy dimatikan → chat 502
  `Proxy required but failed (strictProxy=true)`, bukan direct.

Yang tidak boleh diklaim dari bukti lama: build image saat ini, perilaku
kode Go/Python setelah rewrite, dan chat 200 sesudah hop di jaringan
nyata.

## 3. Yang wajib diuji sekali di mesin dengan Docker

Urutan ini adalah acceptance test minimum:

1. **Build + start**
   ```bash
   cp .env.proxy.example .env   # isi ROUTER_PASSWORD
   docker compose -f docker-compose.proxy.yml up -d --build
   docker compose -f docker-compose.proxy.yml logs -f
   ```
   Harapan: container `healthy`; log menunjukkan discovery 9Router,
   `egress_health healthy`, autosetup `ready`, lalu `watchdog_ok`.

2. **Tunnel WARP**
   ```bash
   ./scripts/diagnose-egress.sh docker
   ```
   Harapan: vonis D, trace `warp=on`, IP egress IPv6. Bila vonis A
   (UDP diblokir), set `MASQUE_HTTP2=1` lalu ulangi.

3. **Pool dan binding**
   Dashboard 9Router → Proxy Pools: `ocproxyhop` Active ON, Strict Proxy
   ON, test 200, hanya ter-bind ke OpenCode Free.

4. **Front proxy**
   ```bash
   docker exec ocproxyhop sh -c \
     'curl -s -x http://127.0.0.1:1080 -U "$PROXY_USER:$PROXY_PASS" \
      https://www.cloudflare.com/cdn-cgi/trace' | grep -E 'warp=|ip='
   ```
   Harapan: `warp=on`.

5. **Sinkron model + header**
   Dashboard 9Router → Models: model `oc/*-free` aktif muncul. Cek
   provider OpenCode → override header berisi
   `x-opencode-client: desktop`. Log `[opencode-sync]` tidak error.

6. **Hop nyata**
   Chat sampai 429 `FreeUsageLimitError`, catat `back_at`. Tunggu guard
   atau jalankan hop manual:
   ```bash
   docker exec ocproxyhop sh -c \
     'curl -s -X POST http://127.0.0.1:18080/hop \
      -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)" \
      -H "Content-Type: application/json" -d "{\"reason\":\"manual\"}"'
   ```
   Harapan: respons `ok:true`, `old_prefix` ≠ `new_prefix`, trace
   `warp=on` di IP baru, lalu chat berikutnya 200 (bukan 429/502).

7. **Fail-closed**
   Hentikan usque di dalam container (control akan mencoba repair).
   Selama tunnel mati, chat OpenCode Free harus 502 — tidak boleh sukses
   dari IP asli. Setelah tunnel pulih, chat kembali normal.

8. **Restart persistence**
   `docker compose restart ocproxyhop`. Registry burnt, token, dan hasil
   autosetup harus bertahan; egress boleh degraded sebentar lalu pulih.

## 4. Batas yang diketahui

- Kuota free dihitung per blok egress (IPv6 `/64`). Hop hanya menolong
  bila mendarat di bucket yang belum spent hari itu; reset ±01:05 UTC.
- Limit yang terikat sesi/fingerprint tidak bisa diperbaiki dengan
  rotasi IP. Guard akan berhenti setelah batas hop dan log alasannya.
- Jaringan yang memblokir UDP dan TCP 443 sekaligus tidak bisa dipakai.
- API dashboard 9Router dapat berubah. Versi yang dicocokkan: 0.5.123.
  Perubahan API membuat autosetup/sync/watchdog gagal keras; chat tetap
  fail-closed.
- Tidak ada Docker/IPv6 lokal di repo ini, jadi verifikasi runtime harus
  dilakukan di mesin pengguna/CI dengan akses WARP.
