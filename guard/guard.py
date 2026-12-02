#!/usr/bin/env python3
"""ocproxyhop guard — pengawas limit OpenCode Free lewat 9Router.

Cara kerja (dan batasannya, jujur):
  Guard TIDAK bisa melihat request user secara real-time, karena 9Router
  ori tidak kita fork dan tidak ada hook event yang diekspos ke luar.
  Sinyal yang tersedia: PROBE berkala dan polling request-details
  dashboard 9Router. Guard mengirim satu request kecil ke 9Router
  /v1/chat/completions dengan model OpenCode Free. Kalau responnya
  menunjukkan limit (HTTP 429 / "free limit" / quota), guard meminta
  control endpoint internal melakukan hop (registrasi identitas WARP
  MASQUE baru), lalu probe ulang untuk memverifikasi egress baru.

  Konsekuensi probe: probe itu sendiri memakai kuota gratis. Karena itu
  interval default dibuat longgar (600 detik) dan bisa dimatikan
  (PROBE_ENABLED=false) kalau user lebih suka hop manual:
      docker exec ocproxyhop sh -c \\
        'curl -X POST http://127.0.0.1:18080/hop \\
         -H "Authorization: Bearer $(cat /var/lib/ocproxyhop/hop-token)"'

Klasifikasi respon probe:
  - ok        : HTTP 200 -> tidak ada aksi, reset penghitung gagal.
  - limit     : HTTP 429 / FreeUsageLimitError / quota
                -> picu hop (dengan cooldown + backoff + batas gagal).
  - proxy     : "Proxy required but failed (strictProxy=true)"
                -> hop boleh dicoba (bisa memulihkan tunnel mati),
                   tapi periksa juga pool di dashboard.
  - gate      : FreeTierError / "can only be used from within OpenCode"
                -> rotasi IP tidak memperbaiki; log error, JANGAN hop.
  - unavailable: HTTP 400/404 "Model is unavailable" /
                ModelProtocolUnsupported / model tidak ditemukan
                -> model itu sedang tidak bisa dipakai; coba model
                   free berikutnya (dan varian stream:true), JANGAN hop.
                   (Lineup model free berputar: model default lama
                   bisa mati sewaktu-waktu — terverifikasi 2026-12-01,
                   oc/deepseek-v4-flash-free membalas 400 unavailable
                   dan tidak ada lagi di /v1/models.)
  - auth      : HTTP 401/403 -> masalah API key/password, JANGAN hop.
  - upstream  : HTTP 5xx / timeout / error jaringan -> backoff, JANGAN hop
                (hop tidak memperbaiki server yang down).
  - unknown   : lainnya -> log saja, jangan hop.

Hanya stdlib. Tidak ada secret yang di-hardcode: API key 9Router dan
token hop dibaca dari environment.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

# --------------------------------------------------------------------------
# Konfigurasi (semua dari env, lihat .env.proxy.example)
# --------------------------------------------------------------------------


@dataclass
class Config:
    router_base: str = "http://9router:20128"
    router_api_key: str = ""
    # Kosong = auto-discover dari /v1/models tiap siklus probe, dengan
    # fallback antar-model (lihat probe_with_fallback). Diisi hanya bila
    # user mau memprioritaskan satu model tertentu.
    probe_model: str = ""
    probe_enabled: bool = True
    probe_interval_s: int = 600
    # Probe lewat jalur proxy yang hang bisa memakan ~70 dtk di sisi
    # 9Router/wreq-js (teramati di uji VM 2026-12-01); 120 dtk memberi
    # ruang supaya vonis proxy/limit sempat kembali, bukan timeout lokal.
    probe_timeout_s: int = 120
    hop_url: str = "http://127.0.0.1:18080/hop"
    hop_token: str = ""
    hop_timeout_s: int = 480
    cooldown_s: int = 75          # jeda minimum antar hop (dari zen_guard openhop)
    backoff_s: int = 180          # jeda setelah hop gagal / upstream error
    max_failed_hops: int = 15     # batas hop gagal beruntun sebelum berhenti
    health_interval_s: int = 30
    # ip_probe: setelah hop, probe lagi cepat untuk memverifikasi egress
    # baru tidak spent — bukan menunggu interval penuh 600 dtk.
    # openhop memprobe segera sesudah rotasi (jeda ~3 dtk untuk tunnel
    # lama tertutup); 15 dtk memberi ruang tunnel baru settle.
    reprobe_after_hop_s: int = 15
    # Egress spent yang kuotanya kembali dalam jendela ini ditunggu,
    # bukan dilewati (openhop WAIT_FOR_BACK_SECONDS=150).
    wait_for_back_s: int = 150
    # Limit yang muncul lagi dalam jendela ini sesudah hop sukses =
    # egress baru ternyata spent ("rewall"): cooldown dipersingkat ke
    # hunt_gap supaya perburuan alamat berikutnya cepat
    # (openhop REWALL_SECONDS=180, HUNT_GAP_SECONDS=12).
    rewall_s: int = 180
    hunt_gap_s: int = 12
    max_hunt_hops: int = 6       # hop maks per siklus perburuan
    hunt_settle_s: int = 3       # jeda settle tunnel baru sebelum reprobe
    # v4: probe adaptif + anggaran harian. Probe adalah request chat
    # asli dan ikut mengonsumsi kuota bucket (openhop membatasi
    # ip_probe 40/hari). Interval dasar memanjang saat sehat
    # (ok_streak) sampai probe_interval_max_s, dan jumlah probe
    # per hari UTC dibatasi probe_daily_budget (0 = tanpa batas).
    probe_interval_max_s: int = 1800
    probe_daily_budget: int = 40
    # v4: watchdog Proxy Pool 9Router. Pool yang ter-deactivate
    # (test gagal) membuat binding bocor direct diam-diam —
    # strictProxy hanya melindungi saat pool isActive:true
    # (terverifikasi live v2). Watchdog memverifikasi + memperbaiki
    # pool/binding berkala lewat API dashboard 9Router.
    watchdog_enabled: bool = True
    watchdog_interval_s: int = 300
    # v4: polling request-details 9Router sebagai pemicu probe cepat.
    # Record error user baru -> probe klasifikasi segera (deteksi
    # wall ~35 dtk, bukan 600). API me-redact body error, jadi logs
    # hanya pemicu — probe yang membedakan 429/502/403.
    logs_poll_enabled: bool = True
    logs_poll_interval_s: int = 20
    router_password: str = ""     # password dashboard (INITIAL_PASSWORD)
    pool_name: str = "ocproxyhop"
    expected_proxy_url: str = ""  # http://user:pass@ocproxyhop:1080
    state_file: str = "/var/lib/ocproxyhop/guard/state.json"

    @classmethod
    def from_env(cls) -> "Config":
        def _int(name: str, default: int) -> int:
            try:
                return int(os.environ.get(name, "") or default)
            except ValueError:
                return default

        return cls(
            router_base=os.environ.get("ROUTER_BASE", cls.router_base).rstrip("/"),
            router_api_key=os.environ.get("NINE_ROUTER_API_KEY", ""),
            probe_model=os.environ.get("PROBE_MODEL", cls.probe_model),
            probe_enabled=os.environ.get("PROBE_ENABLED", "true").lower() != "false",
            probe_interval_s=_int("PROBE_INTERVAL_S", cls.probe_interval_s),
            probe_timeout_s=_int("PROBE_TIMEOUT_S", cls.probe_timeout_s),
            hop_url=os.environ.get("HOP_URL", cls.hop_url),
            hop_token=os.environ.get("HOP_TOKEN", ""),
            hop_timeout_s=_int("HOP_TIMEOUT_S", cls.hop_timeout_s),
            cooldown_s=_int("HOP_COOLDOWN_S", cls.cooldown_s),
            backoff_s=_int("HOP_BACKOFF_S", cls.backoff_s),
            max_failed_hops=_int("MAX_FAILED_HOPS", cls.max_failed_hops),
            health_interval_s=_int("HEALTH_INTERVAL_S", cls.health_interval_s),
            reprobe_after_hop_s=_int("REPROBE_AFTER_HOP_S", cls.reprobe_after_hop_s),
            wait_for_back_s=_int("WAIT_FOR_BACK_S", cls.wait_for_back_s),
            rewall_s=_int("REWALL_S", cls.rewall_s),
            hunt_gap_s=_int("HUNT_GAP_S", cls.hunt_gap_s),
            max_hunt_hops=_int("MAX_HUNT_HOPS", cls.max_hunt_hops),
            hunt_settle_s=_int("HUNT_SETTLE_S", cls.hunt_settle_s),
            probe_interval_max_s=_int("PROBE_INTERVAL_MAX_S", cls.probe_interval_max_s),
            probe_daily_budget=_int("PROBE_DAILY_BUDGET", cls.probe_daily_budget),
            watchdog_enabled=os.environ.get("WATCHDOG_ENABLED", "true").lower() != "false",
            watchdog_interval_s=_int("WATCHDOG_INTERVAL_S", cls.watchdog_interval_s),
            logs_poll_enabled=os.environ.get("LOGS_POLL_ENABLED", "true").lower() != "false",
            logs_poll_interval_s=_int("LOGS_POLL_INTERVAL_S", cls.logs_poll_interval_s),
            router_password=os.environ.get("ROUTER_PASSWORD", ""),
            pool_name=os.environ.get("POOL_NAME", cls.pool_name),
            expected_proxy_url=os.environ.get("EXPECTED_PROXY_URL", ""),
            state_file=(os.environ.get("GUARD_STATE_FILE")
                        or (os.path.join(os.environ["OC_PROXYHOP_STATE_DIR"],
                                         "guard", "state.json")
                            if os.environ.get("OC_PROXYHOP_STATE_DIR", "").strip()
                            else cls.state_file)),
        )


# --------------------------------------------------------------------------
# Klasifikasi respon (murni, mudah diuji)
# --------------------------------------------------------------------------

# Kelas QUOTA (kuota free harian habis -> hop): penanda kuat spesifik
# free/quota, termasuk pola wall zen_guard openhop (credits exhausted,
# resource_exhausted, exceeded your current quota, free-tier usage
# limit, usage limit reached). Kelas RATE (pembatas per-menit generik
# -> tunggu + probe ulang, hop hanya bila bertahan): pola rate tanpa
# penanda free. "limit" dipertahankan sebagai nama kelas quota untuk
# kompatibilitas verdict lama; "quota" diterima sebagai alias.
QUOTA_PATTERNS = (
    "freeusagelimiterror",
    "free usage limit",
    "free usage exceeded",
    "free limit",
    "free-limit",
    "provider.free-limit",
    "insufficient_quota",
    "quota exceeded",
    "quota_exceeded",
    "exceeded your current quota",
    "credits exhausted",
    "resource_exhausted",
    "free-tier usage limit",
    "usage limit reached",
    "used today's free messages",
)

RATE_PATTERNS = (
    "rate limit",
    "rate_limit",
    "ratelimit",
    "too many requests",
    "limit reached",
)

LIMIT_PATTERNS = QUOTA_PATTERNS + RATE_PATTERNS + ("usage limit",)

# Gate bentuk-request OpenCode: rotasi IP tidak akan memperbaiki ini.
GATE_PATTERNS = (
    "freetiererror",
    "can only be used from within opencode",
)

# Model tidak tersedia / tidak mendukung protokol chat: ganti model
# probe, JANGAN hop (rotasi IP tidak memperbaiki model).
MODEL_PATTERNS = (
    "modelprotocolunsupported",
    "model does not support",
    "model is unavailable",
    "model not found",
    "no such model",
)

# Proxy WARP gagal di sisi 9Router (strictProxy): periksa container /
# pool, hop boleh dicoba (bisa memulihkan tunnel yang mati).
PROXY_PATTERNS = (
    "proxy required but failed",
    "proxy required but none resolved",
)

# Model free sedang tidak bisa dipakai (lineup berputar / protokol
# beda per model): bukan sinyal limit, bukan alasan hop. Guard mencoba
# model berikutnya; hop tidak akan menghidupkan model yang mati.
UNAVAILABLE_PATTERNS = (
    "model is unavailable",
    "model is not available",
    "modelprotocolunsupported",
    "does not support this protocol",
    "model_not_found",
    "model not found",
    "no such model",
    "unknown model",
)


# Pola limit KUAT: cukup spesifik untuk dipercaya bahkan di body 200
# (respon streaming SSE bisa berstatus 200 tapi memuat event error limit).
STRONG_LIMIT_PATTERNS = (
    "freeusagelimiterror",
    "free usage limit",
    "free usage exceeded",
    "provider.free-limit",
    "insufficient_quota",
    "quota exceeded",
    "quota_exceeded",
    "exceeded your current quota",
    "credits exhausted",
    "resource_exhausted",
    "free-tier usage limit",
    "usage limit reached",
)


def classify_response(status: int, body: str) -> str:
    """Klasifikasikan respon probe 9Router.

    Return salah satu: "ok", "limit" (kelas quota: kuota free
    habis -> hop), "rate" (pembatas per-menit generik -> tunggu +
    probe ulang dulu), "proxy", "gate", "unavailable", "auth",
    "upstream", "unknown". Deteksi dari status HTTP + substring body
    (envelope error persis ke client tidak diasumsikan — lihat riset
    API 9Router 2026-12-01: upstream memakai FreeUsageLimitError/429,
    9Router memetakan ke rate_limit_error/rate_limit_exceeded).

    HTTP 200 tidak otomatis "ok": varian stream:true membalas 200
    dengan event error di body SSE. Pola limit kuat di body 200 yang
    juga memuat penanda error tetap diklasifikasikan limit.
    """
    text = (body or "").lower()
    # Gate/proxy SEBELUM 401: 401 ber-body gate/proxy bukan auth murni
    # (urutan lama salah kelas untuk kasus itu).
    if any(p in text for p in GATE_PATTERNS):
        return "gate"
    if any(p in text for p in PROXY_PATTERNS):
        return "proxy"
    if status == 401:
        return "auth"
    if status == 200:
        if "error" in text and any(p in text for p in STRONG_LIMIT_PATTERNS):
            return "limit"
        return "ok"
    # Quota (penanda kuat) menang atas rate: "FreeUsageLimitError:
    # Rate limit exceeded" adalah kuota harian, bukan RPM.
    if any(p in text for p in QUOTA_PATTERNS):
        return "limit"
    if status == 429 or "status=429" in text:
        # 429 berteks rate generik = pembatas per-menit; 429 tanpa
        # teks rate di jalur free diperlakukan quota (envelope
        # 9Router untuk FreeUsageLimitError bisa kosong).
        return "rate" if any(p in text for p in RATE_PATTERNS) else "limit"
    if any(p in text for p in RATE_PATTERNS):
        return "rate"
    if status in (400, 404) and any(p in text for p in UNAVAILABLE_PATTERNS):
        return "unavailable"
    if status == 403:
        if any(p in text for p in ("just a moment", "attention required",
                                    "cf-chl", "challenge-platform",
                                    "cloudflare")):
            return "blocked"
        return "auth"
    if status >= 500 or status == 0:
        return "upstream"
    return "unknown"


# --------------------------------------------------------------------------
# Keputusan hop (murni, mudah diuji dengan clock palsu)
# --------------------------------------------------------------------------


def next_free_reset(now: float | None = None) -> float:
    """Reset harian kuota free: 01:05 UTC hari ini, atau besok bila sudah lewat.

    Counter OpenCode reset antara 00:00 dan 01:00 UTC. Memakai hari yang sama
    (bukan selalu besok) penting: registry burnt tidak boleh hidup 24 jam lebih
    lama hanya karena hop terjadi sesudah tengah malam UTC.
    """
    import calendar
    now = time.time() if now is None else now
    tm = time.gmtime(now)
    ts = calendar.timegm((tm.tm_year, tm.tm_mon, tm.tm_mday, 1, 5, 0, 0, 0, 0))
    return ts if ts > now else ts + 86400


@dataclass
class HopState:
    last_hop_at: float = 0.0
    last_failure_at: float = 0.0
    failed_hops: int = 0
    total_hops: int = 0
    # v3: burnt {prefix: until_epoch} — kedaluwarsa di reset harian.
    # burnt_prefixes (list v2) dipertahankan sebagai cermin untuk
    # kompatibilitas baca, dimigrasi ke burnt_until saat load.
    burnt_until: dict = field(default_factory=dict)
    burnt_prefixes: list = field(default_factory=list)
    last_ok_hop_at: float = 0.0
    spent_streak: int = 0
    pause_until: float = 0.0
    current_canon: str = ""
    # v4: probe adaptif + anggaran + watchdog.
    ok_streak: int = 0
    probes_today: int = 0
    probe_day: str = ""            # tanggal UTC "YYYY-MM-DD" anggaran probe
    watchdog_degraded: bool = False
    last_watchdog_at: float = 0.0
    seen_error_ids: list = field(default_factory=list)
    last_probe_end_at: float = 0.0
    # Dedup streak per egress (hop_since_limit: hop sukses sejak verdict
    # limit terakhir) dan model error user terakhir dari logs. equal back_at
    # across egresses is the normal daily reset, never evidence of session
    # binding, so it does not stop the hunt.
    hop_since_limit: bool = False
    last_limit_at: float = 0.0
    streak_canon: str = ""
    last_user_error_model: str = ""

    def prune_burnt(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self.burnt_until = {k: float(v) for k, v in self.burnt_until.items()
                            if float(v or 0) > now}
        self.burnt_prefixes = list(self.burnt_until.keys())[-200:]

    def mark_burnt(self, prefix: str, until: float | None = None,
                   now: float | None = None) -> None:
        now = time.time() if now is None else now
        if not prefix:
            return
        self.prune_burnt(now)
        expiry = next_free_reset(now)
        if until and now < float(until) <= expiry + 3600:
            expiry = float(until)
        self.burnt_until.pop(prefix, None)
        self.burnt_until[prefix] = expiry
        self.burnt_until = dict(list(self.burnt_until.items())[-200:])
        self.burnt_prefixes = list(self.burnt_until.keys())

    def is_burnt(self, prefix: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return float(self.burnt_until.get(prefix, 0) or 0) > now

    def to_dict(self) -> dict:
        return {
            "last_hop_at": self.last_hop_at,
            "last_failure_at": self.last_failure_at,
            "failed_hops": self.failed_hops,
            "total_hops": self.total_hops,
            "burnt_until": self.burnt_until,
            "burnt_prefixes": self.burnt_prefixes[-200:],
            "last_ok_hop_at": self.last_ok_hop_at,
            "spent_streak": self.spent_streak,
            "pause_until": self.pause_until,
            "current_canon": self.current_canon,
            "ok_streak": self.ok_streak,
            "probes_today": self.probes_today,
            "probe_day": self.probe_day,
            "watchdog_degraded": self.watchdog_degraded,
            "last_watchdog_at": self.last_watchdog_at,
            "seen_error_ids": self.seen_error_ids[-50:],
            "last_probe_end_at": self.last_probe_end_at,
            "hop_since_limit": self.hop_since_limit,
            "last_limit_at": self.last_limit_at,
            "streak_canon": self.streak_canon,
            "last_user_error_model": self.last_user_error_model,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "HopState":
        burnt_until = {}
        raw = d.get("burnt_until")
        if isinstance(raw, dict) and raw:
            burnt_until = {str(k): float(v or 0) for k, v in raw.items()}
        else:
            # Migrasi v2: list prefix tanpa kedaluwarsa -> reset berikutnya.
            reset = next_free_reset()
            burnt_until = {str(p): reset for p in (d.get("burnt_prefixes") or []) if p}
        st = cls(
            last_hop_at=float(d.get("last_hop_at", 0.0)),
            last_failure_at=float(d.get("last_failure_at", 0.0)),
            failed_hops=int(d.get("failed_hops", 0)),
            total_hops=int(d.get("total_hops", 0)),
            burnt_until=burnt_until,
            last_ok_hop_at=float(d.get("last_ok_hop_at", 0.0)),
            spent_streak=int(d.get("spent_streak", 0)),
            pause_until=float(d.get("pause_until", 0.0)),
            current_canon=str(d.get("current_canon", "")),
            ok_streak=int(d.get("ok_streak", 0)),
            probes_today=int(d.get("probes_today", 0)),
            probe_day=str(d.get("probe_day", "")),
            watchdog_degraded=bool(d.get("watchdog_degraded", False)),
            last_watchdog_at=float(d.get("last_watchdog_at", 0.0)),
            seen_error_ids=[str(x) for x in (d.get("seen_error_ids") or [])][-50:],
            last_probe_end_at=float(d.get("last_probe_end_at", 0.0)),
            hop_since_limit=bool(d.get("hop_since_limit", False)),
            last_limit_at=float(d.get("last_limit_at", 0.0)),
            streak_canon=str(d.get("streak_canon", "")),
            last_user_error_model=str(d.get("last_user_error_model", "")),
        )
        st.prune_burnt()
        return st


def decide_hop(classification: str, state: HopState, cfg: Config, now: float) -> tuple[bool, str]:
    """Putuskan apakah hop boleh jalan sekarang. Return (boleh, alasan).

    v3 meniru ritme zen_guard openhop: limit yang muncul lagi dalam
    REWALL sesudah hop sukses berarti egress baru spent ("hunting"),
    cooldown dipersingkat ke HUNT_GAP; streak spent mencapai batas
    memicu pause (backoff), bukan hop tanpa henti.
    """
    if classification == "quota":
        classification = "limit"
    if classification not in ("limit", "proxy", "blocked"):
        return False, f"klasifikasi={classification}, bukan limit/proxy/blocked"
    # Latch reset (padanan _note_wall/_end_pause openhop): pause yang
    # kedaluwarsa me-reset counter mekanisme + streak, lalu satu hop
    # percobaan diizinkan. Tanpa ini failed_hops>=15 mengunci hop
    # selamanya selama egress spent (probe tidak pernah ok untuk
    # me-reset latch) — terbukti simulasi RE-audit 2026-12-01.
    if state.pause_until and now >= state.pause_until:
        state.failed_hops = 0
        state.spent_streak = 0
        state.pause_until = 0.0
    if state.pause_until and now < state.pause_until:
        return False, f"pause sesudah streak spent ({int(state.pause_until - now)} dtk lagi)"
    if state.failed_hops >= cfg.max_failed_hops:
        return False, f"hop gagal beruntun sudah {state.failed_hops} (batas {cfg.max_failed_hops})"
    hunting = bool(state.last_ok_hop_at) and (now - state.last_ok_hop_at) <= cfg.rewall_s
    cooldown = cfg.hunt_gap_s if hunting else cfg.cooldown_s
    since_hop = now - state.last_hop_at
    if state.last_hop_at and since_hop < cooldown:
        return False, f"masih cooldown ({int(cooldown - since_hop)} dtk lagi)"
    since_fail = now - state.last_failure_at
    if state.last_failure_at and since_fail < cfg.backoff_s and not hunting:
        return False, f"masih backoff setelah gagal ({int(cfg.backoff_s - since_fail)} dtk lagi)"
    return True, "limit terdeteksi, cooldown/backoff lewat"


def record_hop_result(state: HopState, ok: bool, now: float, old_prefix: str = "",
                      back_at: float | None = None) -> HopState:
    state.last_hop_at = now
    state.total_hops += 1
    if ok:
        state.failed_hops = 0
        state.last_ok_hop_at = now
        state.hop_since_limit = True
        if old_prefix:
            state.mark_burnt(old_prefix, until=back_at, now=now)
    else:
        state.failed_hops += 1
        state.last_failure_at = now
    return state


def adaptive_probe_interval(cfg: Config, ok_streak: int) -> int:
    """Interval probe berikutnya: memanjang saat sehat, hemat kuota.

    Probe adalah request chat asli yang ikut mengonsumsi kuota
    bucket egress — probe terlalu rapat bisa menghabiskan bucket
    yang sedang dijaga. Saat ok beruntun, interval naik bertahap
    (600 -> 900 -> 1200 -> ... maks probe_interval_max_s); streak
    reset begitu ada vonis non-ok, jadi deteksi wall kembali rapat
    sesudah masalah. Trade-off dinyatakan: deteksi wall user bisa
    terlambat sampai interval ini — watchdog pool + reprobe sesudah
    hop menutup sebagian celah itu.
    """
    base = cfg.probe_interval_s
    cap = max(base, cfg.probe_interval_max_s)
    return int(min(cap, base * (1 + 0.5 * max(0, ok_streak))))


def probe_budget_ok(cfg: Config, state: HopState,
                    now: float | None = None,
                    kind: str = "periodic") -> tuple[bool, str]:
    """Anggaran probe periodik harian (PROBE_DAILY_BUDGET).

    Hanya probe periodik idle yang dihitung anggaran. Probe pemicu
    logs_poll (wall user nyata) dan reprobe hunt bebas anggaran —
    anggaran tidak boleh memblokir pemulihan (RE-audit P0: interval
    cap 1800 dtk = 48 siklus/hari > anggaran 40 membuat guard buta
    di sisa hari). Return (boleh, alasan). Menghitung per tanggal
    UTC; hari baru me-reset hitungan. Budget 0 = tanpa batas.
    """
    now = time.time() if now is None else now
    today = time.strftime("%Y-%m-%d", time.gmtime(now))
    if state.probe_day != today:
        state.probe_day = today
        state.probes_today = 0
    if kind != "periodic":
        return True, ""
    if cfg.probe_daily_budget > 0 and state.probes_today >= cfg.probe_daily_budget:
        return False, (f"anggaran probe hari ini habis "
                       f"({state.probes_today}/{cfg.probe_daily_budget}); "
                       "probe lanjut sesudah reset harian 00:00 UTC")
    return True, ""


def _sane_back_at(value: float, now: float) -> float:
    """Jendela kewajaran back_at: tolak <= now-3600 atau > now+26 jam.

    Nilai di luar jendela (mis. tahun "2026.0" dari regex lama, atau
    epoch rusak) dikembalikan 0 = tidak tahu, supaya wait-for-back
    dan perbandingan SAME_BACK tidak bekerja di atas sampah.
    """
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.0
    if now - 3600 < v <= now + 26 * 3600:
        return v
    return 0.0


def _parse_iso_epoch(text: str) -> float:
    """ISO-8601 -> epoch detik. 0 bila gagal."""
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def parse_back_at(body: str, headers: dict | None = None,
                  now: float | None = None) -> float:
    """Epoch kapan kuota egress kembali, dari respon limit. 0 = tidak tahu.

    OpenCode menaruh retryAfterMs di error provider.free-limit
    (back_at = waktu error + retryAfterMs, di jendela 00:00-01:00 UTC
    per alamat). 9Router bisa meneruskan bentuk itu, epoch/ISO di
    back_at, atau header Retry-After (detik maupun HTTP-date);
    semuanya dibaca defensif dan disaring jendela kewajaran
    (_sane_back_at).
    """
    now = time.time() if now is None else now
    text = body or ""
    import re as _re
    m = _re.search(r'"retryAfterMs"\s*:\s*(\d+)', text)
    if m:
        return _sane_back_at(now + int(m.group(1)) / 1000.0, now)
    m = _re.search(r'"retry_after_ms"\s*:\s*(\d+)', text)
    if m:
        return _sane_back_at(now + int(m.group(1)) / 1000.0, now)
    # back_at bentuk string ISO dulu (regex numerik lama menangkap
    # tahun "2026" dari ISO — bug terbukti RE-audit).
    m = _re.search(r'"(?:back_at|backAt|retry_at|reset_at)"\s*:\s*"([^"]+)"', text)
    if m:
        raw = m.group(1).strip()
        iso = _parse_iso_epoch(raw)
        if iso:
            return _sane_back_at(iso, now)
        try:
            val = float(raw)
        except ValueError:
            val = 0.0
        if val:
            return _sane_back_at(val / 1000.0 if val > 1e12 else val, now)
    m = _re.search(r'"(?:back_at|backAt|retry_at|reset_at)"\s*:\s*([\d.]+)', text)
    if m:
        val = float(m.group(1))
        return _sane_back_at(val / 1000.0 if val > 1e12 else val, now)
    m = _re.search(r'"retryAfter"\s*:\s*(\d+)', text)
    if m:
        val = int(m.group(1))
        return _sane_back_at(now + (val / 1000.0 if val > 100000 else val), now)
    raw_retry = str((headers or {}).get("retry-after", "") or "").strip()
    if raw_retry:
        try:
            return _sane_back_at(now + int(raw_retry), now)
        except ValueError:
            pass
        # Bentuk HTTP-date (RFC 9110): "Wed, 21 Oct 2015 07:28:00 GMT".
        try:
            from email.utils import parsedate_to_datetime
            dt = parsedate_to_datetime(raw_retry)
            if dt is not None:
                if dt.tzinfo is None:
                    from datetime import timezone
                    dt = dt.replace(tzinfo=timezone.utc)
                return _sane_back_at(dt.timestamp(), now)
        except Exception:
            pass
    retry = parse_retry_after(headers or {}, cap_s=86400)
    if retry:
        return _sane_back_at(now + retry, now)
    return 0.0


def prefix64(ip: str) -> str:
    """Canon blok limit: IPv4 apa adanya, IPv6 /64, IPv4-mapped di-unmap.

    Identik dengan egress.canon_egress supaya kunci registri burnt
    guard dan egress sama persis (RE-audit P2).
    """
    clean = (ip or "").strip().strip("[]").split("%", 1)[0]
    if not clean:
        return ""
    try:
        import ipaddress
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return clean if ":" not in clean else ":".join(clean.split(":")[:4])
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.version == 4:
        return str(addr)
    import ipaddress
    return str(ipaddress.IPv6Network(f"{addr}/64", strict=False).network_address)


# --------------------------------------------------------------------------
# HTTP helpers (stdlib)
# --------------------------------------------------------------------------


def http_request(method: str, url: str, *, headers: dict | None = None,
                 body: bytes | None = None, timeout: int = 30) -> tuple[int, str, dict]:
    """Return (status, body_text, headers_lowercase). Status 0 = error jaringan."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp.read().decode("utf-8", "replace"), hdrs
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        try:
            return e.code, e.read().decode("utf-8", "replace"), hdrs
        except Exception:
            return e.code, "", hdrs
    except Exception:
        return 0, "", {}


def parse_retry_after(headers: dict, cap_s: int = 1800) -> int:
    """Detik dari header Retry-After (bentuk detik saja; tanggal HTTP diabaikan)."""
    raw = (headers or {}).get("retry-after", "")
    try:
        return max(0, min(int(raw), cap_s))
    except (TypeError, ValueError):
        return 0


DEAD_FREE_MODELS = {"deepseek-v4-flash-free"}


def choose_free_models(model_ids: list[str]) -> list[str]:
    """Urutan kandidat model OpenCode Free dari daftar id /v1/models.

    Prioritas: prefix oc/ dan akhiran -free (urutan upstream dipertahankan),
    lalu oc/ apa pun. Daftar model free berubah mengikuti upstream, jadi
    jangan hardcode daftar — ambil dari /v1/models saat runtime. Model yang
    sudah dinyatakan mati oleh upstream (deepseek-v4-flash-free) dibuang,
    sama seperti filter 9Router.
    """
    oc = [m for m in model_ids if m.startswith("oc/")]
    free = [m for m in oc
            if m.endswith("-free") or m == "oc/big-pickle"]
    free = [m for m in free if m.split("/", 1)[-1] not in DEAD_FREE_MODELS]
    rest = [m for m in oc if m not in free]
    return free + rest


def choose_free_model(model_ids: list[str]) -> str:
    """Kandidat pertama dari choose_free_models, atau "" bila tidak ada."""
    models = choose_free_models(model_ids)
    return models[0] if models else ""


def check_health(cfg: Config) -> bool:
    status, _body, _hdrs = http_request("GET", f"{cfg.router_base}/api/health", timeout=10)
    return status == 200


def fetch_free_models(cfg: Config) -> list[str]:
    """Ambil kandidat model OpenCode Free dari GET /v1/models."""
    headers = {}
    if cfg.router_api_key:
        headers["Authorization"] = f"Bearer {cfg.router_api_key}"
    status, body, _hdrs = http_request("GET", f"{cfg.router_base}/v1/models",
                                       headers=headers, timeout=30)
    if status != 200:
        return []
    try:
        data = json.loads(body)
        ids = [str(m.get("id", "")) for m in data.get("data", []) if isinstance(m, dict)]
    except Exception:
        return []
    return choose_free_models(ids)


def fetch_free_model(cfg: Config) -> str:
    """Kandidat pertama dari fetch_free_models, atau "" bila tidak ada."""
    models = fetch_free_models(cfg)
    return models[0] if models else ""


def probe_opencode_free(cfg: Config, model: str = "",
                        stream: bool = False) -> tuple[str, int, str, int, float]:
    """Satu probe kecil ke OpenCode Free lewat 9Router.

    Return (klasifikasi, status_http, potongan_body, retry_after_detik,
    back_at_epoch).
    Model free punya protokol berbeda-beda (chat/responses/messages,
    sebagian hanya menerima stream) — karena itu pemanggil mencoba
    varian stream bila varian non-stream membalas "unavailable".
    """
    payload = json.dumps({
        "model": model or cfg.probe_model,
        "messages": [{"role": "user", "content": "reply OK"}],
        "stream": stream,
        "max_tokens": 8,
    }).encode()
    headers = {"Content-Type": "application/json",
               # Hint sesi stabil: tanpa ini executor OpenCode 9Router
               # meminting sesi ses_ baru per request. Kuota free yang
               # relevan tetap per-/64, jadi satu nama sesi stabil
               # membuat probe tidak menciptakan sesi baru terus-menerus.
               "x-session-id": "ocproxyhop-probe"}
    if cfg.router_api_key:
        headers["Authorization"] = f"Bearer {cfg.router_api_key}"
    status, body, hdrs = http_request(
        "POST", f"{cfg.router_base}/v1/chat/completions",
        headers=headers, body=payload, timeout=cfg.probe_timeout_s,
    )
    classification = classify_response(status, body)
    back_at = parse_back_at(body, hdrs)
    # Rate generik dengan back_at jauh (>1 jam, menuju reset harian)
    # adalah kuota, bukan RPM: naikkan ke kelas quota ("limit").
    if classification == "rate" and back_at and back_at - time.time() > 3600:
        classification = "limit"
    return (classification, status, body[:500],
            parse_retry_after(hdrs), back_at)


def probe_with_fallback(cfg: Config, candidates: list[str],
                        probe_fn=None) -> tuple[str, int, str, int, str, bool, float]:
    """Probe kandidat model berurutan sampai ada vonis yang bisa dipakai.

    Vonis "unavailable" (model mati / protokol tidak cocok) bukan sinyal
    limit: coba varian stream:true untuk model yang sama, lalu model
    berikutnya. Vonis lain (ok/limit/proxy/gate/auth/upstream/unknown)
    langsung dikembalikan — fallback tidak membakar kuota untuk vonis
    yang sudah jelas. Return (klasifikasi, status, snippet, retry_after,
    model_yang_memberi_vonis, pakai_stream, back_at). Bila semua kandidat
    unavailable, klasifikasinya "unavailable" dan model "".
    """
    if probe_fn is None:
        def probe_fn(model: str, stream: bool):  # noqa: F811
            return probe_opencode_free(cfg, model=model, stream=stream)
    last: tuple[str, int, str, int, float] = ("unknown", 0, "tidak ada kandidat model", 0, 0.0)
    saw_unavailable = False
    for model in candidates:
        for stream in (False, True):
            res = probe_fn(model, stream)
            classification, status, snippet, retry_after = res[:4]
            back_at = float(res[4]) if len(res) > 4 else parse_back_at(snippet)
            last = (classification, status, snippet, retry_after, back_at)
            if classification == "unavailable":
                saw_unavailable = True
                continue
            # 400/404 tanpa pola yang dikenal juga bukan vonis akhir:
            # upstream kadang membalas bad_request generik untuk model
            # yang sedang tidak bisa dipakai. Coba kandidat berikutnya.
            if classification == "unknown" and status in (400, 404):
                continue
            return classification, status, snippet, retry_after, model, stream, back_at
    classification, status, snippet, retry_after, back_at = last
    if saw_unavailable:
        classification = "unavailable"
    return classification, status, snippet, retry_after, "", False, back_at


def request_hop(cfg: Config, payload: dict | None = None) -> tuple[bool, dict]:
    """Minta control endpoint melakukan hop WARP. Return (ok, hasil_json).

    Payload: {"reason": "limit", "back_at": epoch, "spent_streak": n}.
    Control menandai egress lama burnt, mendaftar identitas MASQUE baru,
    dan menolak kandidat yang masih burnt.
    """
    headers = {"Content-Type": "application/json"}
    if cfg.hop_token:
        headers["Authorization"] = f"Bearer {cfg.hop_token}"
    status, body, _hdrs = http_request(
        "POST", cfg.hop_url, headers=headers,
        body=json.dumps(payload or {}).encode(), timeout=cfg.hop_timeout_s,
    )
    try:
        data = json.loads(body) if body else {}
    except json.JSONDecodeError:
        data = {"raw": body[:500]}
    return (status == 200 and bool(data.get("ok"))), data


# --------------------------------------------------------------------------
# Watchdog Proxy Pool 9Router (v4)
#
# Bug nyata yang ditutup: test pool yang gagal menonaktifkan pool
# (isActive:false), dan binding provider yang menunjuk pool non-aktif
# bocor DIRECT diam-diam — strictProxy hanya fail-closed saat pool
# aktif (terverifikasi live 2026-12-01, v2). Setup hanya memverifikasi
# sekali; watchdog ini memverifikasi berkala dan memperbaiki lewat
# API dashboard 9Router yang sama dengan autosetup Go:
#   POST /api/auth/login {password} -> cookie auth_token
#   GET  /api/proxy-pools           -> {proxyPools: [...]}
#   POST /api/proxy-pools           -> 201 {proxyPool: {id}}
#   PUT  /api/proxy-pools/{id}      -> {name,type,proxyUrl,isActive,strictProxy}
#   POST /api/proxy-pools/{id}/test -> {ok,status,error,...}
#   GET/PATCH /api/settings         -> providerStrategies.opencode.proxyPoolId
# Urutan perbaikan yang aman: pool hilang -> buat; konfigurasi salah
# (inactive/strictProxy mati/URL beda) -> PUT perbaiki DULU (menutup
# jendela bocor direct), lalu test; binding salah -> PATCH; test
# gagal -> pool bisa ter-deactivate oleh 9Router, jadi PUT aktifkan
# lagi segera (aktif+strict = fail-closed 502, bukan bocor), picu
# hop, test ulang sekali. Bila tetap gagal: status degraded + log
# keras — tidak pernah diam.
# --------------------------------------------------------------------------


def _proxy_url_key(url: str) -> tuple[str, str, str, str]:
    """(scheme, user, host, port) untuk membandingkan proxyUrl pool."""
    import urllib.parse as _up
    try:
        p = _up.urlsplit(url or "")
        return (p.scheme.lower(), p.username or "",
                (p.hostname or "").lower(), str(p.port or ""))
    except Exception:
        return ("", "", "", "")


def proxy_url_matches(actual: str, expected: str) -> bool:
    """URL pool cocok dengan harapan? Skema http/socks5 di host:port+
    kredensial yang sama diterima keduanya (setup memakai http
    sebagai utama, socks5 fallback sah)."""
    if not expected:
        return True
    a, e = _proxy_url_key(actual), _proxy_url_key(expected)
    if not a[2] or not e[2]:
        return actual == expected
    return a[1:] == e[1:] and a[0] in ("http", "socks5", "https")


def evaluate_pool(pool: dict | None, settings: dict, cfg: Config) -> list[str]:
    """Daftar masalah pool/binding (murni). Kosong = sehat."""
    problems: list[str] = []
    if not pool:
        return ["pool_missing"]
    if pool.get("isActive") is not True:
        problems.append("pool_inactive")
    if pool.get("strictProxy") is not True:
        problems.append("strict_proxy_off")
    if cfg.expected_proxy_url and not proxy_url_matches(
            str(pool.get("proxyUrl", "")), cfg.expected_proxy_url):
        problems.append("proxy_url_mismatch")
    # noProxy yang memuat opencode.ai membuat trafik OpenCode
    # melewati pool (direct) tanpa terdeteksi — pool manual user
    # bisa salah isi di sini.
    raw_noproxy = pool.get("noProxy") or ""
    entries = (raw_noproxy if isinstance(raw_noproxy, list)
               else str(raw_noproxy).split(","))
    for entry in entries:
        e = str(entry).strip().lower()
        if e in ("opencode.ai", "*.opencode.ai", ".opencode.ai", "*") \
                or e.endswith(".opencode.ai"):
            problems.append("noproxy_blocks_opencode")
            break
    opencode_strat = ((settings.get("providerStrategies") or {})
                      .get("opencode") or {})
    bound = opencode_strat.get("proxyPoolId")
    if str(bound or "") != str(pool.get("id", "")):
        problems.append("binding_wrong")
    # rotateStrategy != "none" membuat 9Router MENGABAIKAN binding
    # proxyPoolId dan memilih pool aktif acak (auth.js 0.5.123).
    rotate = opencode_strat.get("rotateStrategy")
    if rotate not in (None, "", "none"):
        problems.append("rotate_strategy_set")
    return problems


class RouterAdmin:
    """Klien API dashboard 9Router (login cookie). Bisa diganti mock di tes."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.cookie = ""

    def login(self) -> bool:
        status, body, hdrs = http_request(
            "POST", f"{self.cfg.router_base}/api/auth/login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"password": self.cfg.router_password}).encode(),
            timeout=15)
        raw = hdrs.get("set-cookie", "")
        self.cookie = raw.split(";")[0] if raw else ""
        try:
            data = json.loads(body) if body else {}
        except json.JSONDecodeError:
            data = {}
        return status == 200 and data.get("success") is True and bool(self.cookie)

    def call(self, method: str, path: str, body: dict | None = None,
             timeout: int = 30) -> tuple[int, dict]:
        headers = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode()
        status, text, _hdrs = http_request(
            method, f"{self.cfg.router_base}{path}",
            headers=headers, body=payload, timeout=timeout)
        if status == 401 and self.login():
            headers["Cookie"] = self.cookie
            status, text, _hdrs = http_request(
                method, f"{self.cfg.router_base}{path}",
                headers=headers, body=payload, timeout=timeout)
        try:
            data = json.loads(text) if text else {}
        except json.JSONDecodeError:
            data = {}
        return status, data if isinstance(data, dict) else {}


def _pool_body(cfg: Config, proxy_url: str) -> dict:
    return {"name": cfg.pool_name, "type": "http", "proxyUrl": proxy_url,
            "noProxy": "localhost,127.0.0.1,.internal",
            "isActive": True, "strictProxy": True}


def watchdog_cycle(cfg: Config, state: HopState, admin=None,
                   hop_fn=None, now: float | None = None) -> dict:
    """Satu siklus watchdog pool. Return {ok, problems, repaired, degraded}.

    admin/hop_fn bisa diinjeksikan untuk tes. Tidak pernah melempar
    exception ke pemanggil: kegagalan API = degraded + log.
    """
    now = time.time() if now is None else now
    state.last_watchdog_at = now
    result = {"ok": False, "problems": [], "repaired": [], "degraded": False}
    if not cfg.router_password:
        result["degraded"] = True
        state.watchdog_degraded = True
        log("error", "watchdog_no_password",
            note="ROUTER_PASSWORD kosong — watchdog pool tidak bisa login "
                 "dashboard. Pool yang ter-deactivate akan bocor direct "
                 "tanpa terdeteksi. Set ROUTER_PASSWORD (= INITIAL_PASSWORD) "
                 "di env guard.")
        save_state(cfg.state_file, state)
        return result
    admin = admin or RouterAdmin(cfg)
    hop_fn = hop_fn or (lambda: request_hop(cfg, {"reason": "proxy"}))
    try:
        if not admin.cookie and not admin.login():
            raise RuntimeError("login dashboard 9Router gagal")
        _s, pools_doc = admin.call("GET", "/api/proxy-pools")
        pool = None
        for p in pools_doc.get("proxyPools", []):
            if isinstance(p, dict) and p.get("name") == cfg.pool_name:
                pool = p
                break
        _s, settings = admin.call("GET", "/api/settings")
        problems = evaluate_pool(pool, settings, cfg)
        result["problems"] = list(problems)
        expected_url = cfg.expected_proxy_url or str((pool or {}).get("proxyUrl", ""))
        if "pool_missing" in problems:
            log("error", "watchdog_pool_missing",
                note=f"pool {cfg.pool_name} tidak ada — binding OpenCode "
                     "Free tanpa pool berarti direct. Membuat ulang pool.")
            s, created = admin.call("POST", "/api/proxy-pools",
                                    _pool_body(cfg, expected_url))
            pool = created.get("proxyPool") or {}
            if s not in (200, 201) or not pool.get("id"):
                raise RuntimeError(f"buat pool gagal http={s}")
            result["repaired"].append("pool_created")
            problems = evaluate_pool(pool, settings, cfg)
        pool_id = str(pool.get("id", ""))
        config_problems = [p for p in problems
                           if p not in ("binding_wrong", "rotate_strategy_set")]
        if config_problems:
            if "pool_inactive" in config_problems:
                log("error", "watchdog_pool_inactive_leak",
                    note="pool non-aktif terdeteksi — selama non-aktif, "
                         "binding OpenCode Free bisa bocor direct. "
                         "Mengaktifkan ulang sekarang (aktif+strictProxy "
                         "= fail-closed).")
            s, _d = admin.call("PUT", f"/api/proxy-pools/{pool_id}",
                               _pool_body(cfg, expected_url))
            if s not in (200, 201):
                raise RuntimeError(f"PUT pool gagal http={s}")
            result["repaired"].append("pool_config_fixed")
            if "proxy_url_mismatch" in config_problems:
                log("warn", "watchdog_pool_url_changed",
                    note="proxyUrl pool diperbaiki. Klien proxy wreq "
                         "9Router meng-cache kredensial per host:port — "
                         "bila chat 502 'proxy authorization required', "
                         "restart 9Router (docker compose restart 9router).")
        if "binding_wrong" in problems or "rotate_strategy_set" in problems:
            strategies = dict(settings.get("providerStrategies") or {})
            opencode = dict(strategies.get("opencode") or {})
            opencode["proxyPoolId"] = pool_id
            opencode.pop("rotateStrategy", None)
            strategies["opencode"] = opencode
            s, _d = admin.call("PATCH", "/api/settings",
                               {"providerStrategies": strategies})
            if s != 200:
                raise RuntimeError(f"PATCH settings gagal http={s}")
            result["repaired"].append("binding_fixed")
            log("error", "watchdog_binding_fixed",
                note="binding providerStrategies.opencode.proxyPoolId "
                     "diperbaiki ke pool ocproxyhop (rotateStrategy "
                     "dihapus: nilai selain 'none' membuat 9Router "
                     "mengabaikan binding).")
        # Test pool HANYA sebagai langkah perbaikan (pool baru/
        # non-aktif/konfigurasi diperbaiki): test yang gagal sesaat
        # menonaktifkan pool sehat di sisi 9Router
        # (test route: isActive=result.ok), jadi test rutin tiap
        # siklus justru menciptakan jendela bocor yang mau ditutup.
        # Egress mati pada pool sehat terdeteksi probe chat (502).
        needs_test = bool(result["repaired"])
        test = {"ok": True}
        if needs_test:
            _s, test = admin.call("POST", f"/api/proxy-pools/{pool_id}/test",
                                  timeout=60)
        if needs_test and test.get("ok") is not True:
            log("error", "watchdog_pool_test_failed",
                error=str(test.get("error", ""))[:200],
                status=test.get("status"),
                note="test pool gagal; mengaktifkan ulang pool "
                     "(fail-closed) lalu memicu hop.")
            admin.call("PUT", f"/api/proxy-pools/{pool_id}",
                       _pool_body(cfg, expected_url))
            result["repaired"].append("pool_reactivated_after_test")
            hop_ok, _res = hop_fn()
            result["repaired"].append("hop_triggered" if hop_ok else "hop_failed")
            _s, test2 = admin.call("POST", f"/api/proxy-pools/{pool_id}/test",
                                   timeout=60)
            if test2.get("ok") is not True:
                admin.call("PUT", f"/api/proxy-pools/{pool_id}",
                           _pool_body(cfg, expected_url))
                raise RuntimeError("test pool tetap gagal sesudah hop; "
                                   "pool dipertahankan aktif+strict "
                                   "(fail-closed 502, bukan bocor direct)")
            result["repaired"].append("pool_test_ok_after_hop")
        result["ok"] = True
        state.watchdog_degraded = False
        if result["repaired"]:
            log("warn", "watchdog_repaired", repaired=result["repaired"],
                problems=result["problems"])
        else:
            log("info", "watchdog_ok", pool=cfg.pool_name)
    except Exception as e:
        result["degraded"] = True
        state.watchdog_degraded = True
        log("error", "watchdog_degraded", error=str(e)[:300],
            note="watchdog tidak bisa memverifikasi/memulihkan pool. "
                 "Periksa pool di dashboard 9Router — pool non-aktif "
                 "berarti OpenCode Free bisa bocor direct.")
    save_state(cfg.state_file, state)
    return result


def _parse_detail_ts(value) -> float:
    """Timestamp record requestDetails -> epoch detik (defensif)."""
    if isinstance(value, (int, float)):
        return float(value) / 1000.0 if float(value) > 1e12 else float(value)
    text = str(value or "").strip()
    if not text:
        return 0.0
    try:
        return float(text) / 1000.0 if float(text) > 1e12 else float(text)
    except ValueError:
        pass
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def logs_poll_cycle(cfg: Config, state: HopState, admin=None,
                    now: float | None = None) -> bool:
    """Poll request-details: error user baru -> True (picu probe segera).

    Record error dibaca dari GET /api/usage/request-details
    ?provider=opencode&status=error (cookie dashboard; body error
    di-redact API, jadi ini hanya pemicu). Error milik probe guard
    sendiri disaring: timestamp <= last_probe_end_at + 5 dtk grace
    (flush batch 9Router ~5 dtk). Id yang sudah dilihat tidak
    memicu lagi. Kegagalan poll = False + log warn, bukan crash.
    """
    now = time.time() if now is None else now
    admin = admin or RouterAdmin(cfg)
    try:
        if not admin.cookie and not admin.login():
            log("warn", "logs_poll_login_failed")
            return False
        status, data = admin.call(
            "GET", "/api/usage/request-details?provider=opencode"
                   "&status=error&page=1&pageSize=5", timeout=15)
        if status != 200:
            log("warn", "logs_poll_failed", http_status=status)
            return False
        details = data.get("details") or []
        seen = set(state.seen_error_ids)
        trigger = False
        for rec in details:
            if not isinstance(rec, dict):
                continue
            rid = str(rec.get("id", ""))
            if not rid or rid in seen:
                continue
            seen.add(rid)
            ts = _parse_detail_ts(rec.get("timestamp"))
            # Error selama jendela probe sendiri (atau flush-nya)
            # bukan sinyal user baru — probe barusan yang bicara.
            if ts and state.last_probe_end_at and ts <= state.last_probe_end_at + 5:
                continue
            trigger = True
            # Model user yang kena wall diteruskan ke probe (probe
            # memakai model user yang menunggu, ala _probe_model
            # openhop): verdict model lain bisa salah dua arah bila
            # kuota terikat model.
            if str(rec.get("model", "")).strip():
                state.last_user_error_model = str(rec.get("model", "")).strip()
            log("warn", "logs_user_error_detected", detail_id=rid,
                model=str(rec.get("model", "")), ts=ts or None,
                note="error OpenCode Free baru di request-details; "
                     "probe klasifikasi segera")
        state.seen_error_ids = list(seen)[-50:]
        save_state(cfg.state_file, state)
        return trigger
    except Exception as e:
        log("warn", "logs_poll_error", error=str(e)[:200])
        return False


# --------------------------------------------------------------------------
# State persisten + log terstruktur
# --------------------------------------------------------------------------


def load_state(path: str) -> HopState:
    try:
        with open(path, encoding="utf-8") as f:
            return HopState.from_dict(json.load(f))
    except Exception:
        return HopState()


def save_state(path: str, state: HopState) -> None:
    # Atomik + fsync: registry burnt guard hidup di volume guard-state
    # (/var/lib/ocproxyhop/guard/state.json) dan harus bertahan
    # melewati restart guard/container dengan TTL reset 01:05 UTC-nya.
    # tmp unik per proses supaya penulis lain tidak saling menimpa.
    try:
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        import tempfile
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-",
                                   suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(state.to_dict(), f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass  # fsync direktori best-effort
    except Exception as e:  # state gagal disimpan tidak boleh mematikan guard
        log("warn", "state_save_failed", error=str(e))


def log(level: str, event: str, **kw) -> None:
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "level": level, "event": event, **kw}
    print(json.dumps(rec, ensure_ascii=False), flush=True)


def probe_cycle(cfg: Config, state: HopState, last_working_model: str = "",
                now: float | None = None, trigger: str = "periodic",
                user_model: str = "") -> dict:
    """Satu siklus probe (+ hop bila limit). Dipakai run() dan tes e2e mock.

    Return dict: classification, http_status, model_used, used_stream,
    hopped (bool), hop_ok (bool|None), next_delay_s, last_working_model.
    Setelah hop dicoba, next_delay = reprobe_after_hop_s (ip_probe:
    verifikasi cepat egress baru tidak spent), bukan interval penuh.
    trigger="logs" (pemicu wall user dari request-details) bebas
    anggaran probe; trigger="periodic" dihitung anggaran. user_model
    (model error user terakhir) ditaruh di depan kandidat.
    """
    candidates: list[str] = []
    for m in [user_model or state.last_user_error_model, cfg.probe_model,
              last_working_model, *fetch_free_models(cfg)]:
        if m and m not in candidates:
            candidates.append(m)
    if not candidates:
        log("warn", "probe_model_missing",
            note="PROBE_MODEL kosong dan /v1/models tidak memberi model oc/*; probe dilewati")
        return {"classification": "unknown", "http_status": 0, "model_used": "",
                "used_stream": False, "hopped": False, "hop_ok": None,
                "next_delay_s": cfg.probe_interval_s,
                "last_working_model": last_working_model}
    real_clock = now is None
    now = time.time() if now is None else now
    # Anggaran probe: hanya siklus periodik idle yang dihitung;
    # pemicu logs (wall user nyata) tidak pernah diblokir anggaran.
    budget_ok, budget_reason = probe_budget_ok(cfg, state, now, kind=trigger)
    if not budget_ok:
        log("warn", "probe_budget_exhausted", note=budget_reason,
            probes_today=state.probes_today)
        save_state(cfg.state_file, state)
        return {"classification": "unknown", "http_status": 0, "model_used": "",
                "used_stream": False, "hopped": False, "hop_ok": None,
                "next_delay_s": int(max(60, next_free_reset(now) - now)),
                "last_working_model": last_working_model,
                "budget_exhausted": True}
    if trigger == "periodic":
        state.probes_today += 1
    # Latch reset di awal siklus juga (decide_hop mengulanginya):
    # pause kedaluwarsa -> counter bersih, hop percobaan boleh.
    if state.pause_until and now >= state.pause_until:
        state.failed_hops = 0
        state.spent_streak = 0
        state.pause_until = 0.0
    hopped = False
    hop_ok: bool | None = None
    hunt_hops = 0
    classification, status, snippet, retry_after = "unknown", 0, "", 0
    model_used, used_stream, back_at = "", False, 0.0
    next_delay = cfg.probe_interval_s
    rate_retried = False
    while True:
        (classification, status, snippet, retry_after,
         model_used, used_stream, back_at) = probe_with_fallback(
            cfg, candidates)
        if classification == "quota":
            classification = "limit"
        if classification in ("ok", "limit") and model_used:
            last_working_model = model_used
        if classification == "ok":
            state.spent_streak = 0
            state.failed_hops = 0
            state.pause_until = 0.0
            state.ok_streak += 1
            save_state(cfg.state_file, state)
            # v4: interval adaptif — sehat beruntun = probe lebih
            # renggang (hemat kuota bucket).
            next_delay = max(adaptive_probe_interval(cfg, state.ok_streak),
                             retry_after)
            break
        state.ok_streak = 0
        # Kelas rate (RPM generik): tunggu 30-60 dtk lalu probe ulang
        # SEKALI dalam siklus ini; hop hanya bila rate bertahan atau
        # berubah quota. Hop untuk RPM membakar identitas.
        if classification == "rate" and not rate_retried:
            rate_retried = True
            wait_s = retry_after if 30 <= retry_after <= 60 else 45
            if back_at and 0 < back_at - now <= cfg.wait_for_back_s:
                wait_s = int(back_at - now) + 5
            log("info", "rate_wait_reprobe", wait_s=wait_s,
                note="rate generik (per-menit): tunggu lalu probe ulang "
                     "sekali; hop hanya bila bertahan/berubah quota")
            if real_clock:
                time.sleep(wait_s)
                now = time.time()
            else:
                now += wait_s
            continue
        if classification == "rate":
            # Rate bertahan sesudah tunggu: perlakukan sebagai quota.
            log("warn", "rate_persisted",
                note="rate bertahan sesudah tunggu+reprobe; "
                     "diperlakukan sebagai limit (hop boleh)")
            classification = "limit"
        if classification in ("limit", "blocked"):
            # Dedup streak per egress (hop_counted openhop): streak
            # hanya naik bila hop sukses terjadi sejak verdict limit
            # terakhir atau canon egress verdict berubah — verdict
            # berulang di egress yang sama tanpa hop tidak menaikkan.
            canon_now = state.current_canon or state.streak_canon
            if state.spent_streak <= 0:
                state.spent_streak = 1
            elif state.hop_since_limit or (
                    canon_now and state.streak_canon
                    and canon_now != state.streak_canon):
                state.spent_streak += 1
            state.hop_since_limit = False
            state.last_limit_at = now
            if canon_now:
                state.streak_canon = canon_now
        log("info", "probe", classification=classification, http_status=status,
            retry_after_s=retry_after, back_at=back_at or None,
            spent_streak=state.spent_streak, model=model_used, stream=used_stream,
            candidates=candidates, hunt_hops=hunt_hops)
        next_delay = max(cfg.probe_interval_s, retry_after)
        if classification not in ("limit", "proxy", "blocked"):
            break
        # Wait-for-back (openhop): egress spent yang kuotanya kembali
        # sebentar lagi ditunggu dan diprobe ulang, bukan dilewati.
        if classification == "limit" and back_at and 0 < back_at - now <= cfg.wait_for_back_s:
            next_delay = int(back_at - now) + 5
            log("info", "wait_for_back", wait_s=next_delay,
                note="kuota egress kembali sebentar lagi; tunggu lalu probe ulang, tanpa hop")
            save_state(cfg.state_file, state)
            break
        if classification == "limit" and state.spent_streak >= cfg.max_failed_hops:
            state.pause_until = now + cfg.backoff_s
            log("error", "spent_pause",
                note=f"{state.spent_streak} egress spent beruntun; pause {cfg.backoff_s} dtk "
                     "sebelum perburuan berikutnya (ala FAILED_HOPS_MAX openhop)")
        allowed, reason = decide_hop(classification, state, cfg, now)
        if not allowed:
            log("warn", "hop_skipped", reason=reason, body=snippet[:200])
            # Jadwalkan probe berikutnya saat hop kembali boleh, bukan
            # menunggu interval penuh.
            waits = [cfg.hunt_gap_s]
            if state.pause_until and now < state.pause_until:
                waits.append(int(state.pause_until - now))
            if state.last_hop_at:
                waits.append(int(cfg.cooldown_s - (now - state.last_hop_at)))
            next_delay = max(1, min(w for w in waits if w > 0) if any(w > 0 for w in waits) else cfg.hunt_gap_s)
            save_state(cfg.state_file, state)
            break
        log("warn", "limit_detected", body=snippet[:200])
        ok, result = request_hop(cfg, {
            "reason": "limit" if classification in ("limit", "blocked") else classification,
            "back_at": back_at or 0,
            "spent_streak": state.spent_streak})
        hopped = True
        hop_ok = ok
        hunt_hops += 1
        old_prefix = prefix64(str(result.get("old_ip", "")))
        record_hop_result(state, ok, now, old_prefix,
                          back_at=back_at or None)
        if ok and result.get("new_ip"):
            state.current_canon = prefix64(str(result["new_ip"]))
        save_state(cfg.state_file, state)
        log("info" if ok else "error", "hop_result", ok=ok,
            provider=result.get("provider"), old_ip=result.get("old_ip"),
            new_ip=result.get("new_ip"), failed_hops=state.failed_hops,
            hunt_hops=hunt_hops)
        if not ok:
            if state.failed_hops >= cfg.max_failed_hops:
                log("error", "hop_gave_up",
                    note="batas hop gagal tercapai; guard berhenti hop, probe tetap jalan")
            next_delay = cfg.backoff_s
            break
        rate_retried = False
        if hunt_hops >= cfg.max_hunt_hops:
            next_delay = cfg.reprobe_after_hop_s
            break
        # Berburu dalam siklus yang sama (ip_probe): probe egress baru
        # segera sesudah settle, bukan menunggu siklus berikutnya.
        if real_clock:
            time.sleep(cfg.hunt_settle_s)
            now = time.time()
        else:
            now += cfg.hunt_settle_s + cfg.hunt_gap_s
    if classification == "auth":
        log("error", "probe_auth_failed",
            note="cek NINE_ROUTER_API_KEY / REQUIRE_API_KEY; hop tidak dilakukan")
    elif classification == "gate":
        log("error", "probe_gate_rejected",
            note="FreeTierError/gate OpenCode menolak bentuk request; "
                 "rotasi IP tidak akan memperbaiki — periksa versi 9Router/executor",
            body=snippet[:200])
    elif classification == "upstream":
        log("warn", "probe_upstream_error", http_status=status)
    elif classification == "unavailable":
        log("error", "probe_models_unavailable",
            note="semua kandidat model free membalas unavailable; "
                 "hop tidak dilakukan — cek lineup OpenCode Free "
                 "di dashboard 9Router", body=snippet[:200])
    return {"classification": classification, "http_status": status,
            "model_used": model_used, "used_stream": used_stream,
            "hopped": hopped, "hop_ok": hop_ok, "next_delay_s": int(next_delay),
            "last_working_model": last_working_model, "back_at": back_at,
            "spent_streak": state.spent_streak,
            "hunt_hops": hunt_hops}

def touch_heartbeat(cfg: Config) -> None:
    """Tulis file heartbeat untuk HEALTHCHECK Docker guard."""
    try:
        path = os.path.join(os.path.dirname(cfg.state_file) or ".", "heartbeat")
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(str(int(time.time())))
    except Exception:
        pass


# --------------------------------------------------------------------------
# Loop utama
# --------------------------------------------------------------------------


def run(cfg: Config) -> int:
    state = load_state(cfg.state_file)
    log("info", "guard_start", router=cfg.router_base,
        model=cfg.probe_model or "auto (/v1/models + fallback)",
        probe_enabled=cfg.probe_enabled, probe_interval_s=cfg.probe_interval_s)
    if not cfg.router_api_key:
        log("warn", "no_router_api_key",
            note="NINE_ROUTER_API_KEY kosong; probe akan gagal auth bila 9Router REQUIRE_API_KEY=true")
    if not cfg.hop_token:
        log("warn", "no_hop_token", note="HOP_TOKEN kosong; control endpoint egress harus menolak request tanpa token")

    last_health_ok: bool | None = None
    last_working_model = ""  # model terakhir yang memberi vonis ok/limit
    next_probe = 0.0
    next_watchdog = 0.0
    next_logs_poll = 0.0
    admin = RouterAdmin(cfg) if (cfg.watchdog_enabled or cfg.logs_poll_enabled) else None
    if cfg.watchdog_enabled and not cfg.router_password:
        log("error", "watchdog_no_password",
            note="ROUTER_PASSWORD kosong — watchdog pool tidak bisa login "
                 "dashboard. Pool yang ter-deactivate akan bocor direct "
                 "tanpa terdeteksi. Set ROUTER_PASSWORD di env guard.")

    while True:
        now = time.time()
        touch_heartbeat(cfg)

        healthy = check_health(cfg)
        if healthy != last_health_ok:
            log("info" if healthy else "error", "router_health", ok=healthy)
            last_health_ok = healthy
        if not healthy:
            time.sleep(cfg.health_interval_s)
            continue

        if cfg.watchdog_enabled and now >= next_watchdog:
            watchdog_cycle(cfg, state, admin=admin, now=now)
            next_watchdog = time.time() + cfg.watchdog_interval_s

        probe_now = cfg.probe_enabled and now >= next_probe
        probe_trigger = "periodic"
        if cfg.logs_poll_enabled and cfg.router_password and now >= next_logs_poll:
            if logs_poll_cycle(cfg, state, admin=admin, now=now):
                probe_now = cfg.probe_enabled
                probe_trigger = "logs"
            next_logs_poll = time.time() + cfg.logs_poll_interval_s

        if probe_now:
            result = probe_cycle(cfg, state, last_working_model, now=now,
                                 trigger=probe_trigger,
                                 user_model=state.last_user_error_model)
            last_working_model = result["last_working_model"]
            state.last_probe_end_at = time.time()
            save_state(cfg.state_file, state)
            next_probe = time.time() + result["next_delay_s"]

        # Sleep until the nearest scheduled check, not a fixed 30 s. The
        # request-details poll is the fast path for a user hitting the wall;
        # a 30 s sleep would silently halve its configured 20 s cadence.
        sleep_for = max(1, min(cfg.health_interval_s, 30))
        if cfg.logs_poll_enabled and cfg.router_password:
            sleep_for = min(sleep_for, max(1, cfg.logs_poll_interval_s))
        if cfg.probe_enabled:
            sleep_for = min(sleep_for, max(1, cfg.probe_interval_s))
        time.sleep(sleep_for)


def main() -> int:
    cfg = Config.from_env()
    try:
        return run(cfg)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
