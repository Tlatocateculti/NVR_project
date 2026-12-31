"""Structured status/event log and error classification for the NVR app.

Provides UniFi-style severity levels (info, low, medium, high, critical),
human-readable Polish diagnostics for common camera/NVR/network failures,
credential scrubbing, deduplication, and SQLite-backed retention pruning.
"""

from __future__ import annotations

import errno
import json
import re
import socket
import sqlite3
import subprocess
import time
import urllib.error
import xml.etree.ElementTree as ET
from threading import Lock
from typing import Any

SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")

SEVERITY_LABELS: dict[str, str] = {
    "info": "Info",
    "low": "Niski",
    "medium": "Średni",
    "high": "Wysoki",
    "critical": "Krytyczny",
}

SEVERITY_RANK: dict[str, int] = {name: idx for idx, name in enumerate(SEVERITIES)}

CATEGORY_LABELS: dict[str, str] = {
    "connection": "Połączenie",
    "auth": "Autoryzacja",
    "network": "Sieć",
    "video": "Obraz / Strumień",
    "command": "Polecenia urządzenia",
    "bandwidth": "Jakość łącza",
    "device": "Urządzenia",
    "discovery": "Skanowanie sieci",
    "time_sync": "Synchronizacja czasu",
    "download": "Pobieranie nagrań",
    "cache": "Pamięć podręczna",
    "system": "System",
    "audit": "Audyt bezpieczeństwa (nieusuwalny)",
}

HIDDEN_BY_DEFAULT_CATEGORIES: frozenset[str] = frozenset({"audit"})

# Xiongmai / NETIP return codes observed on DVRIPCam login/command responses.
XM_RET_MESSAGES: dict[int, tuple[str, str, str, str]] = {
    203: (
        "AUTH_FAILED",
        "high",
        "auth",
        "Nieprawidłowe hasło urządzenia (kod Ret=203).",
    ),
    204: (
        "AUTH_FAILED",
        "high",
        "auth",
        "Podany użytkownik jest nieprawidłowy lub nie istnieje (kod Ret=204).",
    ),
    205: (
        "AUTH_LOCKED",
        "high",
        "auth",
        "Konto użytkownika jest zablokowane lub sesja została odrzucona (kod Ret=205).",
    ),
    206: (
        "AUTH_LOCKED",
        "high",
        "auth",
        "Użytkownik jest na czarnej liście urządzenia (kod Ret=206).",
    ),
    207: (
        "AUTH_SESSION_EXISTS",
        "medium",
        "auth",
        "Użytkownik jest już zalogowany z innego miejsca (kod Ret=207).",
    ),
    208: (
        "AUTH_PASSWORD_EXPIRED",
        "high",
        "auth",
        "Hasło urządzenia wygasło i wymaga zmiany (kod Ret=208).",
    ),
    101: (
        "COMMAND_FAILED",
        "medium",
        "command",
        "Urządzenie nie zwróciło poprawnej odpowiedzi na polecenie (kod Ret=101).",
    ),
    106: (
        "AUTH_FAILED",
        "high",
        "auth",
        "Nieprawidłowy login lub hasło dla urządzenia (kod Ret=106).",
    ),
    107: (
        "COMMAND_UNSUPPORTED",
        "medium",
        "command",
        "Urządzenie nie obsługuje wskazanego polecenia (kod Ret=107).",
    ),
    108: (
        "COMMAND_DENIED",
        "medium",
        "command",
        "Brak uprawnień do wykonania polecenia na urządzeniu (kod Ret=108).",
    ),
}

_URL_CREDENTIALS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@\s:]+):([^/@\s]+)@")
_KV_SECRET_RE = re.compile(r"(?i)(password|passwd|pwd|hasło|haslo|token|secret)\s*[:=]\s*([^\s,;]+)")

DEFAULT_RETENTION_DAYS = 7
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 30
DEFAULT_MAX_ENTRIES = 10000
MIN_MAX_ENTRIES = 100
MAX_MAX_ENTRIES = 100000
DEDUP_WINDOW_SECONDS = 120.0
DEFAULT_MIN_SEVERITY = "info"
DEFAULT_DIAGNOSE_INTERVAL_SECONDS = 60
DEFAULT_STATUS_POLL_CACHE_SECONDS = 60


def clamp_interval(seconds: int, minimum: int = 15, maximum: int = 3600) -> int:
    return max(minimum, min(maximum, int(seconds)))


def normalize_enabled_categories(categories: list[str] | None) -> list[str]:
    if categories is None:
        return [c for c in CATEGORY_LABELS.keys() if c not in HIDDEN_BY_DEFAULT_CATEGORIES]
    return [c for c in dict.fromkeys(categories) if c in CATEGORY_LABELS]


def scrub_secrets(text: str) -> str:
    """Remove credentials from URLs and key=value fragments before logging."""
    if not text:
        return ""
    cleaned = _URL_CREDENTIALS_RE.sub(r"\1***:***@", str(text))
    cleaned = _KV_SECRET_RE.sub(r"\1=***", cleaned)
    return cleaned.strip()[:1000]


def normalize_severity(value: str | None) -> str:
    sev = (value or "info").strip().lower()
    return sev if sev in SEVERITY_RANK else "info"


def clamp_retention_days(days: int) -> int:
    return max(MIN_RETENTION_DAYS, min(MAX_RETENTION_DAYS, int(days)))


def clamp_max_entries(entries: int) -> int:
    return max(MIN_MAX_ENTRIES, min(MAX_MAX_ENTRIES, int(entries)))


def _format_target(ip: str = "", port: int | None = None) -> str:
    if ip and port:
        return f"{ip}:{port}"
    if ip:
        return ip
    return "urządzenia"


def classify_error(
    error: BaseException | str | None,
    *,
    context: str = "",
    device_ip: str = "",
    port: int | None = None,
    protocol: str = "",
    ret_code: int | None = None,
) -> dict[str, str]:
    """Map an exception, message or device return code to a clear Polish diagnostic."""
    target = _format_target(device_ip, port)
    proto_suffix = f" ({protocol.upper()})" if protocol else ""
    raw_detail = scrub_secrets(str(error) if error is not None else "")
    low = raw_detail.lower()

    if ret_code is not None and ret_code in XM_RET_MESSAGES:
        code, severity, category, msg = XM_RET_MESSAGES[ret_code]
        hint = (
            "Sprawdź poprawność loginu i hasła oraz uprawnienia konta w urządzeniu."
            if category == "auth"
            else "Sprawdź zgodność protokołu/firmware urządzenia z wybranym poleceniem."
        )
        return {
            "code": code,
            "severity": severity,
            "category": category,
            "message": f"{target}{proto_suffix}: {msg}",
            "hint": hint,
            "detail": raw_detail or f"Ret={ret_code}",
        }

    # HTTP errors (ISAPI, TDK, go2rtc)
    if isinstance(error, urllib.error.HTTPError):
        http_code = error.code
        if http_code in (401, 403):
            return {
                "code": "AUTH_FAILED",
                "severity": "high",
                "category": "auth",
                "message": f"Nieprawidłowy login lub hasło dla {target}{proto_suffix} (HTTP {http_code}).",
                "hint": "Zweryfikuj nazwę użytkownika, hasło oraz czy konto ma dostęp do API/ONVIF/ISAPI.",
                "detail": raw_detail,
            }
        if http_code == 404:
            if context in ("rtsp", "video", "stream"):
                return {
                    "code": "RTSP_PATH_NOT_FOUND",
                    "severity": "high",
                    "category": "video",
                    "message": f"Urządzenie {target} odpowiada, ale nie znaleziono ścieżki strumienia wideo (404).",
                    "hint": "Sprawdź ścieżkę RTSP/profil producenta lub numer kanału.",
                    "detail": raw_detail,
                }
            return {
                "code": "COMMAND_NOT_FOUND",
                "severity": "medium",
                "category": "command",
                "message": f"Urządzenie {target} odpowiada, ale nie obsługuje wskazanego polecenia lub adresu API (HTTP 404).",
                "hint": "Sprawdź, czy wybrano właściwy port i typ/producenta urządzenia.",
                "detail": raw_detail,
            }
        if http_code in (405, 501):
            return {
                "code": "COMMAND_UNSUPPORTED",
                "severity": "medium",
                "category": "command",
                "message": f"Urządzenie {target} nie obsługuje wysłanego polecenia (HTTP {http_code}).",
                "hint": "Ta funkcja może nie być wspierana przez wersję firmware urządzenia.",
                "detail": raw_detail,
            }
        if http_code >= 500:
            return {
                "code": "DEVICE_INTERNAL_ERROR",
                "severity": "high",
                "category": "command",
                "message": f"Urządzenie {target} zgłosiło błąd wewnętrzny podczas obsługi żądania (HTTP {http_code}).",
                "hint": "Spróbuj ponownie za chwilę lub sprawdź obciążenie/stan urządzenia.",
                "detail": raw_detail,
            }

    # Unwrap URLError to inspect underlying socket/OS errors
    inner: BaseException | None = error if isinstance(error, BaseException) else None
    if isinstance(error, urllib.error.URLError) and isinstance(error.reason, BaseException):
        inner = error.reason

    err_no = getattr(inner, "errno", None)

    # Network unreachable / no route to host / DNS errors
    if (
        isinstance(inner, socket.gaierror)
        or err_no in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EHOSTDOWN, errno.ENETDOWN)
        or any(tok in low for tok in ("network is unreachable", "no route to host", "host is down", "name or service not known", "temporary failure in name resolution"))
    ):
        return {
            "code": "NETWORK_UNREACHABLE",
            "severity": "critical",
            "category": "network",
            "message": f"Brak ścieżki sieciowej do {target} — sieć lub host są nieosiągalne.",
            "hint": "Sprawdź kabel sieciowy, przełącznik, VLAN, bramę domyślną i routing między serwerem a urządzeniem.",
            "detail": raw_detail,
        }

    # Connection refused -> usually wrong port or service disabled
    if (
        isinstance(inner, ConnectionRefusedError)
        or err_no == errno.ECONNREFUSED
        or "connection refused" in low
    ):
        port_hint = (
            f"Port {port} jest zamknięty lub nieprawidłowy."
            if port
            else "Wskazany port usługi jest zamknięty."
        )
        return {
            "code": "WRONG_PORT",
            "severity": "high",
            "category": "connection",
            "message": f"Niewłaściwy port lub wyłączona usługa na {target}{proto_suffix}. {port_hint}",
            "hint": "Typowe porty: 554 (RTSP), 80/8000 (Hikvision), 34567 (Xiongmai/NETIP), 80/8899 (ONVIF).",
            "detail": raw_detail,
        }

    # Timeout -> device not responding
    if (
        isinstance(inner, (TimeoutError, socket.timeout, subprocess.TimeoutExpired))
        or err_no == errno.ETIMEDOUT
        or any(tok in low for tok in ("timed out", "timeout"))
    ):
        if context == "command":
            return {
                "code": "COMMAND_NO_RESPONSE",
                "severity": "medium",
                "category": "command",
                "message": f"Urządzenie {target}{proto_suffix} nie zareagowało na polecenie w wyznaczonym czasie.",
                "hint": "Urządzenie może być przeciążone lub nie wspiera tego polecenia. Sprawdź jakość połączenia.",
                "detail": raw_detail,
            }
        return {
            "code": "DEVICE_TIMEOUT",
            "severity": "high",
            "category": "connection",
            "message": f"Urządzenie {target}{proto_suffix} nie odpowiada (przekroczono limit czasu).",
            "hint": "Sprawdź zasilanie urządzenia, poprawność adresu IP oraz czy zapora sieciowa nie blokuje pakietów.",
            "detail": raw_detail,
        }

    # Connection reset / broken pipe during communication
    if (
        isinstance(inner, (ConnectionResetError, BrokenPipeError))
        or err_no in (errno.ECONNRESET, errno.EPIPE)
        or any(tok in low for tok in ("connection reset", "broken pipe", "remote end closed", "eof occurred"))
    ):
        return {
            "code": "CONNECTION_RESET",
            "severity": "medium",
            "category": "connection",
            "message": f"Połączenie z {target}{proto_suffix} zostało przerwane przez urządzenie (możliwy niewłaściwy port lub protokół).",
            "hint": "Upewnij się, że port odpowiada wybranemu protokołowi (np. RTSP vs HTTP vs NETIP) i urządzenie nie jest przeciążone.",
            "detail": raw_detail,
        }

    # Auth failures matched by message text
    if any(tok in low for tok in ("401", "unauthorized", "authorization", "authentication", "login failed", "wrong password", "bad password", "nieprawidłowe hasło", "odrzucił logowanie", "odrzuciła logowanie")):
        return {
            "code": "AUTH_FAILED",
            "severity": "high",
            "category": "auth",
            "message": f"Nieprawidłowy login lub hasło dla {target}{proto_suffix}.",
            "hint": "Sprawdź nazwę użytkownika i hasło w konfiguracji urządzenia. Jeśli konto ma blokadę, odczekaj kilka minut.",
            "detail": raw_detail,
        }

    # RTSP / video errors
    if any(tok in low for tok in ("404", "not found", "stream not found", "nie zaakceptowała ścieżki")):
        return {
            "code": "RTSP_PATH_NOT_FOUND",
            "severity": "high",
            "category": "video",
            "message": f"Urządzenie {target} odpowiada, ale podana ścieżka strumienia RTSP nie istnieje (404).",
            "hint": "Sprawdź profil lub ścieżkę RTSP producenta (np. /Streaming/Channels/101, /h264Preview_01_sub).",
            "detail": raw_detail,
        }

    if any(tok in low for tok in ("codec", "unsupported format", "invalid data", "hevc", "h265", "no video", "brak obrazu", "nie zwróciła strumienia wideo", "nie ma obrazu", "no video track")):
        return {
            "code": "NO_VIDEO_STREAM",
            "severity": "high",
            "category": "video",
            "message": f"Urządzenie {target} odpowiada, ale nie dostarcza obrazu (brak strumienia wideo lub nieobsługiwany kodek).",
            "hint": "Sprawdź, czy kanał ma podłączoną kamerę, czy strumień jest włączony oraz czy ustawiono kodek H.264.",
            "detail": raw_detail,
        }

    if isinstance(error, ET.ParseError) or any(tok in low for tok in ("nieznany protokół binarny", "brak nagłówka odpowiedzi", "invalid xml", "jsondecodeerror")):
        return {
            "code": "WRONG_PORT_OR_PROTOCOL",
            "severity": "high",
            "category": "connection",
            "message": f"Urządzenie {target} odpowiada, ale w nieznanym formacie — prawdopodobnie niewłaściwy port lub protokół.",
            "hint": "Zweryfikuj port oraz producenta/protokół urządzenia (np. Hikvision ISAPI, Qualvision/TDK, Xiongmai NETIP, RTSP).",
            "detail": raw_detail,
        }

    # Bandwidth / degraded quality hints
    if any(tok in low for tok in ("low bitrate", "low resolution", "słabe połączenie", "wysokie opóźnienie", "fallback", "substream", "niskiej rozdzielczości", "degraded", "packet loss", "utrata pakietów")):
        return {
            "code": "LOW_BANDWIDTH",
            "severity": "low",
            "category": "bandwidth",
            "message": f"Ograniczona jakość lub nośność połączenia z {target}{proto_suffix}.",
            "hint": "Sprawdź siłę sygnału Wi-Fi / jakość łącza sieciowego lub zmniejsz rozdzielczość/bitrate strumienia głównego.",
            "detail": raw_detail,
        }

    if context == "go2rtc" or "go2rtc" in low:
        return {
            "code": "GO2RTC_ERROR",
            "severity": "high",
            "category": "video",
            "message": f"Błąd przekaźnika wideo (go2rtc) dla {target}: urządzenie może nie wysyłać obrazu lub zerwało strumień.",
            "hint": "Sprawdź stan usługi go2rtc oraz czy strumień RTSP kamery/NVR działa poprawnie.",
            "detail": raw_detail,
        }

    if context == "command":
        return {
            "code": "COMMAND_FAILED",
            "severity": "medium",
            "category": "command",
            "message": f"Urządzenie {target}{proto_suffix} nie wykonało polecenia poprawnie.",
            "hint": "Sprawdź kompatybilność urządzenia oraz szczegóły techniczne błędu.",
            "detail": raw_detail,
        }

    return {
        "code": "UNKNOWN_ERROR",
        "severity": "medium",
        "category": "connection" if device_ip else "system",
        "message": raw_detail or f"Nieoczekiwany błąd komunikacji z {target}{proto_suffix}.",
        "hint": "Sprawdź szczegóły techniczne zdarzenia oraz łączność z urządzeniem.",
        "detail": raw_detail,
    }


class StatusLogStore:
    """SQLite-backed event store with deduplication and retention pruning."""

    def __init__(self, db_path: str = "data/dvrs.db"):
        self.db_path = db_path
        self._lock = Lock()
        self._write_count = 0
        self.init_tables()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def init_tables(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS status_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at REAL NOT NULL,
                        last_seen_at REAL NOT NULL,
                        severity TEXT NOT NULL,
                        category TEXT NOT NULL,
                        code TEXT NOT NULL,
                        device_type TEXT NOT NULL DEFAULT '',
                        device_id INTEGER,
                        device_name TEXT NOT NULL DEFAULT '',
                        device_ip TEXT NOT NULL DEFAULT '',
                        channel INTEGER,
                        title TEXT NOT NULL,
                        message TEXT NOT NULL,
                        hint TEXT NOT NULL DEFAULT '',
                        detail TEXT NOT NULL DEFAULT '',
                        dedup_key TEXT NOT NULL DEFAULT '',
                        occurrences INTEGER NOT NULL DEFAULT 1
                    )"""
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_status_events_created ON status_events(last_seen_at DESC)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_status_events_severity ON status_events(severity, last_seen_at DESC)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_status_events_dedup ON status_events(dedup_key, last_seen_at DESC)"
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS status_log_settings (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        retention_days INTEGER NOT NULL,
                        max_entries INTEGER NOT NULL,
                        updated_at REAL NOT NULL,
                        min_severity TEXT NOT NULL DEFAULT 'info',
                        enabled_categories TEXT NOT NULL DEFAULT '[]',
                        diagnose_interval_seconds INTEGER NOT NULL DEFAULT 60,
                        dedup_window_seconds INTEGER NOT NULL DEFAULT 120,
                        status_poll_cache_seconds INTEGER NOT NULL DEFAULT 60
                    )"""
                )
                for migration_sql in (
                    "ALTER TABLE status_log_settings ADD COLUMN min_severity TEXT NOT NULL DEFAULT 'info'",
                    "ALTER TABLE status_log_settings ADD COLUMN enabled_categories TEXT NOT NULL DEFAULT ''",
                    "ALTER TABLE status_log_settings ADD COLUMN diagnose_interval_seconds INTEGER NOT NULL DEFAULT 60",
                    "ALTER TABLE status_log_settings ADD COLUMN dedup_window_seconds INTEGER NOT NULL DEFAULT 120",
                    "ALTER TABLE status_log_settings ADD COLUMN status_poll_cache_seconds INTEGER NOT NULL DEFAULT 60",
                ):
                    try:
                        conn.execute(migration_sql)
                    except sqlite3.OperationalError:
                        pass
                default_cats_json = json.dumps(list(CATEGORY_LABELS.keys()))
                conn.execute(
                    """INSERT OR IGNORE INTO status_log_settings (
                           id, retention_days, max_entries, updated_at,
                           min_severity, enabled_categories,
                           diagnose_interval_seconds, dedup_window_seconds, status_poll_cache_seconds
                       ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        DEFAULT_RETENTION_DAYS,
                        DEFAULT_MAX_ENTRIES,
                        time.time(),
                        DEFAULT_MIN_SEVERITY,
                        default_cats_json,
                        DEFAULT_DIAGNOSE_INTERVAL_SECONDS,
                        int(DEDUP_WINDOW_SECONDS),
                        DEFAULT_STATUS_POLL_CACHE_SECONDS,
                    ),
                )
                conn.execute(
                    "UPDATE status_log_settings SET enabled_categories = ? WHERE id = 1 AND (enabled_categories IS NULL OR enabled_categories = '')",
                    (default_cats_json,),
                )
                conn.commit()
            finally:
                conn.close()

    def get_settings(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            row = conn.execute(
                """SELECT retention_days, max_entries, updated_at,
                          min_severity, enabled_categories,
                          diagnose_interval_seconds, dedup_window_seconds, status_poll_cache_seconds
                   FROM status_log_settings WHERE id = 1"""
            ).fetchone()
            if not row:
                return {
                    "retention_days": DEFAULT_RETENTION_DAYS,
                    "max_entries": DEFAULT_MAX_ENTRIES,
                    "updated_at": 0.0,
                    "min_severity": DEFAULT_MIN_SEVERITY,
                    "enabled_categories": list(CATEGORY_LABELS.keys()),
                    "diagnose_interval_seconds": DEFAULT_DIAGNOSE_INTERVAL_SECONDS,
                    "dedup_window_seconds": int(DEDUP_WINDOW_SECONDS),
                    "status_poll_cache_seconds": DEFAULT_STATUS_POLL_CACHE_SECONDS,
                }
            raw_cats = row["enabled_categories"]
            if raw_cats:
                try:
                    parsed = json.loads(raw_cats)
                    enabled_cats = normalize_enabled_categories(parsed if isinstance(parsed, list) else None)
                except (ValueError, TypeError):
                    enabled_cats = list(CATEGORY_LABELS.keys())
            else:
                enabled_cats = list(CATEGORY_LABELS.keys())
            return {
                "retention_days": int(row["retention_days"]),
                "max_entries": int(row["max_entries"]),
                "updated_at": float(row["updated_at"]),
                "min_severity": normalize_severity(row["min_severity"]),
                "enabled_categories": enabled_cats,
                "diagnose_interval_seconds": clamp_interval(row["diagnose_interval_seconds"], 15, 3600),
                "dedup_window_seconds": clamp_interval(row["dedup_window_seconds"], 0, 3600),
                "status_poll_cache_seconds": clamp_interval(row["status_poll_cache_seconds"], 10, 600),
            }
        finally:
            conn.close()

    def update_settings(
        self,
        retention_days: int | None = None,
        max_entries: int | None = None,
        *,
        min_severity: str | None = None,
        enabled_categories: list[str] | None = None,
        diagnose_interval_seconds: int | None = None,
        dedup_window_seconds: int | None = None,
        status_poll_cache_seconds: int | None = None,
    ) -> dict[str, Any]:
        current = self.get_settings()
        days = clamp_retention_days(current["retention_days"] if retention_days is None else retention_days)
        entries = clamp_max_entries(current["max_entries"] if max_entries is None else max_entries)
        min_sev = current["min_severity"] if min_severity is None else normalize_severity(min_severity)
        enabled_cats = (
            current["enabled_categories"]
            if enabled_categories is None
            else normalize_enabled_categories(enabled_categories)
        )
        diag_interval = (
            current["diagnose_interval_seconds"]
            if diagnose_interval_seconds is None
            else clamp_interval(diagnose_interval_seconds, 15, 3600)
        )
        dedup_window = (
            current["dedup_window_seconds"]
            if dedup_window_seconds is None
            else clamp_interval(dedup_window_seconds, 0, 3600)
        )
        poll_cache = (
            current["status_poll_cache_seconds"]
            if status_poll_cache_seconds is None
            else clamp_interval(status_poll_cache_seconds, 10, 600)
        )
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """INSERT INTO status_log_settings (
                           id, retention_days, max_entries, updated_at,
                           min_severity, enabled_categories,
                           diagnose_interval_seconds, dedup_window_seconds, status_poll_cache_seconds
                       ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(id) DO UPDATE SET
                           retention_days = excluded.retention_days,
                           max_entries = excluded.max_entries,
                           updated_at = excluded.updated_at,
                           min_severity = excluded.min_severity,
                           enabled_categories = excluded.enabled_categories,
                           diagnose_interval_seconds = excluded.diagnose_interval_seconds,
                           dedup_window_seconds = excluded.dedup_window_seconds,
                           status_poll_cache_seconds = excluded.status_poll_cache_seconds""",
                    (
                        days,
                        entries,
                        now,
                        min_sev,
                        json.dumps(enabled_cats),
                        diag_interval,
                        dedup_window,
                        poll_cache,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        self.prune()
        return {
            "retention_days": days,
            "max_entries": entries,
            "updated_at": now,
            "min_severity": min_sev,
            "enabled_categories": enabled_cats,
            "diagnose_interval_seconds": diag_interval,
            "dedup_window_seconds": dedup_window,
            "status_poll_cache_seconds": poll_cache,
        }

    def prune(self) -> int:
        """Delete entries exceeding retention_days or max_entries."""
        settings = self.get_settings()
        cutoff = time.time() - (settings["retention_days"] * 86400.0)
        max_entries = settings["max_entries"]
        deleted = 0
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "DELETE FROM status_events WHERE last_seen_at < ? AND category != 'audit'",
                    (cutoff,),
                )
                deleted += max(0, cur.rowcount or 0)
                cur = conn.execute(
                    """DELETE FROM status_events
                       WHERE category != 'audit'
                         AND id NOT IN (
                           SELECT id FROM status_events
                           WHERE category != 'audit'
                           ORDER BY last_seen_at DESC, id DESC
                           LIMIT ?
                       )""",
                    (max_entries,),
                )
                deleted += max(0, cur.rowcount or 0)
                conn.commit()
            finally:
                conn.close()
        return deleted

    def log(
        self,
        *,
        severity: str = "info",
        category: str = "system",
        code: str = "EVENT",
        title: str = "",
        message: str = "",
        hint: str = "",
        detail: str = "",
        device_type: str = "",
        device_id: int | None = None,
        device_name: str = "",
        device_ip: str = "",
        channel: int | None = None,
        dedup_window: float = DEDUP_WINDOW_SECONDS,
        now: float | None = None,
    ) -> int:
        sev = normalize_severity(severity)
        cat = category if category in CATEGORY_LABELS else "system"
        is_audit = cat == "audit"
        settings = self.get_settings()
        if not is_audit:
            if SEVERITY_RANK[sev] < SEVERITY_RANK[settings["min_severity"]]:
                return 0
            if cat not in settings["enabled_categories"]:
                return 0
        effective_dedup = (
            0
            if is_audit
            else (
                settings["dedup_window_seconds"]
                if dedup_window == DEDUP_WINDOW_SECONDS
                else dedup_window
            )
        )
        clean_detail = scrub_secrets(detail)
        clean_message = scrub_secrets(message)
        clean_title = scrub_secrets(title) or clean_message[:120] or code
        ts = time.time() if now is None else float(now)
        dedup_key = f"{sev}|{cat}|{code}|{device_type}|{device_id or ''}|{device_ip}|{channel or ''}"

        with self._lock:
            conn = self._connect()
            try:
                if effective_dedup > 0:
                    existing = conn.execute(
                        """SELECT id, occurrences FROM status_events
                           WHERE dedup_key = ? AND last_seen_at >= ?
                           ORDER BY last_seen_at DESC LIMIT 1""",
                        (dedup_key, ts - effective_dedup),
                    ).fetchone()
                    if existing:
                        conn.execute(
                            """UPDATE status_events
                               SET last_seen_at = ?, occurrences = ?, message = ?, detail = ?, hint = ?
                               WHERE id = ?""",
                            (
                                ts,
                                int(existing["occurrences"]) + 1,
                                clean_message,
                                clean_detail,
                                hint,
                                existing["id"],
                            ),
                        )
                        conn.commit()
                        return int(existing["id"])

                cur = conn.execute(
                    """INSERT INTO status_events (
                           created_at, last_seen_at, severity, category, code,
                           device_type, device_id, device_name, device_ip, channel,
                           title, message, hint, detail, dedup_key, occurrences
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                    (
                        ts,
                        ts,
                        sev,
                        cat,
                        code,
                        device_type or "",
                        device_id,
                        device_name or "",
                        device_ip or "",
                        channel,
                        clean_title,
                        clean_message,
                        hint or "",
                        clean_detail,
                        dedup_key,
                    ),
                )
                conn.commit()
                event_id = int(cur.lastrowid)
                self._write_count += 1
            finally:
                conn.close()

        if self._write_count % 50 == 0:
            self.prune()
        return event_id

    def log_classified(
        self,
        error: BaseException | str | None,
        *,
        title: str = "",
        context: str = "",
        device_type: str = "",
        device_id: int | None = None,
        device_name: str = "",
        device_ip: str = "",
        port: int | None = None,
        protocol: str = "",
        channel: int | None = None,
        ret_code: int | None = None,
        dedup_window: float = DEDUP_WINDOW_SECONDS,
    ) -> dict[str, str]:
        info = classify_error(
            error,
            context=context,
            device_ip=device_ip,
            port=port,
            protocol=protocol,
            ret_code=ret_code,
        )
        self.log(
            severity=info["severity"],
            category=info["category"],
            code=info["code"],
            title=title or info["message"][:100],
            message=info["message"],
            hint=info["hint"],
            detail=info["detail"],
            device_type=device_type,
            device_id=device_id,
            device_name=device_name,
            device_ip=device_ip,
            channel=channel,
            dedup_window=dedup_window,
        )
        return info

    def query(
        self,
        *,
        severities: list[str] | None = None,
        category: str = "",
        search: str = "",
        device_ip: str = "",
        limit: int = 100,
        offset: int = 0,
        include_audit: bool = False,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []

        if severities:
            valid = [s.strip().lower() for s in severities if s.strip().lower() in SEVERITY_RANK]
            if not valid:
                return {"events": [], "total": 0, "limit": limit, "offset": offset}
            placeholders = ",".join("?" for _ in valid)
            clauses.append(f"severity IN ({placeholders})")
            params.extend(valid)

        if category and category in CATEGORY_LABELS:
            clauses.append("category = ?")
            params.append(category)
        elif not include_audit:
            clauses.append("category != 'audit'")

        if device_ip:
            clauses.append("device_ip = ?")
            params.append(device_ip.strip())

        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(title LIKE ? OR message LIKE ? OR detail LIKE ? OR code LIKE ? OR device_name LIKE ? OR device_ip LIKE ?)"
            )
            params.extend([like, like, like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(500, int(limit)))
        safe_offset = max(0, int(offset))

        conn = self._connect()
        try:
            total = int(
                conn.execute(f"SELECT COUNT(*) FROM status_events {where}", params).fetchone()[0]
            )
            rows = conn.execute(
                f"""SELECT id, created_at, last_seen_at, severity, category, code,
                           device_type, device_id, device_name, device_ip, channel,
                           title, message, hint, detail, occurrences
                    FROM status_events
                    {where}
                    ORDER BY last_seen_at DESC, id DESC
                    LIMIT ? OFFSET ?""",
                [*params, safe_limit, safe_offset],
            ).fetchall()
        finally:
            conn.close()

        events = [
            {
                "id": int(r["id"]),
                "created_at": float(r["created_at"]),
                "last_seen_at": float(r["last_seen_at"]),
                "severity": r["severity"],
                "severity_label": SEVERITY_LABELS.get(r["severity"], r["severity"]),
                "category": r["category"],
                "category_label": CATEGORY_LABELS.get(r["category"], r["category"]),
                "code": r["code"],
                "device_type": r["device_type"],
                "device_id": r["device_id"],
                "device_name": r["device_name"],
                "device_ip": r["device_ip"],
                "channel": r["channel"],
                "title": r["title"],
                "message": r["message"],
                "hint": r["hint"],
                "detail": r["detail"],
                "occurrences": int(r["occurrences"]),
            }
            for r in rows
        ]
        return {"events": events, "total": total, "limit": safe_limit, "offset": safe_offset}

    def summary(self) -> dict[str, Any]:
        counts = {sev: 0 for sev in SEVERITIES}
        counts_24h = {sev: 0 for sev in SEVERITIES}
        cutoff_24h = time.time() - 86400.0
        conn = self._connect()
        try:
            for row in conn.execute("SELECT severity, COUNT(*) AS cnt FROM status_events GROUP BY severity"):
                if row["severity"] in counts:
                    counts[row["severity"]] = int(row["cnt"])
            for row in conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM status_events WHERE last_seen_at >= ? GROUP BY severity",
                (cutoff_24h,),
            ):
                if row["severity"] in counts_24h:
                    counts_24h[row["severity"]] = int(row["cnt"])
        finally:
            conn.close()

        return {
            "total": sum(counts.values()),
            "counts": counts,
            "counts_24h": counts_24h,
            "attention_24h": counts_24h["high"] + counts_24h["critical"],
            "settings": self.get_settings(),
            "categories": CATEGORY_LABELS,
            "severities": SEVERITY_LABELS,
        }

    def clear(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM status_events WHERE category != 'audit'")
                deleted = max(0, cur.rowcount or 0)
                conn.commit()
                return deleted
            finally:
                conn.close()
