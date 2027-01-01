from fastapi import Body, FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, Response, StreamingResponse, FileResponse, JSONResponse, RedirectResponse
from starlette.background import BackgroundTask
from starlette.middleware.sessions import SessionMiddleware
from pathlib import Path
from collections import deque
from contextlib import asynccontextmanager
from typing import Literal
from threading import BoundedSemaphore, Event, Lock, Thread
from queue import Queue, Empty
from uuid import uuid4
import asyncio
import random
import time
import time as time_module
import shutil
import tempfile
import logging
import mimetypes
import html
from quii_archive import (
    ArchiveError,
    ArchiveCancelled,
    Recording,
    anonymize_faces,
    anonymize_worker_count,
    convert_video,
    extract_archive_jpeg,
    filter_motion_video,
    save_video,
)
from local_runtime import LocalRelay
from live_proxy import open_mp4_proxy
from status_log import (
    CATEGORY_LABELS as STATUS_CATEGORY_LABELS,
    SEVERITY_LABELS as STATUS_SEVERITY_LABELS,
    StatusLogStore,
    classify_error,
)
from auth import build_oauth_for_config, callback_url, oauth, settings as auth_settings
from security_store import (
    ANONYMIZED_ONLY_ROLES,
    DOWNLOAD_MODES,
    PRIVILEGED_ROLES,
    ROLE_LABELS,
    ROLES,
    SecurityStore,
)
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from dvrip import DVRIPCam
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import xml.etree.ElementTree as ET
import urllib.request
import urllib.parse
import urllib.error
import subprocess
import hashlib
import sqlite3
import secrets
import base64
import struct
import json
import re
import os
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

@asynccontextmanager
async def app_lifespan(app):
    local_relay.start()
    download_jobs.start()
    security_store.process_due_owner_transfers()
    status_log.prune()
    status_log.log(
        severity="info",
        category="system",
        code="APP_STARTED",
        title="Aplikacja uruchomiona",
        message="Serwer NVR został uruchomiony i zainicjował usługi podglądu oraz pobierania.",
        dedup_window=0,
    )
    if not (os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")):
        status_log.log(
            severity="critical",
            category="system",
            code="FFMPEG_MISSING",
            title="Brak FFmpeg",
            message="Nie znaleziono narzędzia FFmpeg — podgląd MP4 i eksport nagrań mogą nie działać.",
            hint="Zainstaluj pakiet ffmpeg lub ustaw zmienną środowiskową FFMPEG_BIN.",
        )
    if not (os.environ.get("FFPROBE_BIN") or shutil.which("ffprobe")):
        status_log.log(
            severity="high",
            category="system",
            code="FFPROBE_MISSING",
            title="Brak FFprobe",
            message="Nie znaleziono narzędzia FFprobe — weryfikacja parametrów strumieni RTSP jest wyłączona.",
            hint="Zainstaluj pakiet ffmpeg (zawierający ffprobe) lub ustaw FFPROBE_BIN.",
        )
    Thread(target=warm_direct_camera_inventory, daemon=True, name="nvr-direct-cam-warmup").start()
    scheduler = asyncio.create_task(time_sync_scheduler())
    health_monitor = asyncio.create_task(stream_health_monitor())
    try:
        yield
    finally:
        status_log.log(
            severity="info",
            category="system",
            code="APP_STOPPING",
            title="Zatrzymywanie aplikacji",
            message="Serwer NVR jest zatrzymywany.",
            dedup_window=0,
        )
        health_monitor.cancel()
        scheduler.cancel()
        download_jobs.stop()
        local_relay.stop()


app = FastAPI(lifespan=app_lifespan)
templates = Jinja2Templates(directory="templates")
mimetypes.add_type("text/javascript", ".mjs")
app.mount("/static", StaticFiles(directory="static"), name="static")

GO2RTC_API = os.environ.get(
    "GO2RTC_API", "http://127.0.0.1:1984" if os.name == "nt" else "http://go2rtc:1984"
).rstrip("/")
local_relay = LocalRelay(GO2RTC_API, Path(__file__).resolve().parent)
GO2RTC_RTSP = os.environ.get(
    "GO2RTC_RTSP", f"rtsp://{urllib.parse.urlparse(GO2RTC_API).hostname}:8554"
).rstrip("/")
LIVE_STREAM_LOCK = Lock()
LIVE_STREAM_SIGNATURES = {}
STREAM_RTSP_SOURCES: dict[str, str] = {}
STREAM_CONNECTION_INFO: dict[str, dict] = {}
DVR_CHANNEL_STREAM_KEYS: dict[tuple[int, int], set[str]] = {}
STREAM_COLOR_NORMALIZATION: dict[str, bool] = {}
HIKVISION_NVR_CACHE: dict[tuple[str, str], tuple[float, bool]] = {}
NVR_CONFIG_LOCKS_GUARD = Lock()
NVR_CONFIG_LOCKS: dict[int, Lock] = {}
DIRECT_CAMERA_PROBE_LOCK = Lock()
DIRECT_CAMERA_PROBE_CACHE: dict[tuple[str, str, int], tuple[float, dict]] = {}
# Some NVR firmwares silently cap ContentMgmt/search at 64 matches even when
# maxResults is higher.  Keep this explicit so calendar search can split a
# saturated time range instead of silently omitting later days.
HIKVISION_SEARCH_RESULT_LIMIT = 64
DISCOVERY_JOB_LOCK = Lock()
DISCOVERY_CANCEL = Event()
DISCOVERY_JOB: dict = {
    "running": False, "cancelled": False, "phase": "idle",
    "network": "", "network_index": 0, "network_completed": 0, "network_total": 0,
    "completed": 0, "total": 0,
    "current_ip": "", "batch_start": "", "batch_end": "",
    "started_at": 0.0, "elapsed_seconds": 0.0, "rate_per_second": 0.0, "eta_seconds": None,
    "devices": [], "error": "", "networks": [],
}

os.makedirs("data", exist_ok=True)


@app.middleware("http")
async def require_login_for_application(request: Request, call_next):
    """Enforce setup-lock before auth is enabled, and RBAC login afterwards."""
    path = request.url.path
    if path.startswith("/static/") or path.startswith("/auth/owner-transfer/confirm"):
        return await call_next(request)

    cfg = security_store.get_raw_config()
    auth_is_enabled = bool(cfg["enabled"]) or bool(auth_settings.enabled)

    if not auth_is_enabled:
        client_ip = request.client.host if request.client else "unknown"
        # Allow OAuth test login callback/start to proceed for the locked setup IP.
        allowed, lock_ip = security_store.check_or_claim_setup_lock(client_ip)
        if not allowed:
            msg = (
                f"Trwa wstępna konfiguracja zabezpieczeń z innego adresu lokalnego ({lock_ip}). "
                "Dostęp z innych urządzeń jest tymczasowo zablokowany."
            )
            if path.startswith("/api/"):
                return JSONResponse(status_code=403, content={"detail": msg})
            return HTMLResponse(
                content=(
                    "<!doctype html><html lang='pl'><head><meta charset='utf-8'>"
                    "<title>Konfiguracja w toku — NVR</title></head>"
                    "<body style='background:#171717;color:#f4f4f4;font-family:system-ui;"
                    "display:grid;place-items:center;min-height:100vh;margin:0'>"
                    "<main style='max-width:460px;padding:32px;background:#252525;"
                    f"border:1px solid #444;border-radius:12px;text-align:center'><h1>NVR</h1><p>{msg}</p></main></body></html>"
                ),
                status_code=403,
            )
        return await call_next(request)

    public = path.startswith("/login") or path.startswith("/auth/") or path == "/logout"
    if public:
        return await call_next(request)

    sess_user = request.session.get("user")
    if not sess_user:
        if path.startswith("/api/"):
            return JSONResponse(status_code=401, content={"detail": "Wymagane jest zalogowanie."})
        return RedirectResponse(url="/login", status_code=303)

    db_user = _current_db_user(request)
    if db_user is not None:
        if not db_user["active"] or db_user.get("is_expired"):
            request.session.clear()
            msg = "To konto zostało dezaktywowane lub jego ważność wygasła."
            if path.startswith("/api/"):
                return JSONResponse(status_code=403, content={"detail": msg})
            return RedirectResponse(url="/login?error=Konto+jest+nieaktywne+lub+wygasło.", status_code=303)
        if db_user["role"] == "pending":
            if path == "/pending" or path == "/api/session":
                return await call_next(request)
            if path.startswith("/api/"):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Konto oczekuje na akceptację administratora."},
                )
            return RedirectResponse(url="/pending", status_code=303)

    response = await call_next(request)
    return response


# Keep https_only=False so http://localhost always works; HTTPS origins still get SameSite=Lax.
app.add_middleware(
    SessionMiddleware,
    secret_key=auth_settings.session_secret or secrets.token_urlsafe(48),
    same_site="lax",
    https_only=False,
)


class NVR(BaseModel):
    name: str
    ip: str
    port: int
    user: str
    password: str
    vendor: str | None = None


class NVRUpdate(BaseModel):
    name: str
    ip: str
    port: int
    user: str
    password: str = ""
    vendor: str | None = None


class WebRTCOffer(BaseModel):
    dvr_id: int
    channel: int
    sdp: str
    stream: int = 2  # 2 = Substream (zapasowy), 1 = Mainstream (HQ)


class Camera(BaseModel):
    name: str
    ip: str
    port: int = 554
    user: str = "admin"
    password: str = ""
    rtsp_path: str = "/"
    vendor: str | None = None
    category_ids: list[int] = []


class DeviceScanRequest(BaseModel):
    targets: str = ""
    user: str = ""
    password: str = ""
    networks: list[str] = []


class DiscoveryNetworkSelection(BaseModel):
    networks: list[str] = []


class DeviceCategory(BaseModel):
    name: str
    hidden: bool = False


class CameraViewSlot(BaseModel):
    key: str
    label: str = ""
    hq: bool = False


class CameraViewPayload(BaseModel):
    name: str
    layout: str = "2x2"
    slots: list[CameraViewSlot | None] = []


class TimeSyncSettings(BaseModel):
    source: Literal["container", "ntp", "manual"] = "container"
    ntp_server: str = "pool.ntp.org"
    manual_time: str = ""
    interval_minutes: int = 10
    target_keys: list[str] = []
    enabled: bool = True
    dst_enabled: bool = True
    hidden: bool = False


class DeviceTimeSyncRequest(BaseModel):
    mode: Literal["auto", "container", "ntp", "manual"] = "auto"
    manual_date: str = ""
    manual_clock: str = ""
    manual_time: str = ""
    ntp_server: str = ""
    timezone_offset: str = ""
    dst_enabled: bool | None = None


class CategoryMembers(BaseModel):
    device_keys: list[str] = []


class DeviceAssignments(BaseModel):
    assignments: dict[str, int | None] = {}


class ChannelConfigUpdate(BaseModel):
    name: str = ""
    ip: str = ""
    port: int = 34567
    user: str = "admin"
    password: str = ""
    protocol: str = ""
    timesync: bool = True
    osd_show_time: bool | None = None
    osd_show_name: bool | None = None


class ChannelCameraTimeSyncRequest(BaseModel):
    password: str = ""


class StatusLogSettingsUpdate(BaseModel):
    retention_days: int | None = None
    max_entries: int | None = None
    min_severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    enabled_categories: list[str] | None = None
    diagnose_interval_seconds: int | None = None
    dedup_window_seconds: int | None = None
    status_poll_cache_seconds: int | None = None


class ClientStatusEvent(BaseModel):
    severity: Literal["info", "low", "medium", "high", "critical"] = "low"
    category: str = "bandwidth"
    code: str = "CLIENT_WARNING"
    title: str = ""
    message: str
    hint: str = ""
    detail: str = ""
    device_type: str = ""
    device_id: int | None = None
    device_name: str = ""
    device_ip: str = ""
    channel: int | None = None


def tdk_aes_encrypt_with_key(plaintext: str, key_hex: str) -> str:
    """AES-256-CBC (ZeroPadding) base64 helper used by /tdkcgi header & g.secure.ability salt."""
    iv_hex = b"0000000000000000".hex()
    raw = plaintext.encode("utf-8")
    if len(raw) > 0:
        rem = len(raw) % 16
        raw += b"\x00" * (16 - rem if rem != 0 else 16)
    else:
        raw = b"\x00" * 16
    encrypted = subprocess.check_output(
        ["openssl", "enc", "-aes-256-cbc", "-nopad", "-K", key_hex, "-iv", iv_hex],
        input=raw,
    )
    return base64.b64encode(encrypted).decode("ascii")


def tdk_aes_encrypt(password: str, user: str, nc: str) -> str:
    """Szyfrowanie hasła AES-256-CBC (ZeroPadding) dla protokołu Qualvision/TDK (/tdkcgi)."""
    key_hex = hashlib.sha256(f"{user}:{nc}".encode("utf-8")).hexdigest()
    return tdk_aes_encrypt_with_key(password, key_hex)


def tdk_send_command(ip: str, user: str, password: str, command: str, content: str = "", timeout: float = 12.0) -> ET.Element | None:
    nc = secrets.token_hex(16)
    enc_pwd = tdk_aes_encrypt(password, user, nc)
    xml_payload = (
        '<?xml version="1.0" encoding="utf-8"?>'
        "<envelope><header>"
        "<security>usernametoken</security>"
        f"<username>{user}</username>"
        f"<password>{enc_pwd}</password>"
        f"<nc>{nc}</nc>"
        "</header><body>"
        f"<command>{command}</command>"
        f"<content>{content}</content>"
        "</body></envelope>"
    ).encode("utf-8")

    req = urllib.request.Request(
        f"http://{ip}/tdkcgi",
        data=xml_payload,
        headers={"Content-Type": "application/xml"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            xml_text = resp.read().decode("utf-8", errors="replace")
        return ET.fromstring(xml_text)
    except (urllib.error.URLError, TimeoutError, OSError, ET.ParseError) as exc:
        if "status_log" in globals():
            status_log.log_classified(
                exc,
                title=f"TDKCGI: {command}",
                context="command" if isinstance(exc, (ET.ParseError, TimeoutError)) else "connection",
                device_type="nvr",
                device_ip=ip,
                port=80,
                protocol="TDKCGI",
                dedup_window=120.0,
            )
        return None


def fetch_tdkcgi_channels(nvr: NVR) -> list[dict] | None:
    """Pobiera listę, nazwy oraz status połączenia kanałów z rejestratora Qualvision/TDK (/tdkcgi)."""
    root = tdk_send_command(nvr.ip, nvr.user, nvr.password, "g.enc.chname")
    if root is None:
        return None

    err_el = root.find(".//error")
    err_code = err_el.text.strip() if err_el is not None and err_el.text else "-1"

    if err_code != "0":
        if err_code in ("-2", "-3", "-4"):
            raise HTTPException(
                status_code=401,
                detail=f"Rejestrator odrzucił logowanie (błędny użytkownik lub hasło, kod={err_code}).",
            )
        raise HTTPException(
            status_code=400,
            detail=f"Rejestrator zwrócił błąd autoryzacji/komendy (kod={err_code}).",
        )

    channels = []
    for idx, ch_el in enumerate(root.findall(".//ch")):
        id_text = ch_el.findtext("id")
        name_text = ch_el.findtext("name")
        ch_num = int(id_text) if id_text and id_text.isdigit() else (idx + 1)
        ch_name = (name_text or "").strip() or f"Kanał {ch_num}"
        channels.append({"channel_number": ch_num, "name": ch_name})

    return channels


def fetch_tdkcgi_channel_status(nvr: NVR) -> dict[int, bool] | None:
    """Read transient camera connection state without changing stored names."""
    root = tdk_send_command(nvr.ip, nvr.user, nvr.password, "get.channelmanagement.status")
    if root is None:
        return None

    states: dict[int, bool] = {}
    for channel in root.findall(".//channel"):
        channel_id = channel.findtext("id")
        connection = (channel.findtext(".//connection") or "").strip().lower()
        if channel_id and channel_id.isdigit():
            states[int(channel_id)] = connection == "connected"
    return states


class SafeDVRIPCam(DVRIPCam):
    """Rozszerzenie DVRIPCam z python-dvr dla rejestratorów Xiongmai (XM NETIP)."""

    def _recv_exact(self, length: int) -> bytes:
        buf = b""
        while len(buf) < length:
            chunk = self.socket.recv(length - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def send(self, msg, data=None):
        if self.socket is None:
            return {"Ret": 101}

        if data is None:
            data = {}

        payload = json.dumps(data, ensure_ascii=False).encode("utf-8") if isinstance(data, dict) else b""
        pkt = (
            struct.pack(
                "<BB2xII2xHI",
                255,
                0,
                self.session,
                self.packet_count,
                msg,
                len(payload) + 2,
            )
            + payload
            + b"\x0a\x00"
        )
        self.socket.sendall(pkt)
        self.packet_count += 1

        header = self._recv_exact(20)
        if len(header) < 20:
            return {"Ret": 101, "Error": "Brak nagłówka odpowiedzi z NVR"}

        head, version, session_id, seq, msgid, len_data = struct.unpack("<BB2xII2xHI", header)
        if head != 255:
            return {"Ret": 101, "Error": f"Nieznany protokół binarny (nagłówek=0x{head:02x})"}

        if session_id:
            self.session = session_id

        if len_data <= 0:
            return {"Ret": 101, "MsgId": msgid}

        raw_body = self._recv_exact(len_data)
        cleaned = raw_body.rstrip(b"\x00\x0a\r ")
        if not cleaned:
            return {"Ret": 101, "MsgId": msgid}

        text = cleaned.decode("utf-8", errors="replace")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            last_brace = text.rfind("}")
            if last_brace != -1:
                try:
                    return json.loads(text[: last_brace + 1])
                except json.JSONDecodeError:
                    pass
            return {"Ret": 101, "Raw": text}

    def safe_login(self) -> tuple[bool, str]:
        self.connect()
        self.socket.settimeout(5.0)
        res = self.send(
            1000,
            {
                "EncryptType": "MD5",
                "LoginType": "DVRIP-Web",
                "PassWord": self.hash_pass,
                "UserName": self.user,
            },
        )
        if not isinstance(res, dict):
            return False, "Nieprawidłowa odpowiedź logowania z NVR"

        ret = res.get("Ret", 0)
        if ret not in (100, 515):
            info = classify_error(
                res.get("Error") or f"Ret={ret}",
                context="auth",
                device_ip=self.ip,
                port=self.port,
                protocol="NETIP",
                ret_code=ret if isinstance(ret, int) else None,
            )
            return False, info["message"]

        session_str = res.get("SessionID")
        if isinstance(session_str, str) and session_str.startswith("0x"):
            self.session = int(session_str, 16)

        return True, "OK"


DB_PATH = "data/dvrs.db"


def connect_db(db_path: str = DB_PATH, timeout: float = 5.0) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=timeout)
    conn.execute(f"PRAGMA busy_timeout = {max(0, int(timeout * 1000))}")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def init_db():
    conn = connect_db(timeout=10.0)
    conn.execute("PRAGMA journal_mode = WAL")
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS dvrs
                 (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, port INTEGER, user TEXT, password TEXT,
                  vendor TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS channels
                 (id INTEGER PRIMARY KEY,
                  dvr_id INTEGER,
                  channel_number INTEGER,
                  name TEXT,
                  FOREIGN KEY(dvr_id) REFERENCES dvrs(id) ON DELETE CASCADE)''')
    c.execute('''CREATE TABLE IF NOT EXISTS cameras
                 (id INTEGER PRIMARY KEY, name TEXT NOT NULL, ip TEXT NOT NULL,
                  port INTEGER NOT NULL DEFAULT 554, user TEXT, password TEXT,
                  rtsp_path TEXT NOT NULL DEFAULT '/')''')
    c.execute('''CREATE TABLE IF NOT EXISTS device_categories
                 (id INTEGER PRIMARY KEY, name TEXT NOT NULL, hidden INTEGER NOT NULL DEFAULT 0,
                  system_key TEXT UNIQUE)''')
    c.execute('''CREATE TABLE IF NOT EXISTS device_category_items
                 (category_id INTEGER NOT NULL, device_type TEXT NOT NULL,
                  device_id INTEGER NOT NULL,
                 PRIMARY KEY(category_id, device_type, device_id))''')
    c.execute('''CREATE TABLE IF NOT EXISTS time_sync_settings
                 (id INTEGER PRIMARY KEY CHECK (id = 1), source TEXT NOT NULL,
                  ntp_server TEXT NOT NULL, manual_time TEXT NOT NULL,
                  interval_minutes INTEGER NOT NULL, target_keys TEXT NOT NULL,
                  enabled INTEGER NOT NULL, last_run_at REAL NOT NULL DEFAULT 0,
                  dst_enabled INTEGER NOT NULL DEFAULT 1)''')
    try:
        c.execute("ALTER TABLE time_sync_settings ADD COLUMN dst_enabled INTEGER NOT NULL DEFAULT 1")
    except sqlite3.OperationalError:
        pass
    c.execute("INSERT OR IGNORE INTO time_sync_settings (id, source, ntp_server, manual_time, interval_minutes, target_keys, enabled, last_run_at, dst_enabled) VALUES (1, 'container', 'pool.ntp.org', '', 10, '[]', 1, 0, 1)")
    c.execute('''CREATE TABLE IF NOT EXISTS discovery_networks
                 (cidr TEXT PRIMARY KEY, first_seen_at REAL NOT NULL, last_seen_at REAL NOT NULL,
                  devices_seen INTEGER NOT NULL DEFAULT 0)''')
    c.execute('''CREATE TABLE IF NOT EXISTS discovery_scan_networks
                 (cidr TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1, hidden INTEGER NOT NULL DEFAULT 0,
                 custom INTEGER NOT NULL DEFAULT 0)''')
    c.execute('''CREATE TABLE IF NOT EXISTS download_jobs
                 (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, created_at REAL NOT NULL,
                  started_at REAL, finished_at REAL, dvr_id INTEGER NOT NULL,
                  dvr_name TEXT NOT NULL, channel INTEGER NOT NULL, camera_name TEXT NOT NULL,
                  recording_date TEXT NOT NULL, start_time TEXT NOT NULL, end_time TEXT NOT NULL,
                  filename TEXT, output_format TEXT NOT NULL, quality TEXT NOT NULL,
                  anonymized INTEGER NOT NULL, status TEXT NOT NULL, stage TEXT NOT NULL,
                  progress REAL NOT NULL DEFAULT 0, result_path TEXT, result_name TEXT,
                  error TEXT, duration_seconds REAL NOT NULL DEFAULT 0)''')
    c.execute('''CREATE INDEX IF NOT EXISTS download_jobs_owner_created
                 ON download_jobs(owner_id, created_at DESC)''')
    try:
        c.execute("ALTER TABLE download_jobs ADD COLUMN fps TEXT NOT NULL DEFAULT 'original'")
    except sqlite3.OperationalError:
        pass
    for migration_sql in (
        "ALTER TABLE download_jobs ADD COLUMN clip_duration_seconds REAL NOT NULL DEFAULT 0",
        "ALTER TABLE download_jobs ADD COLUMN download_seconds REAL NOT NULL DEFAULT 0",
        "ALTER TABLE download_jobs ADD COLUMN process_seconds REAL NOT NULL DEFAULT 0",
        "ALTER TABLE download_jobs ADD COLUMN downloaded_bytes INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE download_jobs ADD COLUMN alarm_only INTEGER NOT NULL DEFAULT 0",
    ):
        try:
            c.execute(migration_sql)
        except sqlite3.OperationalError:
            pass
    try:
        c.execute("ALTER TABLE discovery_scan_networks ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE discovery_scan_networks ADD COLUMN custom INTEGER NOT NULL DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    try:
        c.execute("ALTER TABLE dvrs ADD COLUMN vendor TEXT")
    except sqlite3.OperationalError:
        pass
    # A category is a folder, not a tag: a device can belong to one custom
    # category at most. Existing experimental rows are normalised on upgrade.
    c.execute('''DELETE FROM device_category_items WHERE rowid NOT IN
                 (SELECT MIN(rowid) FROM device_category_items GROUP BY device_type, device_id)''')
    c.execute('''CREATE UNIQUE INDEX IF NOT EXISTS one_custom_category_per_device
                 ON device_category_items(device_type, device_id)''')
    # The system group is permanent. It is a virtual group, so it needs no rows
    # in device_category_items and always contains every recorder and camera.
    c.execute("INSERT OR IGNORE INTO device_categories (name, hidden, system_key) VALUES ('Wszystkie urządzenia', 0, 'all')")
    c.execute('''CREATE TABLE IF NOT EXISTS nvr_channel_credentials
                 (dvr_id INTEGER NOT NULL, channel_number INTEGER NOT NULL,
                  password TEXT NOT NULL,
                  PRIMARY KEY(dvr_id, channel_number))''')
    c.execute('''CREATE TABLE IF NOT EXISTS nvr_channel_cameras
                 (dvr_id INTEGER NOT NULL, channel_number INTEGER NOT NULL,
                  enabled INTEGER NOT NULL DEFAULT 1,
                  cam_ip TEXT NOT NULL,
                  cam_port INTEGER NOT NULL DEFAULT 554,
                  cam_user TEXT NOT NULL DEFAULT '',
                  cam_password TEXT NOT NULL DEFAULT '',
                  remoteid TEXT NOT NULL DEFAULT '1',
                  protocol TEXT NOT NULL DEFAULT '',
                  main_rtsp_path TEXT NOT NULL DEFAULT '',
                  sub_rtsp_path TEXT NOT NULL DEFAULT '',
                  updated_at REAL NOT NULL DEFAULT 0,
                  PRIMARY KEY(dvr_id, channel_number))''')
    # Connection state is transient and must never be persisted as part of a
    # channel name. Remove labels written by older versions of the application.
    c.execute("UPDATE channels SET name = REPLACE(name, ' [offline]', '') WHERE name LIKE '% [offline]'")
    c.execute('''CREATE TABLE IF NOT EXISTS camera_views
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                  layout TEXT NOT NULL DEFAULT '2x2',
                  slots_json TEXT NOT NULL DEFAULT '[]',
                  updated_at REAL NOT NULL DEFAULT 0)''')
    conn.commit()
    conn.close()


init_db()
status_log = StatusLogStore("data/dvrs.db")
security_store = SecurityStore("data/dvrs.db")


def _audit_event(
    *,
    code: str,
    title: str,
    message: str,
    detail: str = "",
    device_id: int | None = None,
    device_name: str = "",
    channel: int | None = None,
) -> int:
    """Write an immutable security/download audit entry to status_events."""
    return status_log.log(
        severity="info",
        category="audit",
        code=code,
        title=title,
        message=message,
        detail=detail,
        device_id=device_id,
        device_name=device_name,
        channel=channel,
        dedup_window=0,
    )


def _request_origin(request: Request) -> str:
    return f"{request.url.scheme}://{request.url.netloc}".rstrip("/")


def _get_oauth_registry():
    cfg = security_store.get_raw_config()
    if cfg["providers"]:
        return build_oauth_for_config(cfg), cfg
    return oauth, cfg


def _current_db_user(request: Request) -> dict | None:
    sess = request.session.get("user")
    if not sess:
        return None
    email = sess.get("email")
    if not email:
        return None
    return security_store.get_user_by_email(email)


def _require_privileged_user(request: Request, *, require_super_admin: bool = False) -> dict:
    """When auth is enabled, enforce admin/super_admin. During initial setup (disabled), allow locked IP."""
    cfg = security_store.get_raw_config()
    if not cfg["enabled"] and not auth_settings.enabled:
        return {"id": 0, "email": "setup@local", "name": "Konfiguracja lokalna", "role": "super_admin", "is_owner": True}
    user = _current_db_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Wymagane jest zalogowanie.")
    if require_super_admin and user["role"] != "super_admin":
        raise HTTPException(status_code=403, detail="Ta operacja wymaga roli super-administratora.")
    if user["role"] not in PRIVILEGED_ROLES:
        raise HTTPException(status_code=403, detail="Brak uprawnień administratora.")
    return user


def fetch_nvr_channels(nvr: NVR) -> list[dict]:
    """Pobiera listę kanałów z Hikvision ISAPI, Qualvision/TDK lub Xiongmai NETIP."""
    hikvision_channels = fetch_hikvision_channels(nvr)
    if hikvision_channels is not None:
        return hikvision_channels
    tdk_channels = fetch_tdkcgi_channels(nvr)
    if tdk_channels is not None and len(tdk_channels) > 0:
        return tdk_channels

    cam = SafeDVRIPCam(nvr.ip, user=nvr.user, password=nvr.password, port=nvr.port)
    try:
        ok, msg = cam.safe_login()
        if not ok:
            status_log.log_classified(
                msg,
                title=f"Logowanie do NVR ({nvr.name or nvr.ip})",
                context="auth",
                device_type="nvr",
                device_name=nvr.name or "",
                device_ip=nvr.ip,
                port=nvr.port,
                protocol="NETIP",
            )
            raise HTTPException(status_code=401, detail=msg)

        session_hex = f"0x{cam.session:08X}"

        res = cam.send(1048, {"Name": "ChannelTitle", "SessionID": session_hex})
        titles = res.get("ChannelTitle") if isinstance(res, dict) else None

        if not titles or not isinstance(titles, list):
            res_cfg = cam.send(1042, {"Name": "ChannelTitle", "SessionID": session_hex})
            if isinstance(res_cfg, dict):
                titles = res_cfg.get("ChannelTitle")

        if not titles or not isinstance(titles, list):
            res_sys = cam.send(1020, {"Name": "SystemInfo", "SessionID": session_hex})
            sys_info = res_sys.get("SystemInfo", {}) if isinstance(res_sys, dict) else {}
            total_ch = int(sys_info.get("VideoInChannel", 0)) + int(sys_info.get("DigChannel", 0))
            if total_ch > 0:
                titles = [f"Kanał {i + 1}" for i in range(total_ch)]

        if not titles or not isinstance(titles, list):
            raise ValueError(f"Urządzenie nie zwróciło listy kanałów (odpowiedź: {res})")

        channels = []
        for idx, item in enumerate(titles):
            if isinstance(item, dict):
                ch_name = item.get("Name") or item.get("Title") or f"Kanał {idx + 1}"
            else:
                ch_name = str(item).strip() or f"Kanał {idx + 1}"
            channels.append({"channel_number": idx + 1, "name": ch_name})

        return channels
    except HTTPException:
        raise
    except Exception as e:
        info = status_log.log_classified(
            e,
            title=f"Komunikacja z NVR ({nvr.name or nvr.ip})",
            context="connection",
            device_type="nvr",
            device_name=nvr.name or "",
            device_ip=nvr.ip,
            port=nvr.port,
            protocol="NETIP",
        )
        raise HTTPException(status_code=400, detail=info["message"])
    finally:
        try:
            cam.close()
        except Exception:
            pass


def xml_local_name(element: ET.Element) -> str:
    """Return an XML tag name without its optional namespace."""
    return element.tag.rsplit("}", 1)[-1]


def hikvision_isapi_get(ip: str, user: str, password: str, path: str,
                        timeout: float = 5) -> bytes | None:
    """Read a Hikvision ISAPI endpoint using its standard Digest authentication."""
    url = f"http://{ip}{path}"
    password_manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
    password_manager.add_password(None, url, user, password)
    opener = urllib.request.build_opener(
        urllib.request.HTTPDigestAuthHandler(password_manager),
        urllib.request.HTTPBasicAuthHandler(password_manager),
    )
    try:
        with opener.open(url, timeout=timeout) as response:
            return response.read()
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        return None


def hikvision_isapi_post(ip: str, user: str, password: str, path: str, payload: bytes,
                         timeout: float = 15, method: str = "POST") -> bytes | None:
    """POST/PUT to Hikvision ISAPI with the device's Digest authentication."""
    url = f"http://{ip}{path}"
    password_manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
    password_manager.add_password(None, url, user, password)
    opener = urllib.request.build_opener(
        urllib.request.HTTPDigestAuthHandler(password_manager),
        urllib.request.HTTPBasicAuthHandler(password_manager),
    )
    request = urllib.request.Request(url, data=payload,
                                     headers={"Content-Type": "application/xml; charset=utf-8"}, method=method)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.read()
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        return None


def xml_descendant_text(element: ET.Element, name: str) -> str:
    """Read a descendant regardless of the ISAPI XML namespace variant."""
    for child in element.iter():
        if xml_local_name(child) == name:
            return (child.text or "").strip()
    return ""


def hikvision_datetime(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def hikvision_recording_token(start: datetime, end: datetime) -> str:
    payload = f"{start.isoformat()}|{end.isoformat()}".encode("utf-8")
    return "hikvision:" + base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def hikvision_search_recordings(ip: str, user: str, password: str, channel: int,
                                start: datetime, end: datetime) -> list[dict]:
    """Search archive segments through Hikvision ISAPI ContentMgmt.

    Hikvision numbers the main recording track as ``channel * 100 + 1``.  The
    search response supplies the playback URI required by its download API.
    """
    track_id = channel * 100 + 1
    search_id = str(uuid4())
    start_iso, end_iso = (value.strftime("%Y-%m-%dT%H:%M:%SZ") for value in (start, end))
    body = f'''<?xml version="1.0" encoding="UTF-8"?>
<CMSearchDescription version="1.0" xmlns="http://www.isapi.org/ver20/XMLSchema">
  <searchID>{search_id}</searchID>
  <trackIDList><trackID>{track_id}</trackID></trackIDList>
  <timeSpanList><timeSpan><startTime>{start_iso}</startTime><endTime>{end_iso}</endTime></timeSpan></timeSpanList>
  <contentTypeList><contentType>video</contentType></contentTypeList>
  <maxResults>1000</maxResults><searchResultPostion>0</searchResultPostion>
</CMSearchDescription>'''.encode("utf-8")
    payload = hikvision_isapi_post(ip, user, password, "/ISAPI/ContentMgmt/search", body, timeout=20)
    if not payload:
        raise ArchiveError("Rejestrator Hikvision nie odpowiedział na wyszukiwanie archiwum.")
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as exc:
        raise ArchiveError("Hikvision zwrócił nieprawidłową odpowiedź archiwum.") from exc
    status = xml_descendant_text(root, "responseStatusStrg").upper()
    if status in {"NO MATCHES", "NO MATCH"}:
        return []
    if status and status not in {"OK", "MORE"}:
        raise ArchiveError(f"Hikvision odrzucił wyszukiwanie archiwum ({status}).")
    results = []
    for item in root.iter():
        if xml_local_name(item) != "searchMatchItem":
            continue
        start_at = hikvision_datetime(xml_descendant_text(item, "startTime"))
        end_at = hikvision_datetime(xml_descendant_text(item, "endTime"))
        playback_uri = xml_descendant_text(item, "playbackURI")
        if not start_at or not end_at or end_at <= start_at or not playback_uri:
            continue
        results.append({"start": start_at, "end": end_at, "playback_uri": playback_uri,
                        "filename": hikvision_recording_token(start_at, end_at)})
    return sorted(results, key=lambda item: item["start"])


def hikvision_search_all_recordings(ip: str, user: str, password: str, channel: int,
                                    start: datetime, end: datetime) -> list[dict]:
    """Search every segment, splitting ranges which hit the NVR's result cap."""
    segments = hikvision_search_recordings(ip, user, password, channel, start, end)
    if len(segments) >= HIKVISION_SEARCH_RESULT_LIMIT and end - start > timedelta(minutes=1):
        midpoint = start + (end - start) / 2
        # ISAPI uses whole-second timestamps; a precise midpoint avoids gaps
        # and duplicate result pages while preserving the complete interval.
        midpoint = midpoint.replace(microsecond=0)
        if midpoint > start and midpoint < end:
            segments = [
                *hikvision_search_all_recordings(ip, user, password, channel, start, midpoint),
                *hikvision_search_all_recordings(ip, user, password, channel, midpoint, end),
            ]
    unique = {item["filename"]: item for item in segments}
    return sorted(unique.values(), key=lambda item: item["start"])


def hikvision_recording_files(ip: str, user: str, password: str, channel: int, date: str) -> list[dict]:
    day_start = datetime.strptime(date, "%Y-%m-%d")
    segments = hikvision_search_recordings(ip, user, password, channel, day_start,
                                           day_start + timedelta(days=1))
    files = []
    for index, segment in enumerate(segments, start=1):
        duration = round((segment["end"] - segment["start"]).total_seconds())
        files.append({
            "filename": segment["filename"],
            "start_time": segment["start"].strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": segment["end"].strftime("%Y-%m-%d %H:%M:%S"),
            "time_only_start": segment["start"].strftime("%H:%M:%S"),
            "time_only_end": segment["end"].strftime("%H:%M:%S"),
            "duration_seconds": duration,
            "duration_formatted": str(timedelta(seconds=duration)),
            "size_kb": 0, "size_mb": 0, "index": index,
        })
    return files


def select_hikvision_recordings(ip: str, user: str, password: str, channel: int, date: str,
                                filename: str | None, start_time: str, end_time: str) -> list[dict]:
    day_start = datetime.strptime(date, "%Y-%m-%d")
    begin = datetime.fromisoformat(f"{date}T{start_time}")
    finish = datetime.fromisoformat(f"{date}T{end_time}")
    matches = hikvision_search_recordings(ip, user, password, channel, day_start,
                                           day_start + timedelta(days=1))
    if filename:
        matches = [item for item in matches if item["filename"] == filename]
        if not matches:
            raise HTTPException(status_code=404, detail="Wybrany plik nie jest już dostępny w archiwum Hikvision.")
        return matches
    # A new search for the exact requested range gives the recorder a
    # playback URI whose embedded name/size remain valid for download.
    selected = hikvision_search_recordings(ip, user, password, channel, begin, finish)
    if not selected:
        raise HTTPException(status_code=404, detail="Brak nagrań w wybranym zakresie.")
    # ISAPI download is based on a single returned playback URI. Do not merge
    # unrelated archive fragments: the UI supplies one file at a time.
    if len(selected) > 1:
        raise HTTPException(status_code=422,
                            detail="Wybrany zakres obejmuje kilka segmentów Hikvision. Pobierz je osobno z listy.")
    return selected


def hikvision_playback_uri_for_span(playback_uri: str, start: datetime, end: datetime) -> str:
    """Constrain a returned ISAPI playback URI to the requested interval."""
    parts = urllib.parse.urlsplit(playback_uri)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    replacements = {
        "starttime": start.strftime("%Y%m%dT%H%M%SZ"),
        "endtime": end.strftime("%Y%m%dT%H%M%SZ"),
    }
    updated, seen = [], set()
    for key, value in query:
        lower = key.lower()
        if lower in replacements:
            updated.append((key, replacements[lower]))
            seen.add(lower)
        else:
            updated.append((key, value))
    for key, value in replacements.items():
        if key not in seen:
            updated.append((key, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(updated), parts.fragment))


def hikvision_expected_bytes_from_uri(playback_uri: str) -> int:
    """Extract embedded byte size hint from Hikvision ISAPI playbackURI query if present."""
    try:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(playback_uri).query)
        for key, values in query.items():
            if key.lower() == "size" and values:
                raw = str(values[0]).strip()
                if raw.isdigit():
                    return max(0, int(raw))
    except ValueError:
        pass
    return 0


def hikvision_download_video(ip: str, user: str, password: str, playback_uri: str,
                             target: Path, is_cancelled=None, progress_callback=None) -> tuple[str, float, int]:
    """Download a Hikvision archive segment returned by ISAPI search.

    The ``ContentMgmt/download`` endpoint returns a media container; FFmpeg is
    subsequently used in container mode, preserving the user's output choice.
    """
    url = f"http://{ip}/ISAPI/ContentMgmt/download"
    password_manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
    password_manager.add_password(None, url, user, password)
    opener = urllib.request.build_opener(
        urllib.request.HTTPDigestAuthHandler(password_manager),
        urllib.request.HTTPBasicAuthHandler(password_manager),
    )
    payload = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
               "<downloadRequest version=\"1.0\" xmlns=\"http://www.isapi.org/ver20/XMLSchema\">"
               f"<playbackURI>{html.escape(playback_uri)}</playbackURI>"
               "</downloadRequest>").encode("utf-8")
    request = urllib.request.Request(url, data=payload,
                                     headers={"Content-Type": "application/xml; charset=utf-8"}, method="POST")
    total = 0
    uri_expected = hikvision_expected_bytes_from_uri(playback_uri)
    limit = int(os.environ.get("ARCHIVE_MAX_BYTES", str(4 * 1024**3)))
    last_progress_at = 0.0
    try:
        with opener.open(request, timeout=30) as response, target.open("wb") as output:
            header_len = response.headers.get("Content-Length") if getattr(response, "headers", None) else None
            header_expected = int(header_len) if header_len and str(header_len).strip().isdigit() else 0
            expected_bytes = header_expected if header_expected > 0 else uri_expected
            chunk_index = 0
            while True:
                if is_cancelled and is_cancelled():
                    raise ArchiveCancelled("Pobieranie materiału zostało anulowane przez użytkownika.")
                chunk = response.read(131072)
                if not chunk:
                    break
                chunk_index += 1
                total += len(chunk)
                if total > limit:
                    raise ArchiveError("Nagranie przekracza limit rozmiaru. Wybierz krótszy zakres.")
                output.write(chunk)
                if progress_callback:
                    now = time_module.monotonic()
                    if chunk_index == 1 or (now - last_progress_at) >= 0.25:
                        progress_callback(total, expected_bytes)
                        last_progress_at = now
            if progress_callback and total > 0:
                progress_callback(total, max(expected_bytes, total))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        raise ArchiveError("Nie udało się pobrać nagrania z Hikvision przez ISAPI.") from exc
    if total == 0:
        raise ArchiveError("Hikvision nie zwrócił danych nagrania.")
    # The container input does not need an exact rate for copy/remux; it is
    # retained for code paths which request re-encoding.
    return "h264", 25.0, 1


def fetch_hikvision_channels(nvr: NVR) -> list[dict] | None:
    """List IP-input channels exposed by a Hikvision recorder through ISAPI.

    ``None`` means that the endpoint is not available, allowing the legacy
    recorder protocols to be tried. An empty list is a valid ISAPI response
    from a recorder with no connected cameras.
    """
    payload = hikvision_isapi_get(nvr.ip, nvr.user, nvr.password,
                                  "/ISAPI/ContentMgmt/InputProxy/channels", timeout=2)
    if not payload:
        return None
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return None
    if xml_local_name(root) != "InputProxyChannelList":
        return None
    HIKVISION_NVR_CACHE[(nvr.ip, nvr.user)] = (time.time(), True)

    channels: list[dict] = []
    for item in root.iter():
        if xml_local_name(item) != "InputProxyChannel":
            continue
        values = {xml_local_name(child): (child.text or "").strip() for child in item}
        try:
            channel_number = int(values.get("id", ""))
        except ValueError:
            continue
        channels.append({"channel_number": channel_number,
                         "name": values.get("name") or f"Kanał {channel_number}"})
    return channels


def hikvision_device_kind(ip: str, user: str, password: str) -> str | None:
    """Use Hikvision's deviceInfo endpoint to distinguish camera from NVR."""
    if not user:
        return None
    payload = hikvision_isapi_get(ip, user, password, "/ISAPI/System/deviceInfo", timeout=2)
    if not payload:
        return None
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return None
    values = " ".join((element.text or "") for element in root.iter()).lower()
    if any(marker in values for marker in ("ipcamera", "ip camera", "network camera")):
        return "camera"
    if any(marker in values for marker in ("nvr", "network video recorder", "digital video recorder")):
        return "nvr"
    return None


def is_hikvision_nvr(ip: str, user: str, password: str) -> bool:
    """Recognise a Hikvision recorder once and cache the result briefly."""
    key = (ip, user)
    cached = HIKVISION_NVR_CACHE.get(key)
    now = time.time()
    if cached and now - cached[0] < 300:
        return cached[1]
    payload = hikvision_isapi_get(ip, user, password, "/ISAPI/ContentMgmt/InputProxy/channels")
    try:
        result = bool(payload and xml_local_name(ET.fromstring(payload)) == "InputProxyChannelList")
    except ET.ParseError:
        result = False
    HIKVISION_NVR_CACHE[key] = (now, result)
    return result


def hikvision_rtsp_path(channel: int, stream: int) -> str:
    """Return the documented Hikvision RTSP path for a recorder channel."""
    profile = 1 if stream == 1 else 2
    return f"/Streaming/Channels/{channel}0{profile}"


def nvr_rtsp_url(ip: str, user: str, password: str, channel: int, stream: int,
                 hikvision: bool) -> str:
    u_enc = urllib.parse.quote(user, safe="")
    p_enc = urllib.parse.quote(password, safe="")
    path = hikvision_rtsp_path(channel, stream) if hikvision else f"/mode=real&idc={channel}&ids={stream}"
    return f"rtsp://{u_enc}:{p_enc}@{ip}:554{path}#media=video"


NVR_CHANNEL_CONFIGS_CACHE: dict[int, tuple[float, dict[int, dict]]] = {}
NVR_CHANNEL_CONFIGS_TTL = 300  # seconds
NVR_CHANNEL_CONFIGS_FALLBACK_TTL = 30  # seconds when using persisted SQLite fallback
DIRECT_CAMERA_OK_TTL = 600  # seconds
DIRECT_CAMERA_RETRY_TTL = 45  # seconds before retrying direct connection after busy/unreachable
CAMERA_PROBE_LOCKS_GUARD = Lock()
CAMERA_PROBE_LOCKS: dict[str, Lock] = {}


def _nvr_config_lock(dvr_id: int) -> Lock:
    with NVR_CONFIG_LOCKS_GUARD:
        return NVR_CONFIG_LOCKS.setdefault(dvr_id, Lock())


def _camera_probe_lock(cam_ip: str) -> Lock:
    with CAMERA_PROBE_LOCKS_GUARD:
        return CAMERA_PROBE_LOCKS.setdefault(cam_ip, Lock())


def canonical_direct_stream_name(cam_ip: str, remote_id: str | int = "1", stream_id: int = 2) -> str:
    """Canonical go2rtc stream key per physical camera IP + profile to deduplicate connections across NVRs."""
    ip_slug = re.sub(r"[^0-9a-zA-Z]+", "_", cam_ip.strip()).strip("_")
    rem_slug = re.sub(r"[^0-9a-zA-Z]+", "_", str(remote_id or "1").strip()).strip("_") or "1"
    return f"cam_ip_{ip_slug}_r{rem_slug}_s_{stream_id}"


def resolve_masked_channel_password(dvr_id: int, channel_number: int,
                                    raw_password: str | None, nvr_password: str,
                                    cam_ip: str = "") -> str:
    """Resolve a usable camera password when firmware masks ('******') or omits it."""
    is_masked = raw_password is None or (bool(raw_password) and set(raw_password) == {"*"})
    try:
        with connect_db() as conn:
            override = conn.execute(
                "SELECT password FROM nvr_channel_credentials WHERE dvr_id = ? AND channel_number = ?",
                (dvr_id, channel_number),
            ).fetchone()
            if isinstance(override, tuple) and override and override[0]:
                return override[0]
            if not is_masked and raw_password:
                return raw_password
            if cam_ip:
                cam_row = conn.execute(
                    "SELECT password FROM cameras WHERE ip = ? AND password IS NOT NULL AND password != ''",
                    (cam_ip,),
                ).fetchone()
                if isinstance(cam_row, tuple) and cam_row and cam_row[0]:
                    return cam_row[0]
                shared_row = conn.execute(
                    """SELECT cam_password FROM nvr_channel_cameras
                       WHERE cam_ip = ? AND cam_password IS NOT NULL AND cam_password != ''
                       ORDER BY updated_at DESC LIMIT 1""",
                    (cam_ip,),
                ).fetchone()
                if isinstance(shared_row, tuple) and shared_row and shared_row[0] and set(shared_row[0]) != {"*"}:
                    return shared_row[0]
    except sqlite3.Error:
        if not is_masked and raw_password is not None:
            return raw_password
    if not is_masked and raw_password == "":
        return ""
    return nvr_password


CAMERA_THUMB_DIR = Path("data/camera-thumbnails")


def purge_channel_orientation_thumbnails(dvr_id: int, channel_number: int | None = None) -> None:
    """Remove cached orientation thumbnails when a channel or camera assignment changes."""
    if not CAMERA_THUMB_DIR.exists():
        return
    prefix = (
        f"nvr_{dvr_id}_ch_{channel_number}_"
        if channel_number is not None
        else f"nvr_{dvr_id}_ch_"
    )
    for item in CAMERA_THUMB_DIR.glob(f"{prefix}*"):
        try:
            item.unlink()
        except OSError:
            pass


def invalidate_nvr_channel_streams(dvr_id: int, channel_number: int | None = None) -> None:
    """Drop cached direct-camera configs and go2rtc stream signatures after a channel edit."""
    purge_channel_orientation_thumbnails(dvr_id, channel_number)
    cached = NVR_CHANNEL_CONFIGS_CACHE.pop(dvr_id, None)
    affected_ips: set[str] = set()
    if cached:
        for ch_num, cfg in cached[1].items():
            if channel_number is None or ch_num == channel_number:
                if cfg.get("ip"):
                    affected_ips.add(cfg["ip"])
    with DIRECT_CAMERA_PROBE_LOCK:
        if affected_ips:
            for key in [k for k in DIRECT_CAMERA_PROBE_CACHE if k[0] in affected_ips]:
                DIRECT_CAMERA_PROBE_CACHE.pop(key, None)
        elif channel_number is None:
            DIRECT_CAMERA_PROBE_CACHE.clear()

    prefix = (
        f"nvr_{dvr_id}_ch_{channel_number}_s_"
        if channel_number is not None
        else f"nvr_{dvr_id}_ch_"
    )
    with LIVE_STREAM_LOCK:
        stale = {key for key in LIVE_STREAM_SIGNATURES if key.startswith(prefix)}
        for (did, ch_num), names in list(DVR_CHANNEL_STREAM_KEYS.items()):
            if did == dvr_id and (channel_number is None or ch_num == channel_number):
                stale.update(names)
                DVR_CHANNEL_STREAM_KEYS.pop((did, ch_num), None)
        for key in stale:
            LIVE_STREAM_SIGNATURES.pop(key, None)
            STREAM_RTSP_SOURCES.pop(key, None)
            STREAM_CONNECTION_INFO.pop(key, None)


def _load_persisted_nvr_channel_cameras(dvr_id: int) -> dict[int, dict]:
    configs: dict[int, dict] = {}
    try:
        with connect_db() as conn:
            rows = conn.execute(
                """SELECT channel_number, enabled, cam_ip, cam_port, cam_user, cam_password,
                          remoteid, protocol, main_rtsp_path, sub_rtsp_path
                   FROM nvr_channel_cameras WHERE dvr_id = ?""",
                (dvr_id,),
            ).fetchall()
        if not isinstance(rows, list):
            return configs
        for row in rows:
            if not isinstance(row, tuple) or len(row) != 10:
                continue
            ch_num, enabled, cam_ip, cam_port, cam_user, cam_pw, remoteid, proto, main_path, sub_path = row
            if not cam_ip:
                continue
            configs[int(ch_num)] = {
                "enabled": bool(enabled),
                "ip": cam_ip,
                "port": int(cam_port or 554),
                "user": cam_user or "",
                "password": cam_pw or "",
                "remoteid": str(remoteid or "1"),
                "protocol": (proto or "").lower(),
                "main_rtsp_path": main_path or "",
                "sub_rtsp_path": sub_path or "",
            }
    except Exception:
        return {}
    return configs


def _save_persisted_nvr_channel_cameras(dvr_id: int, configs: dict[int, dict]) -> None:
    now = time.time()
    try:
        existing = _load_persisted_nvr_channel_cameras(dvr_id)
        rows = []
        for ch_num, cfg in configs.items():
            prev = existing.get(ch_num)
            same_endpoint = bool(prev and prev.get("ip") == cfg.get("ip"))
            main_path = cfg.get("main_rtsp_path") or (prev.get("main_rtsp_path", "") if same_endpoint else "")
            sub_path = cfg.get("sub_rtsp_path") or (prev.get("sub_rtsp_path", "") if same_endpoint else "")
            cfg["main_rtsp_path"] = main_path
            cfg["sub_rtsp_path"] = sub_path
            rows.append((
                dvr_id,
                int(ch_num),
                1 if cfg.get("enabled", True) else 0,
                cfg.get("ip", ""),
                int(cfg.get("port") or 554),
                cfg.get("user") or "",
                cfg.get("password") or "",
                str(cfg.get("remoteid") or "1"),
                (cfg.get("protocol") or "").lower(),
                main_path,
                sub_path,
                now,
            ))
        with connect_db() as conn:
            conn.execute("DELETE FROM nvr_channel_cameras WHERE dvr_id = ?", (dvr_id,))
            if rows:
                conn.executemany(
                    """INSERT INTO nvr_channel_cameras
                       (dvr_id, channel_number, enabled, cam_ip, cam_port, cam_user, cam_password,
                        remoteid, protocol, main_rtsp_path, sub_rtsp_path, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    rows,
                )
            conn.commit()
    except Exception:
        pass


def _update_persisted_channel_rtsp_path(dvr_id: int, channel: int, stream_id: int,
                                        path: str, verified_password: str | None = None) -> None:
    col = "main_rtsp_path" if stream_id == 1 else "sub_rtsp_path"
    cached = NVR_CHANNEL_CONFIGS_CACHE.get(dvr_id)
    if cached and channel in cached[1]:
        cached[1][channel][col] = path
        if verified_password is not None:
            cached[1][channel]["password"] = verified_password
    try:
        with connect_db() as conn:
            if verified_password is not None:
                conn.execute(
                    f"UPDATE nvr_channel_cameras SET {col} = ?, cam_password = ?, updated_at = ? WHERE dvr_id = ? AND channel_number = ?",
                    (path, verified_password, time.time(), dvr_id, channel),
                )
            else:
                conn.execute(
                    f"UPDATE nvr_channel_cameras SET {col} = ?, updated_at = ? WHERE dvr_id = ? AND channel_number = ?",
                    (path, time.time(), dvr_id, channel),
                )
            conn.commit()
    except Exception:
        pass


def _extract_custom_rtsp_path(raw_param: str) -> tuple[int | None, str]:
    cleaned = (raw_param or "").strip()
    if not cleaned:
        return None, ""
    if cleaned.lower().startswith("rtsp://"):
        parsed = urllib.parse.urlsplit(cleaned)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        return parsed.port or 554, path
    if cleaned.startswith("/"):
        return None, cleaned
    return None, ""


def _fetch_xm_netip_channel_cameras(dvr_id: int, ip: str, port: int,
                                    user: str, password: str) -> tuple[bool, dict[int, dict]]:
    """Best-effort extraction of digital channel camera IPs from XM/Xiongmai NETIP NVRs."""
    configs: dict[int, dict] = {}
    if not _tcp_port_reachable(ip, port, timeout=1.5):
        return False, configs
    cam = SafeDVRIPCam(ip, user=user, password=password, port=port)
    try:
        ok, _ = cam.safe_login()
        if not ok:
            return False, configs
        session_hex = f"0x{cam.session:08X}"
        res = cam.send(1042, {"Name": "NetWork.RemoteDeviceV3", "SessionID": session_hex})
        items = res.get("NetWork.RemoteDeviceV3") if isinstance(res, dict) else None
        if not isinstance(items, list):
            return False, configs
        for idx, entry in enumerate(items, start=1):
            if not isinstance(entry, dict):
                continue
            conns = entry.get("ConnInfo") if isinstance(entry.get("ConnInfo"), list) else [entry]
            chosen = next((c for c in conns if isinstance(c, dict) and c.get("Enable") and c.get("IP")), None)
            if not chosen:
                chosen = next((c for c in conns if isinstance(c, dict) and c.get("IP")), None)
            if not chosen:
                continue
            cam_ip = str(chosen.get("IP") or "").strip()
            if not cam_ip or cam_ip in ("0.0.0.0", "127.0.0.1", ip):
                continue
            raw_pw = chosen.get("Password")
            cam_pw = resolve_masked_channel_password(
                dvr_id, idx, str(raw_pw) if raw_pw is not None else None, password, cam_ip=cam_ip
            )
            configs[idx] = {
                "enabled": bool(entry.get("Enable", chosen.get("Enable", True))),
                "ip": cam_ip,
                "port": int(chosen.get("Port") or 554),
                "user": str(chosen.get("UserName") or "admin").strip(),
                "password": cam_pw,
                "alt_password": password if cam_pw != password else "",
                "remoteid": str(chosen.get("RemoteChannel") or 1),
                "protocol": str(chosen.get("ProtocolType") or "").strip().lower(),
            }
        return True, configs
    except Exception:
        return False, configs
    finally:
        try:
            cam.close()
        except Exception:
            pass


def get_nvr_channel_camera_config(dvr_id: int, channel: int) -> dict | None:
    """Retrieve direct camera connection parameters for an NVR channel, backed by SQLite."""
    now = time.time()
    cached = NVR_CHANNEL_CONFIGS_CACHE.get(dvr_id)
    if cached and (now - cached[0] < NVR_CHANNEL_CONFIGS_TTL):
        return cached[1].get(channel)

    lock = _nvr_config_lock(dvr_id)
    with lock:
        now = time.time()
        cached = NVR_CHANNEL_CONFIGS_CACHE.get(dvr_id)
        if cached and (now - cached[0] < NVR_CHANNEL_CONFIGS_TTL):
            return cached[1].get(channel)

        try:
            conn = connect_db()
            try:
                row = conn.execute("SELECT ip, port, user, password FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
            finally:
                conn.close()
            if not isinstance(row, tuple) or len(row) != 4:
                return None
            ip, port, user, password = row
            configs: dict[int, dict] = {}
            fetched_ok = False

            hikvision = False if port == 34567 else is_hikvision_nvr(ip, user, password)
            if hikvision:
                raw = hikvision_isapi_get(ip, user, password, "/ISAPI/ContentMgmt/InputProxy/channels", timeout=6)
                if raw:
                    try:
                        h_root = ET.fromstring(raw)
                        if xml_local_name(h_root) == "InputProxyChannelList":
                            fetched_ok = True
                            for item in h_root.iter():
                                if xml_local_name(item) != "InputProxyChannel":
                                    continue
                                cid = xml_descendant_text(item, "id")
                                if not cid.isdigit():
                                    continue
                                ch_num = int(cid)
                                desc = next((c for c in item.iter() if xml_local_name(c) == "sourceInputPortDescriptor"), None)
                                if desc is None:
                                    continue
                                cam_ip = xml_descendant_text(desc, "ipAddress").strip()
                                if not cam_ip or cam_ip in ("0.0.0.0", "127.0.0.1", ip):
                                    continue
                                port_txt = xml_descendant_text(desc, "managePortNo")
                                cam_user = xml_descendant_text(desc, "userName").strip() or user
                                proto = xml_descendant_text(desc, "proxyProtocol").strip().lower() or "hikvision"
                                remote_num = xml_descendant_text(desc, " inputPort") or xml_descendant_text(desc, "srcInputPort") or "1"
                                resolved_pw = resolve_masked_channel_password(
                                    dvr_id, ch_num, None, password, cam_ip=cam_ip
                                )
                                configs[ch_num] = {
                                    "enabled": True,
                                    "ip": cam_ip,
                                    "port": int(port_txt) if port_txt.isdigit() else 8000,
                                    "user": cam_user,
                                    "password": resolved_pw,
                                    "alt_password": "" if resolved_pw else password,
                                    "remoteid": remote_num.strip() or "1",
                                    "protocol": proto,
                                }
                    except ET.ParseError:
                        fetched_ok = False
            else:
                root = tdk_send_command(ip, user, password, "get.channelmanagement.config", timeout=10)
                if root is not None and root.findtext(".//error") in (None, "0"):
                    fetched_ok = True
                    for ch_elem in root.findall(".//channel"):
                        ch_id_str = ch_elem.findtext("id")
                        if not ch_id_str or not ch_id_str.isdigit():
                            continue
                        ch_num = int(ch_id_str)
                        cfg = ch_elem.find("config")
                        if cfg is None:
                            continue
                        cam_ip = (cfg.findtext("ipaddress") or "").strip()
                        if not cam_ip or cam_ip in ("0.0.0.0", "127.0.0.1", ip):
                            continue
                        enabled_str = (cfg.findtext("enabled") or "").strip().lower()
                        raw_cam_pw = cfg.findtext("password")
                        resolved_pw = resolve_masked_channel_password(
                            dvr_id, ch_num, raw_cam_pw, password, cam_ip=cam_ip
                        )
                        _, main_custom = _extract_custom_rtsp_path(cfg.findtext("mainparam") or "")
                        custom_port, sub_custom = _extract_custom_rtsp_path(cfg.findtext("subparam") or "")
                        mgmt_port = int(cfg.findtext("port") or 554) if (cfg.findtext("port") or "").isdigit() else 554
                        configs[ch_num] = {
                            "enabled": enabled_str in ("true", "1", ""),
                            "ip": cam_ip,
                            "port": custom_port or mgmt_port,
                            "user": (cfg.findtext("username") or "").strip(),
                            "password": resolved_pw,
                            "alt_password": password if resolved_pw != password else "",
                            "remoteid": (cfg.findtext("remoteid") or "1").strip() or "1",
                            "protocol": (cfg.findtext("protocol") or "").strip().lower(),
                            "main_rtsp_path": main_custom,
                            "sub_rtsp_path": sub_custom,
                        }
                elif port == 34567:
                    fetched_ok, configs = _fetch_xm_netip_channel_cameras(dvr_id, ip, port, user, password)

            if fetched_ok:
                _save_persisted_nvr_channel_cameras(dvr_id, configs)
                NVR_CHANNEL_CONFIGS_CACHE[dvr_id] = (now, configs)
                return configs.get(channel)

            # Never wipe out known camera IPs with {} when an NVR times out under load!
            persisted = _load_persisted_nvr_channel_cameras(dvr_id)
            if persisted:
                NVR_CHANNEL_CONFIGS_CACHE[dvr_id] = (
                    now - NVR_CHANNEL_CONFIGS_TTL + NVR_CHANNEL_CONFIGS_FALLBACK_TTL,
                    persisted,
                )
                return persisted.get(channel)
            return None
        except Exception:
            return None


def _tcp_port_reachable(ip: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _read_rtsp_message(sock: socket.socket) -> tuple[int, dict[str, str], str]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 65536:
            break
    sep = buf.find(b"\r\n\r\n")
    if sep == -1:
        return 0, {}, ""
    raw_headers = buf[:sep].decode("latin1", errors="replace")
    rest = buf[sep + 4:]
    lines = raw_headers.split("\r\n")
    m_status = re.match(r"^RTSP/\d+\.\d+\s+(\d+)", lines[0] if lines else "")
    status = int(m_status.group(1)) if m_status else 0
    headers: dict[str, str] = {}
    auth_challenges: list[str] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        if kl == "www-authenticate":
            auth_challenges.append(v.strip())
        headers[kl] = v.strip()
    if auth_challenges:
        # Prefer Digest over Basic when both are offered.
        digest_ch = next((c for c in auth_challenges if c.lower().startswith("digest")), None)
        headers["www-authenticate"] = digest_ch or auth_challenges[0]
    content_len = int(headers.get("content-length", "0")) if headers.get("content-length", "").isdigit() else 0
    while len(rest) < content_len and len(rest) < 65536:
        chunk = sock.recv(min(4096, content_len - len(rest)))
        if not chunk:
            break
        rest += chunk
    return status, headers, rest[:content_len].decode("utf-8", errors="replace")


def _build_rtsp_auth_header(challenge: str, method: str, uri: str, user: str, password: str) -> str:
    if challenge.lower().startswith("digest"):
        m_realm = re.search(r'realm="([^"]*)"', challenge, re.I)
        m_nonce = re.search(r'nonce="([^"]*)"', challenge, re.I)
        m_qop = re.search(r'qop="([^"]*)"', challenge, re.I)
        realm = m_realm.group(1) if m_realm else ""
        nonce = m_nonce.group(1) if m_nonce else ""
        ha1 = hashlib.md5(f"{user}:{realm}:{password}".encode("utf-8")).hexdigest()
        ha2 = hashlib.md5(f"{method}:{uri}".encode("utf-8")).hexdigest()
        if m_qop and "auth" in [q.strip() for q in m_qop.group(1).split(",")]:
            nc = "00000001"
            cnonce = "0a4f113b"
            resp = hashlib.md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode("utf-8")).hexdigest()
            return (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", '
                    f'qop=auth, nc={nc}, cnonce="{cnonce}", response="{resp}"')
        resp = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode("utf-8")).hexdigest()
        return f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{resp}"'
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _extract_sdp_video_setup_uri(sdp: str, content_base: str) -> str:
    session_control = "*"
    video_control: str | None = None
    in_media: str | None = None
    for raw_line in sdp.splitlines():
        line = raw_line.strip()
        if line.startswith("m="):
            in_media = line[2:].split(None, 1)[0].lower()
            continue
        if line.startswith("a=control:"):
            ctrl = line[len("a=control:"):].strip()
            if in_media is None:
                session_control = ctrl
            elif in_media == "video" and video_control is None:
                video_control = ctrl
    chosen = video_control if video_control is not None else session_control
    if chosen.lower().startswith("rtsp://"):
        return chosen
    if chosen in ("", "*"):
        return content_base
    if content_base.endswith("/"):
        return content_base + chosen.lstrip("/")
    return content_base + "/" + chosen.lstrip("/")


def probe_rtsp_video_setup(ip: str, port: int, user: str, password: str,
                           path: str, timeout: float = 1.5) -> str:
    """Fast pure-Python RTSP DESCRIBE + video SETUP + immediate TEARDOWN check.

    Returns one of: ``'ok'``, ``'unauthorized'``, ``'not_found'``, ``'busy'``, ``'unreachable'``.
    Immediately tears down any created RTSP session so the camera's stream slot is free for go2rtc.
    """
    norm_path = path if path.startswith("/") else f"/{path}"
    base_uri = f"rtsp://{ip}:{port}{norm_path}"
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            cseq = 1
            sock.sendall(
                f"DESCRIBE {base_uri} RTSP/1.0\r\nCSeq: {cseq}\r\nAccept: application/sdp\r\n\r\n".encode("utf-8")
            )
            status, headers, sdp = _read_rtsp_message(sock)
            challenge = headers.get("www-authenticate", "")
            if status == 401 and challenge and (user or password):
                cseq += 1
                auth_hdr = _build_rtsp_auth_header(challenge, "DESCRIBE", base_uri, user, password)
                sock.sendall(
                    (f"DESCRIBE {base_uri} RTSP/1.0\r\nCSeq: {cseq}\r\n"
                     f"Authorization: {auth_hdr}\r\nAccept: application/sdp\r\n\r\n").encode("utf-8")
                )
                status, headers, sdp = _read_rtsp_message(sock)
                challenge = headers.get("www-authenticate", challenge)

            if status in (401, 403):
                return "unauthorized"
            if status == 404:
                return "not_found"
            if status != 200:
                return "busy" if status > 0 else "unreachable"
            if "m=video" not in sdp.lower():
                return "not_found"

            content_base = headers.get("content-base") or headers.get("content-location") or base_uri
            setup_uri = _extract_sdp_video_setup_uri(sdp, content_base)
            cseq += 1
            setup_auth = (
                f"Authorization: {_build_rtsp_auth_header(challenge, 'SETUP', setup_uri, user, password)}\r\n"
                if challenge and (user or password) else ""
            )
            sock.sendall(
                (f"SETUP {setup_uri} RTSP/1.0\r\nCSeq: {cseq}\r\n{setup_auth}"
                 f"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n").encode("utf-8")
            )
            s_status, s_headers, _ = _read_rtsp_message(sock)
            if s_status == 401 and s_headers.get("www-authenticate") and (user or password):
                challenge = s_headers["www-authenticate"]
                cseq += 1
                setup_auth = f"Authorization: {_build_rtsp_auth_header(challenge, 'SETUP', setup_uri, user, password)}\r\n"
                sock.sendall(
                    (f"SETUP {setup_uri} RTSP/1.0\r\nCSeq: {cseq}\r\n{setup_auth}"
                     f"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n").encode("utf-8")
                )
                s_status, s_headers, _ = _read_rtsp_message(sock)

            session_raw = s_headers.get("session", "")
            if session_raw:
                session_id = session_raw.split(";", 1)[0].strip()
                cseq += 1
                td_auth = (
                    f"Authorization: {_build_rtsp_auth_header(challenge, 'TEARDOWN', content_base, user, password)}\r\n"
                    if challenge and (user or password) else ""
                )
                try:
                    sock.sendall(
                        (f"TEARDOWN {content_base} RTSP/1.0\r\nCSeq: {cseq}\r\n"
                         f"Session: {session_id}\r\n{td_auth}\r\n").encode("utf-8")
                    )
                except OSError:
                    pass

            if s_status == 200:
                return "ok"
            if s_status in (401, 403):
                return "unauthorized"
            if s_status == 404:
                return "not_found"
            return "busy"
    except OSError:
        return "unreachable"


def _candidate_direct_rtsp_paths(cam_cfg: dict, stream_id: int) -> list[tuple[int, str]]:
    cam_ip = cam_cfg["ip"]
    remote_id = str(cam_cfg.get("remoteid") or "1").strip() or "1"
    rem_int = int(remote_id) if remote_id.isdigit() else 1
    proto = (cam_cfg.get("protocol") or "").strip().lower()
    cfg_port = int(cam_cfg.get("port") or 554)
    rtsp_port = cfg_port if cfg_port in (554, 8554, 10554) else 554

    candidates: list[tuple[int, str]] = []

    def add(p: int, path: str) -> None:
        norm = path if path.startswith("/") else f"/{path}"
        if (p, norm) not in candidates:
            candidates.append((p, norm))

    saved_path = cam_cfg.get("main_rtsp_path" if stream_id == 1 else "sub_rtsp_path") or ""
    if saved_path:
        add(rtsp_port, saved_path)

    try:
        with connect_db() as conn:
            standalone = conn.execute(
                "SELECT port, rtsp_path FROM cameras WHERE ip = ?", (cam_ip,)
            ).fetchone()
        if isinstance(standalone, tuple) and len(standalone) == 2 and standalone[1] and standalone[1].strip() not in ("", "/"):
            add(int(standalone[0] or 554), camera_rtsp_path_for_stream(standalone[1], stream_id))
    except Exception:
        pass

    qv_path = f"/mode=real&idc={remote_id}&ids={stream_id}"
    qv_stream_path = f"/stream?mode=real&idc={remote_id}&ids={stream_id}"
    dahua_path = f"/cam/realmonitor?channel={remote_id}&subtype={0 if stream_id == 1 else 1}"
    hik_path = hikvision_rtsp_path(rem_int, stream_id)

    if proto == "hikvision":
        add(rtsp_port, hik_path)
    elif proto == "dahua":
        add(rtsp_port, dahua_path)
    elif proto in ("quvii", "kenik", ""):
        add(rtsp_port, qv_path)
        add(rtsp_port, qv_stream_path)
    elif proto == "onvif":
        profiles = onvif_rtsp_profiles(cam_ip, cam_cfg.get("user") or "", cam_cfg.get("password") or "")
        if stream_id in profiles:
            add(*profiles[stream_id])
        add(rtsp_port, qv_path)
        add(rtsp_port, qv_stream_path)

    # Cross-vendor fallbacks when protocol is generic ('rtsp'/'onvif') or mislabelled
    add(rtsp_port, qv_path)
    add(rtsp_port, qv_stream_path)
    add(rtsp_port, dahua_path)
    add(rtsp_port, hik_path)
    return candidates


def resolve_direct_camera_stream(dvr_id: int, channel: int, stream_id: int,
                                 nvr_ip: str, cam_cfg: dict) -> tuple[str | None, dict]:
    """Verify and build a direct-to-camera RTSP URL, avoiding the NVR whenever possible."""
    cam_ip = cam_cfg["ip"]
    remote_id = str(cam_cfg.get("remoteid") or "1").strip() or "1"
    cache_key = (cam_ip, remote_id, stream_id)
    now = time.time()

    with DIRECT_CAMERA_PROBE_LOCK:
        cached = DIRECT_CAMERA_PROBE_CACHE.get(cache_key)
        if cached and now < cached[0]:
            entry = cached[1]
            return entry.get("url"), dict(entry["info"])

    cam_lock = _camera_probe_lock(cam_ip)
    with cam_lock:
        now = time.time()
        with DIRECT_CAMERA_PROBE_LOCK:
            cached = DIRECT_CAMERA_PROBE_CACHE.get(cache_key)
            if cached and now < cached[0]:
                entry = cached[1]
                return entry.get("url"), dict(entry["info"])

        cam_user = cam_cfg.get("user") or ""
        pw_candidates = [cam_cfg.get("password") or ""]
        alt_pw = cam_cfg.get("alt_password")
        if alt_pw is not None and alt_pw not in pw_candidates:
            pw_candidates.append(alt_pw)

        candidates = _candidate_direct_rtsp_paths(cam_cfg, stream_id)
        onvif_tried = (cam_cfg.get("protocol") or "").lower() == "onvif"
        last_status = "unreachable"

        for rtsp_port, path in candidates:
            status = "unreachable"
            chosen_pw = pw_candidates[0]
            for pw in pw_candidates:
                status = probe_rtsp_video_setup(cam_ip, rtsp_port, cam_user, pw, path)
                if status == "ok":
                    chosen_pw = pw
                    break
                if status != "unauthorized":
                    break
            last_status = status
            if status == "ok":
                url = camera_rtsp_url(cam_ip, rtsp_port, cam_user, chosen_pw, path)
                _update_persisted_channel_rtsp_path(
                    dvr_id, channel, stream_id, path,
                    verified_password=chosen_pw if chosen_pw != cam_cfg.get("password") else None,
                )
                info = {"mode": "direct", "camera_ip": cam_ip, "rtsp_path": path, "reason": ""}
                with DIRECT_CAMERA_PROBE_LOCK:
                    DIRECT_CAMERA_PROBE_CACHE[cache_key] = (now + DIRECT_CAMERA_OK_TTL, {"url": url, "info": info})
                return url, dict(info)
            if status in ("unreachable", "busy"):
                break

        if last_status == "not_found" and not onvif_tried:
            profiles = onvif_rtsp_profiles(cam_ip, cam_user, pw_candidates[0])
            if stream_id in profiles:
                o_port, o_path = profiles[stream_id]
                if probe_rtsp_video_setup(cam_ip, o_port, cam_user, pw_candidates[0], o_path) == "ok":
                    url = camera_rtsp_url(cam_ip, o_port, cam_user, pw_candidates[0], o_path)
                    _update_persisted_channel_rtsp_path(dvr_id, channel, stream_id, o_path)
                    info = {"mode": "direct", "camera_ip": cam_ip, "rtsp_path": o_path, "reason": ""}
                    with DIRECT_CAMERA_PROBE_LOCK:
                        DIRECT_CAMERA_PROBE_CACHE[cache_key] = (now + DIRECT_CAMERA_OK_TTL, {"url": url, "info": info})
                    return url, dict(info)

        # If neither camera nor NVR is reachable on the network (e.g. offline test runner or remote VPN down),
        # keep the direct camera URL rather than downgrading to the NVR relay.
        default_port, default_path = candidates[0]
        fallback_direct = camera_rtsp_url(cam_ip, default_port, cam_user, pw_candidates[0], default_path)
        if last_status == "unreachable" and not _tcp_port_reachable(nvr_ip, 554, timeout=0.5):
            info = {"mode": "direct", "camera_ip": cam_ip, "rtsp_path": default_path, "reason": ""}
            return fallback_direct, info

        reason_map = {
            "busy": "limit jednoczesnych sesji wideo bezpośrednio w kamerze",
            "unauthorized": "kamera odrzuciła hasło bezpośrednie RTSP",
            "not_found": "kamera nie udostępniła znanej ścieżki RTSP",
            "unreachable": "kamera w izolowanej sieci PoE rejestratora lub offline",
        }
        info = {
            "mode": "nvr_relay",
            "camera_ip": cam_ip,
            "rtsp_path": "",
            "reason": reason_map.get(last_status, "brak bezpośredniego połączenia RTSP"),
        }
        with DIRECT_CAMERA_PROBE_LOCK:
            DIRECT_CAMERA_PROBE_CACHE[cache_key] = (now + DIRECT_CAMERA_RETRY_TTL, {"url": None, "info": info})
        return None, dict(info)


def _delete_stale_go2rtc_stream(stream_name: str) -> None:
    try:
        del_req = urllib.request.Request(
            f"{GO2RTC_API}/api/streams?src={urllib.parse.quote(stream_name)}", method="DELETE"
        )
        urllib.request.urlopen(del_req, timeout=2.0).read()
    except Exception:
        pass


def ensure_go2rtc_stream(dvr_id: int, channel: int, stream: int = 2) -> str:
    try:
        local_relay.ensure()
    except OSError as exc:
        raise HTTPException(status_code=503, detail="Przekaźnik obrazu jest uruchamiany. Spróbuj ponownie za chwilę.") from exc
    conn = connect_db()
    c = conn.cursor()
    c.execute("SELECT ip, port, user, password FROM dvrs WHERE id = ?", (dvr_id,))
    row = c.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora w bazie.")

    ip, port, user, password = row
    stream_id = stream if stream in (1, 2) else 2
    hikvision = False if port == 34567 else is_hikvision_nvr(ip, user, password)
    legacy_nvr_stream_name = f"nvr_{dvr_id}_ch_{channel}_s_{stream_id}"

    direct_rtsp = None
    conn_info: dict = {"mode": "nvr_relay", "camera_ip": None, "reason": "kanał bez bezpośredniego adresu IP kamery"}
    cam_cfg = get_nvr_channel_camera_config(dvr_id, channel)
    if cam_cfg and cam_cfg.get("enabled", True) and cam_cfg.get("ip"):
        direct_rtsp, conn_info = resolve_direct_camera_stream(dvr_id, channel, stream_id, ip, cam_cfg)

    if direct_rtsp:
        remote_id = (cam_cfg.get("remoteid") if cam_cfg else "1") or "1"
        stream_name = canonical_direct_stream_name(cam_cfg["ip"], remote_id, stream_id)
        STREAM_RTSP_SOURCES[stream_name] = direct_rtsp.split("#")[0]
        STREAM_RTSP_SOURCES[legacy_nvr_stream_name] = direct_rtsp.split("#")[0]
        # Exclusive direct-camera registration: NEVER attach NVR RTSP (`rtsp_qv`) here,
        # guaranteeing 0 bit/s of video load on the recorder and sharing one camera connection across NVRs.
        params = [
            ("name", stream_name),
            ("src", direct_rtsp),
            ("src", f"ffmpeg:{direct_rtsp}#video=h264#timeout=15"),
        ]
    else:
        rtsp_qv = nvr_rtsp_url(ip, user, password, channel, stream_id, hikvision)
        stream_name = legacy_nvr_stream_name
        STREAM_RTSP_SOURCES[stream_name] = rtsp_qv.split("#")[0]
        params = [
            ("name", stream_name),
            ("src", rtsp_qv),
            ("src", f"ffmpeg:{rtsp_qv}#video=h264#timeout=15"),
        ]

    conn_info = {**conn_info, "dvr_id": dvr_id, "channel": channel, "stream": stream_id}
    STREAM_CONNECTION_INFO[stream_name] = conn_info

    signature = hashlib.sha256(repr(params).encode("utf-8")).digest()
    with LIVE_STREAM_LOCK:
        DVR_CHANNEL_STREAM_KEYS.setdefault((dvr_id, channel), set()).add(stream_name)
        if LIVE_STREAM_SIGNATURES.get(stream_name) == signature:
            with urllib.request.urlopen(f"{GO2RTC_API}/api/streams", timeout=5.0) as response:
                if stream_name in json.load(response):
                    return stream_name
        query = urllib.parse.urlencode(params)
        put_req = urllib.request.Request(f"{GO2RTC_API}/api/streams?{query}", method="PUT")
        urllib.request.urlopen(put_req, timeout=5.0).read()
        LIVE_STREAM_SIGNATURES[stream_name] = signature
        if direct_rtsp and stream_name != legacy_nvr_stream_name:
            LIVE_STREAM_SIGNATURES.pop(legacy_nvr_stream_name, None)
            _delete_stale_go2rtc_stream(legacy_nvr_stream_name)
    return stream_name


def warm_direct_camera_inventory() -> None:
    """Purge legacy NVR-bound streams from go2rtc and pre-cache NVR camera IP mappings into SQLite."""
    try:
        with urllib.request.urlopen(f"{GO2RTC_API}/api/streams", timeout=3.0) as resp:
            active_streams = json.load(resp)
        if isinstance(active_streams, dict):
            for s_name in list(active_streams.keys()):
                if re.match(r"^(?:nvr_\d+_ch_\d+|camera_\d+)_s_\d+$", s_name):
                    _delete_stale_go2rtc_stream(s_name)
    except Exception:
        pass

    try:
        with connect_db() as conn:
            dvr_ids = [r[0] for r in conn.execute("SELECT id FROM dvrs").fetchall() if isinstance(r, tuple)]
    except Exception:
        return

    if dvr_ids:
        with ThreadPoolExecutor(max_workers=min(6, len(dvr_ids))) as pool:
            list(pool.map(lambda did: get_nvr_channel_camera_config(did, 1), dvr_ids))


def camera_rtsp_url(ip: str, port: int, user: str, password: str, path: str) -> str:
    """Build a generic RTSP URL for an independently added camera."""
    u_enc = urllib.parse.quote(user or "", safe="")
    p_enc = urllib.parse.quote(password or "", safe="")
    credentials = f"{u_enc}:{p_enc}@" if user or password else ""
    normalized_path = path.strip() or "/"
    if not normalized_path.startswith("/"):
        normalized_path = "/" + normalized_path
    return f"rtsp://{credentials}{ip}:{port}{normalized_path}#media=video"


def camera_rtsp_path_for_stream(path: str, stream: int) -> str:
    """Select the main/sub profile for known Qualvision, Hikvision and Dahua camera URLs."""
    if stream != 1:
        return path
    if re.search(r"/Streaming/Channels/\d+02(?:$|[/?])", path, re.I):
        return re.sub(r"(Streaming/Channels/\d+)02(?=$|[/?])", r"\g<1>01", path,
                      count=1, flags=re.I)
    if re.search(r"([?&]subtype=)1(?=(&|$))", path, re.I):
        return re.sub(r"([?&]subtype=)1(?=(&|$))", r"\g<1>0", path, count=1, flags=re.I)
    return re.sub(r"([?&]ids=)2(?=(&|$))", r"\g<1>1", path, count=1)


def vendor_from_http_fingerprint(value: str) -> str | None:
    """Recognise common CCTV/network vendors from public HTTP metadata."""
    fingerprint = value.lower()
    for marker, vendor in (
        ("hikvision", "Hikvision"),
        ("dahua", "Dahua"),
        ("ubiquiti", "Ubiquiti"),
        ("kenik", "Kenik"),
        ("qualvision", "Qualvision"),
    ):
        if marker in fingerprint:
            return vendor
    return None


def http_device_vendor(ip: str) -> str | None:
    """Identify a device from its public HTTP banner or landing page.

    This works independently of ARP/MAC visibility, so Docker deployment does
    not change the discovery result. HTTP 401 pages are useful too because
    they commonly include the same vendor banner.
    """
    return vendor_from_http_fingerprint(http_device_fingerprint(ip))


def http_device_fingerprint(ip: str) -> str:
    """Return public HTTP metadata without requiring device credentials."""
    try:
        with urllib.request.urlopen(f"http://{ip}/", timeout=3) as response:
            return response.headers.get("Server", "") + "\n" + response.read(32768).decode("utf-8", "ignore")
    except urllib.error.HTTPError as exc:
        fingerprint = exc.headers.get("Server", "")
        try:
            return fingerprint + "\n" + exc.read(32768).decode("utf-8", "ignore")
        except OSError:
            return fingerprint
    except (urllib.error.URLError, TimeoutError, OSError):
        return ""


def hikvision_web_kind(ip: str, fingerprint: str | None = None) -> str | None:
    """Recognise Hikvision camera/NVR web UIs before credentials are entered.

    The legacy NVR interface uses the ``/doc/page/`` application (including
    ``playback.asp``); current standalone cameras use ``/doc/index.html``.
    This only supplies a type when a Hikvision-specific marker is present, so
    generic web pages are never promoted to recorders.
    """
    fingerprint = (fingerprint if fingerprint is not None else http_device_fingerprint(ip)).lower()
    if any(marker in fingerprint for marker in (
        "network video recorder", "digital video recorder", "/doc/page/", "playback.asp",
    )):
        return "nvr"
    if any(marker in fingerprint for marker in (
        "ip camera", "ipcamera", "network camera", "/doc/index.html",
    )):
        return "camera"
    return None


def camera_vendor(ip: str) -> str | None:
    """Backward-compatible vendor lookup used by camera RTSP detection."""
    return http_device_vendor(ip)


def detect_camera_rtsp_path(ip: str, current_path: str = "/") -> str:
    """Choose a known vendor RTSP path only when the generic path was used."""
    if current_path.strip() not in ("", "/"):
        return current_path
    if camera_vendor(ip) in {"Qualvision", "Kenik"}:
        # Qualvision/TDK and Kenik use the same channel-style RTSP endpoint
        # for an independent camera; channel 1 and substream are the safe default.
        return "/mode=real&idc=1&ids=2"
    if camera_vendor(ip) == "Hikvision":
        # Hikvision documents channel 1 / substream as 102 (101 is main).
        return "/Streaming/Channels/102"
    return current_path


def camera_vendor_from_rtsp_path(path: str) -> str | None:
    """Keep the saved-device label useful without probing every camera on refresh."""
    if "/streaming/channels/" in (path or "").lower():
        return "Hikvision"
    return None


def camera_connection_from_registered_nvr(ip: str) -> tuple[str, str, str] | None:
    """Read the proven per-channel credentials from a saved NVR, if present.

    Qualvision cameras are often connected to an NVR through QUVII/34567 while
    exposing their direct live feed over RTSP/554. The channel configuration is
    the authoritative source for that camera's account; it is never returned
    from an API or logged.
    """
    conn = connect_db()
    try:
        recorders = conn.execute("SELECT ip, user, password FROM dvrs").fetchall()
    finally:
        conn.close()
    for nvr_ip, nvr_user, nvr_password in recorders:
        root = tdk_send_command(nvr_ip, nvr_user, nvr_password, "get.channelmanagement.config", timeout=5)
        if root is None or root.findtext(".//error") != "0":
            continue
        for channel in root.findall(".//channel"):
            config = channel.find("config")
            if config is None or (config.findtext("ipaddress") or "").strip() != ip:
                continue
            user = (config.findtext("username") or "").strip()
            password = config.findtext("password") or ""
            if user:
                return user, password, (config.findtext("protocol") or "").strip().lower()
    return None


def onvif_soap_request(url: str, user: str, password: str, action: str, body: str) -> ET.Element:
    """Issue an authenticated ONVIF SOAP request without logging credentials."""
    nonce = os.urandom(16)
    created = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
    digest = base64.b64encode(hashlib.sha1(nonce + created.encode() + password.encode()).digest()).decode()
    security = (
        '<wsse:Security s:mustUnderstand="1"><wsse:UsernameToken>'
        f'<wsse:Username>{html.escape(user)}</wsse:Username>'
        '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-username-token-profile-1.0#PasswordDigest">'
        f'{digest}</wsse:Password><wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-soap-message-security-1.0#Base64Binary">'
        f'{base64.b64encode(nonce).decode()}</wsse:Nonce><wsu:Created>{created}</wsu:Created>'
        '</wsse:UsernameToken></wsse:Security>'
    )
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" '
        'xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">'
        f'<s:Header>{security}</s:Header><s:Body>{body}</s:Body></s:Envelope>'
    ).encode()
    request = urllib.request.Request(url, data=envelope, method="POST", headers={
        "Content-Type": "application/soap+xml; charset=utf-8",
        "SOAPAction": action,
    })
    with urllib.request.urlopen(request, timeout=8) as response:
        return ET.fromstring(response.read())


def onvif_rtsp_profiles(ip: str, user: str, password: str) -> dict[int, tuple[int, str]]:
    """Resolve main (1) and substream (2) RTSP URIs from a camera's ONVIF media profiles."""
    device_url = f"http://{ip}/onvif/device_service"
    capabilities = (
        '<tds:GetCapabilities xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
        '<tds:Category>Media</tds:Category></tds:GetCapabilities>'
    )
    resolved: dict[int, tuple[int, str]] = {}
    try:
        root = onvif_soap_request(device_url, user, password,
                                  "http://www.onvif.org/ver10/device/wsdl/GetCapabilities", capabilities)
        media_url = next((node.text for node in root.iter() if node.tag.endswith("XAddr")
                          and node.text and "media" in node.text.lower()), None)
        if not media_url:
            return resolved
        profiles = onvif_soap_request(
            media_url, user, password, "http://www.onvif.org/ver10/media/wsdl/GetProfiles",
            '<trt:GetProfiles xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>')
        tokens = [node.attrib["token"] for node in profiles.iter()
                  if node.tag.endswith("Profiles") and node.attrib.get("token")]
        for idx, token in enumerate(tokens[:2], start=1):
            stream_body = (
                '<trt:GetStreamUri xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
                'xmlns:tt="http://www.onvif.org/ver10/schema"><trt:StreamSetup>'
                '<tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol>'
                '</tt:Transport></trt:StreamSetup>'
                f'<trt:ProfileToken>{html.escape(token)}</trt:ProfileToken></trt:GetStreamUri>'
            )
            stream = onvif_soap_request(media_url, user, password,
                                        "http://www.onvif.org/ver10/media/wsdl/GetStreamUri", stream_body)
            uri = next((node.text for node in stream.iter() if node.tag.endswith("Uri") and node.text), None)
            if not uri:
                continue
            parsed = urllib.parse.urlsplit(uri)
            if parsed.scheme.lower() != "rtsp" or not parsed.hostname:
                continue
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            resolved[idx] = (parsed.port or 554, path)
        if 1 in resolved and 2 not in resolved:
            resolved[2] = resolved[1]
    except (urllib.error.URLError, urllib.error.HTTPError, ET.ParseError, TimeoutError, OSError):
        return resolved
    return resolved


def onvif_rtsp_connection(ip: str, user: str, password: str, stream: int = 2) -> tuple[int, str] | None:
    """Resolve an independent camera's RTSP URI from its ONVIF media profile."""
    profiles = onvif_rtsp_profiles(ip, user, password)
    return profiles.get(stream) or profiles.get(1)


def app_timezone():
    """Return the configured local timezone (Europe/Warsaw by default)."""
    tz_name = os.environ.get("APP_TIMEZONE", "Europe/Warsaw").strip() or "Europe/Warsaw"
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        return datetime.now().astimezone().tzinfo or timezone(timedelta(hours=1))


def timezone_offset_minutes(local_dt: datetime) -> int:
    offset = local_dt.utcoffset() or timedelta(0)
    return round(offset.total_seconds() / 60)


def standard_offset_minutes(local_dt: datetime) -> int:
    offset = (local_dt.utcoffset() or timedelta(0)) - (local_dt.dst() or timedelta(0))
    return round(offset.total_seconds() / 60)


def format_gmt_offset(minutes: int) -> str:
    sign = "+" if minutes >= 0 else "-"
    abs_min = abs(minutes)
    return f"gmt{sign}{abs_min // 60:02d}:{abs_min % 60:02d}"


def parse_gmt_offset_minutes(label: str) -> int | None:
    cleaned = (label or "").strip().lower()
    if not cleaned or cleaned == "auto":
        return None
    match = re.match(r"^(?:gmt|utc)?\s*([+-])\s*(\d{1,2})(?::(\d{2}))?$", cleaned)
    if not match:
        return None
    sign = 1 if match.group(1) == "+" else -1
    hours = int(match.group(2))
    mins = int(match.group(3) or "0")
    if hours > 14 or mins >= 60:
        return None
    return sign * (hours * 60 + mins)


def tdk_timezone_label(local_dt: datetime) -> str:
    return format_gmt_offset(timezone_offset_minutes(local_dt))


def posix_timezone_for_minutes(minutes: int, dst_enabled: bool = False) -> str:
    if dst_enabled and minutes == 60:
        return "CET-1CEST,M3.5.0/2,M10.5.0/3"
    if not dst_enabled and minutes == 60:
        return "CET-1"
    if not dst_enabled and minutes == 120:
        return "CEST-2"
    sign = "-" if minutes >= 0 else "+"
    abs_min = abs(minutes)
    base = f"GMT{sign}{abs_min // 60}:{abs_min % 60:02d}" if abs_min % 60 else f"GMT{sign}{abs_min // 60}"
    if dst_enabled:
        dst_min = minutes + 60
        dst_sign = "-" if dst_min >= 0 else "+"
        dst_abs = abs(dst_min)
        dst_part = f"DST{dst_sign}{dst_abs // 60}:{dst_abs % 60:02d}" if dst_abs % 60 else f"DST{dst_sign}{dst_abs // 60}"
        return f"{base}{dst_part},M3.5.0/2,M10.5.0/3"
    return base


def posix_timezone_label(local_dt: datetime, dst_enabled: bool = False) -> str:
    minutes = standard_offset_minutes(local_dt) if dst_enabled else timezone_offset_minutes(local_dt)
    return posix_timezone_for_minutes(minutes, dst_enabled=dst_enabled)


def hikvision_timezone_for_minutes(minutes: int, dst_enabled: bool = False) -> str:
    sign = "-" if minutes > 0 else "+"
    abs_min = abs(minutes)
    base = f"CST{sign}{abs_min // 60}:{abs_min % 60:02d}:00"
    if dst_enabled:
        return f"{base}DST01:00:00,M3.5.0/02:00:00,M10.5.0/03:00:00"
    return base


def hikvision_timezone_label(local_dt: datetime, dst_enabled: bool = False) -> str:
    minutes = standard_offset_minutes(local_dt) if dst_enabled else timezone_offset_minutes(local_dt)
    return hikvision_timezone_for_minutes(minutes, dst_enabled=dst_enabled)


def enrich_device_time_info(info: dict, reference_utc: datetime | None = None) -> dict:
    enriched = dict(info)
    raw = enriched.get("device_local_time") or enriched.get("recorder_local_time")
    parsed_dt: datetime | None = None
    if isinstance(raw, str) and raw.strip():
        try:
            parsed_dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00")).replace(tzinfo=None, microsecond=0)
        except ValueError:
            parsed_dt = None
    if parsed_dt is None and all(k in enriched for k in ("Year", "Month", "Day", "Hour", "Minute", "Second")):
        try:
            parsed_dt = datetime(
                int(enriched["Year"]), int(enriched["Month"]), int(enriched["Day"]),
                int(enriched["Hour"]), int(enriched["Minute"]), int(enriched["Second"]),
            )
        except (TypeError, ValueError):
            parsed_dt = None
    if parsed_dt is not None:
        iso_str = parsed_dt.strftime("%Y-%m-%dT%H:%M:%S")
        enriched.setdefault("recorder_local_time", iso_str)
        enriched["device_local_time"] = iso_str
        enriched["date"] = parsed_dt.strftime("%Y-%m-%d")
        enriched["clock"] = parsed_dt.strftime("%H:%M:%S")
        ref_local = (reference_utc or datetime.now(timezone.utc)).astimezone(app_timezone()).replace(tzinfo=None, microsecond=0)
        enriched["drift_seconds"] = round((parsed_dt - ref_local).total_seconds())
    return enriched


def onvif_read_device_time(ip: str, user: str, password: str) -> dict:
    """Read an ONVIF camera clock without exposing credentials."""
    root = onvif_soap_request(
        f"http://{ip}/onvif/device_service", user, password,
        "http://www.onvif.org/ver10/device/wsdl/GetSystemDateAndTime",
        '<tds:GetSystemDateAndTime xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>',
    )
    allowed = {"Year", "Month", "Day", "Hour", "Minute", "Second", "DateTimeType", "TZ", "DaylightSavings"}
    values = {node.tag.split("}")[-1]: (node.text or "") for node in root.iter()
              if node.tag.split("}")[-1] in allowed}
    local_node = next((node for node in root.iter() if node.tag.split("}")[-1] == "LocalDateTime"), None)
    utc_node = next((node for node in root.iter() if node.tag.split("}")[-1] == "UTCDateTime"), None)
    chosen_node = local_node if local_node is not None else utc_node
    if chosen_node is not None:
        for child in chosen_node.iter():
            tag = child.tag.split("}")[-1]
            if tag in {"Year", "Month", "Day", "Hour", "Minute", "Second"} and child.text:
                values[tag] = child.text.strip()
    if "TZ" in values and "timezone" not in values:
        values["timezone"] = values["TZ"]
    if "DaylightSavings" in values:
        values["dst_enabled"] = values["DaylightSavings"].strip().lower() == "true"
    values["dst_supported"] = True
    if "DateTimeType" in values:
        values["ntp_enabled"] = values["DateTimeType"].strip().lower() == "ntp"
    return enrich_device_time_info(values)


def onvif_set_device_time(ip: str, user: str, password: str, value: datetime,
                          timezone_name: str | None = None,
                          dst_enabled: bool = False) -> dict:
    """Set an ONVIF camera clock from an aware UTC datetime and verify it."""
    utc = value.astimezone(timezone.utc)
    if timezone_name is None:
        timezone_name = posix_timezone_label(utc.astimezone(app_timezone()), dst_enabled=dst_enabled)
    dst_flag = "true" if dst_enabled else "false"
    date_time = (
        "<tt:Date><tt:Year>{}</tt:Year><tt:Month>{}</tt:Month><tt:Day>{}</tt:Day></tt:Date>"
        "<tt:Time><tt:Hour>{}</tt:Hour><tt:Minute>{}</tt:Minute><tt:Second>{}</tt:Second></tt:Time>"
    ).format(utc.year, utc.month, utc.day, utc.hour, utc.minute, utc.second)
    body = (
        '<tds:SetSystemDateAndTime xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
        'xmlns:tt="http://www.onvif.org/ver10/schema">'
        f"<tds:DateTimeType>Manual</tds:DateTimeType><tds:DaylightSavings>{dst_flag}</tds:DaylightSavings>"
        f"<tds:TimeZone><tt:TZ>{html.escape(timezone_name)}</tt:TZ></tds:TimeZone>"
        f"<tds:UTCDateTime>{date_time}</tds:UTCDateTime></tds:SetSystemDateAndTime>"
    )
    onvif_soap_request(f"http://{ip}/onvif/device_service", user, password,
                       "http://www.onvif.org/ver10/device/wsdl/SetSystemDateAndTime", body)
    return onvif_read_device_time(ip, user, password)


def resolve_camera_connection(camera: Camera) -> None:
    """Use the NVR metadata as a fallback, never over explicit camera credentials."""
    inherited = camera_connection_from_registered_nvr(camera.ip)
    if inherited:
        inherited_user, inherited_password, protocol = inherited
        # The credentials stored in an NVR channel are not necessarily the
        # camera's RTSP credentials (and some recorders mask/rewrite them).
        # A password supplied while adding/editing a camera is authoritative.
        if not camera.password:
            camera.user, camera.password = inherited_user, inherited_password
        elif not camera.user:
            camera.user = inherited_user
        if protocol == "quvii":
            camera.rtsp_path = "/mode=real&idc=1&ids=2"
        elif camera.rtsp_path.strip() in ("", "/"):
            resolved = onvif_rtsp_connection(camera.ip, camera.user, camera.password)
            if resolved:
                camera.port, camera.rtsp_path = resolved
    if camera.rtsp_path.strip() in ("", "/"):
        camera.rtsp_path = detect_camera_rtsp_path(camera.ip, camera.rtsp_path)


def verify_camera_rtsp(camera: Camera) -> None:
    """Verify authentication and a video track without exposing credentials."""
    ffprobe = os.environ.get("FFPROBE_BIN") or shutil.which("ffprobe")
    if not ffprobe:
        return
    url = camera_rtsp_url(camera.ip, camera.port, camera.user, camera.password, camera.rtsp_path)
    try:
        result = subprocess.run(
            [ffprobe, "-v", "error", "-allowed_media_types", "video",
             "-rtsp_transport", "tcp", "-timeout", "5000000",
             "-show_entries", "stream=codec_type", "-of", "default=noprint_wrappers=1", url],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info = status_log.log_classified(
            exc,
            title=f"Strumień RTSP kamery ({camera.name or camera.ip})",
            context="rtsp",
            device_type="camera",
            device_name=camera.name or "",
            device_ip=camera.ip,
            port=camera.port,
            protocol="RTSP",
        )
        raise HTTPException(status_code=400, detail=info["message"]) from exc
    if result.returncode != 0 or "codec_type=video" not in result.stdout:
        detail = result.stderr.lower()
        if "401" in detail or "unauthorized" in detail or "authorization" in detail:
            info = status_log.log_classified(
                "401 Unauthorized: Kamera odrzuciła logowanie RTSP",
                title=f"Autoryzacja RTSP ({camera.name or camera.ip})",
                context="auth",
                device_type="camera",
                device_name=camera.name or "",
                device_ip=camera.ip,
                port=camera.port,
                protocol="RTSP",
            )
            message = info["message"]
        elif "404" in detail or "not found" in detail or "describe" in detail:
            info = status_log.log_classified(
                "404 Not Found: Kamera nie zaakceptowała ścieżki RTSP",
                title=f"Ścieżka RTSP ({camera.name or camera.ip})",
                context="rtsp",
                device_type="camera",
                device_name=camera.name or "",
                device_ip=camera.ip,
                port=camera.port,
                protocol="RTSP",
            )
            message = info["message"]
        else:
            info = status_log.log_classified(
                result.stderr or "Kamera nie zwróciła strumienia wideo RTSP.",
                title=f"Brak obrazu RTSP ({camera.name or camera.ip})",
                context="video",
                device_type="camera",
                device_name=camera.name or "",
                device_ip=camera.ip,
                port=camera.port,
                protocol="RTSP",
            )
            message = info["message"]
        raise HTTPException(status_code=400, detail=message)


def ensure_camera_stream(camera_id: int, stream: int = 2) -> str:
    try:
        local_relay.ensure()
    except OSError as exc:
        raise HTTPException(status_code=503, detail="Przekaźnik obrazu jest uruchamiany. Spróbuj ponownie za chwilę.") from exc
    conn = connect_db()
    try:
        row = conn.execute("SELECT ip, port, user, password, rtsp_path FROM cameras WHERE id = ?", (camera_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono kamery w bazie.")
    ip, port, user, password, path = row
    camera = Camera(name="", ip=ip, port=port, user=user or "", password=password or "", rtsp_path=path)
    resolve_camera_connection(camera)
    if (camera.port, camera.user, camera.password, camera.rtsp_path) != (port, user, password, path):
        conn = connect_db()
        try:
            conn.execute("UPDATE cameras SET port = ?, user = ?, password = ?, rtsp_path = ? WHERE id = ?",
                         (camera.port, camera.user, camera.password, camera.rtsp_path, camera_id))
            conn.commit()
        finally:
            conn.close()
    stream_id = stream if stream in (1, 2) else 2
    profile_path = camera_rtsp_path_for_stream(camera.rtsp_path, stream_id)
    rtsp = camera_rtsp_url(camera.ip, camera.port, camera.user, camera.password, profile_path)
    name = canonical_direct_stream_name(camera.ip, "1", stream_id)
    STREAM_RTSP_SOURCES[name] = rtsp.split("#")[0]
    STREAM_RTSP_SOURCES[f"camera_{camera_id}_s_{stream_id}"] = rtsp.split("#")[0]
    STREAM_CONNECTION_INFO[name] = {
        "mode": "direct",
        "camera_ip": camera.ip,
        "camera_id": camera_id,
        "stream": stream_id,
        "reason": "",
    }
    params = [
        ("name", name),
        ("src", rtsp),
        ("src", f"ffmpeg:{rtsp}#video=h264#timeout=15"),
    ]
    signature = hashlib.sha256(repr(params).encode("utf-8")).digest()
    with LIVE_STREAM_LOCK:
        if LIVE_STREAM_SIGNATURES.get(name) == signature:
            try:
                with urllib.request.urlopen(f"{GO2RTC_API}/api/streams", timeout=5.0) as response:
                    if name in json.load(response):
                        return name
            except Exception:
                pass
        query = urllib.parse.urlencode(params)
        request = urllib.request.Request(f"{GO2RTC_API}/api/streams?{query}", method="PUT")
        try:
            urllib.request.urlopen(request, timeout=12).read()
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Nie udało się zarejestrować strumienia kamery: {exc}") from exc
        LIVE_STREAM_SIGNATURES[name] = signature
    return name


def classify_host(ip: str, ports: set[int], ws_types: str = "") -> str:
    lower_types = ws_types.lower()
    if "networkvideorecorder" in lower_types or "network_video_recorder" in lower_types:
        return "nvr"
    if "networkvideotransmitter" in lower_types or "camera" in lower_types:
        return "camera"
    # Passive network fingerprinting. Cameras commonly expose RTSP/554 plus
    # their media service on 49152 (and often 5801); recorders in this estate
    # typically expose HTTP(S) + RTSP but not 49152. Authenticated channel
    # inventory below remains the final authority for an ambiguous host.
    if 49152 in ports:
        return "camera"
    # Native ports alone are not definitive: XM/Kenik cameras use 34567 and
    # Dahua cameras commonly expose 37777 too. A media service on 49152 is a
    # strong camera marker; otherwise the recorder pattern is RTSP + its
    # legacy media port without that camera service.
    if 554 in ports and 5801 in ports and 34567 in ports:
        return "nvr"
    if 554 in ports and 443 in ports:
        return "nvr"
    if 554 in ports:
        return "camera"
    return "camera"


def parse_scan_targets(value: str) -> list[str]:
    """Accept IPs, CIDR networks and inclusive IPv4 ranges, with a safe cap."""
    result: list[str] = []
    for raw in re.split(r"[,;\s]+", value.strip()):
        if not raw:
            continue
        if "-" in raw:
            first, last = (ipaddress.ip_address(x.strip()) for x in raw.split("-", 1))
            if first.version != 4 or last.version != 4 or int(last) < int(first):
                raise ValueError(f"Nieprawidłowy zakres IP: {raw}")
            hosts = [str(ipaddress.ip_address(n)) for n in range(int(first), int(last) + 1)]
        else:
            network = ipaddress.ip_network(raw, strict=False)
            hosts = [str(host) for host in network.hosts()] if network.num_addresses > 1 else [str(network.network_address)]
        result.extend(hosts)
        if len(result) > 1024:
            raise ValueError("Zakres wykrywania jest zbyt duży (maksymalnie 1024 adresy).")
    return list(dict.fromkeys(result))


def configured_discovery_networks() -> list[ipaddress.IPv4Network]:
    """Read administrator-defined routed discovery scopes from the environment.

    A Docker bridge cannot see the host's routing table. These CIDRs make
    additional LAN/VLAN routes explicit without requiring an address range in
    every scan request (for example ``192.168.49.0/24,10.20.0.0/24``).
    """
    networks: list[ipaddress.IPv4Network] = []
    for raw in re.split(r"[,;\s]+", os.environ.get("DISCOVERY_NETWORKS", "").strip()):
        if not raw:
            continue
        try:
            network = ipaddress.ip_network(raw, strict=False)
            if network.version == 4 and network.is_private:
                networks.append(network)
        except ValueError:
            logging.warning("Pomijam nieprawidłową podsieć DISCOVERY_NETWORKS: %s", raw)
    return networks


def targets_from_networks(networks: list[ipaddress.IPv4Network], limit: int = 1024) -> list[str]:
    targets: list[str] = []
    for network in networks:
        for host in network.hosts():
            targets.append(str(host))
            if len(targets) >= limit:
                return list(dict.fromkeys(targets))
    return list(dict.fromkeys(targets))


def routed_ipv4_networks() -> list[ipaddress.IPv4Network]:
    """Private, directly routed IPv4 networks visible to this process."""
    networks = configured_discovery_networks()
    try:
        with open("/proc/net/route", encoding="ascii") as routes:
            next(routes, None)
            for line in routes:
                fields = line.split()
                if len(fields) < 8 or fields[1] == "00000000":
                    continue
                if fields[0].startswith(("docker", "br-", "veth")):
                    continue
                destination = socket.inet_ntoa(struct.pack("<L", int(fields[1], 16)))
                mask = socket.inet_ntoa(struct.pack("<L", int(fields[7], 16)))
                network = ipaddress.ip_network(f"{destination}/{mask}", strict=False)
                if network.version == 4 and network.is_private:
                    networks.append(network)
    except OSError:
        pass
    return list(dict.fromkeys(networks))


def routed_ipv4_targets(limit: int = 1024) -> list[str]:
    """Return a bounded host sample from directly reachable IPv4 routes.

    Explicit user ranges remain authoritative. This is only the no-input
    fallback after ONVIF multicast and intentionally excludes the default
    route, which is not a network discovery scope.
    """
    return targets_from_networks(routed_ipv4_networks(), limit)


def known_device_network_targets(limit: int = 1024) -> list[str]:
    """Expand private /24 networks containing saved devices.

    The web app may run in Docker, where ``/proc/net/route`` only exposes the
    Docker bridge. Saved recorder/camera addresses are therefore the most
    reliable discovery scope for the user's actual LAN.
    """
    conn = connect_db()
    try:
        ips = [row[0] for row in conn.execute("SELECT ip FROM dvrs UNION SELECT ip FROM cameras")]
    finally:
        conn.close()
    networks = configured_discovery_networks()
    for value in ips:
        try:
            address = ipaddress.ip_address(value)
            if address.version != 4 or not address.is_private:
                continue
            network = ipaddress.ip_network(f"{address}/24", strict=False)
        except ValueError:
            continue
        networks.append(network)
    return targets_from_networks(list(dict.fromkeys(networks)), limit)


def known_device_networks() -> list[ipaddress.IPv4Network]:
    """Return /24s inferred from saved devices, without expanding them yet."""
    conn = connect_db(timeout=0.2)
    try:
        ips = [row[0] for row in conn.execute("SELECT ip FROM dvrs UNION SELECT ip FROM cameras")]
    finally:
        conn.close()
    networks = []
    for value in ips:
        try:
            address = ipaddress.ip_address(value)
            if address.version == 4 and address.is_private:
                networks.append(ipaddress.ip_network(f"{address}/24", strict=False))
        except ValueError:
            continue
    return list(dict.fromkeys(networks))


def saved_discovery_networks() -> list[ipaddress.IPv4Network]:
    conn = connect_db(timeout=0.2)
    try:
        rows = conn.execute("SELECT cidr FROM discovery_networks").fetchall()
    finally:
        conn.close()
    result = []
    for (value,) in rows:
        try:
            network = ipaddress.ip_network(value, strict=False)
            if network.version == 4 and network.is_private:
                result.append(network)
        except ValueError:
            continue
    return result


def remember_discovery_network(ip: str) -> None:
    try:
        network = ipaddress.ip_network(f"{ip}/24", strict=False)
    except ValueError:
        return
    now = time_module.time()
    conn = connect_db()
    try:
        conn.execute("""INSERT INTO discovery_networks (cidr, first_seen_at, last_seen_at, devices_seen)
                        VALUES (?, ?, ?, 1)
                        ON CONFLICT(cidr) DO UPDATE SET last_seen_at = excluded.last_seen_at,
                            devices_seen = discovery_networks.devices_seen + 1""",
                     (str(network), now, now))
        conn.commit()
    finally:
        conn.close()


def scan_host(ip: str, user: str = "", password: str = "", known_nvr: bool = False) -> dict | None:
    open_ports: set[int] = set()
    # Include native management services, not only RTSP. Some recorders have
    # RTSP disabled, yet expose Hikvision/Uniview 8000, Dahua 37777/37778 or
    # XM/Kenik 34567.
    ports_to_test = (80, 443, 554, 5800, 5801, 8000, 8080, 8081, 8443, 8899, 9000,
                     34567, 37777, 37778, 49152)
    for port in ports_to_test:
        try:
            with socket.create_connection((ip, port), timeout=0.2):
                open_ports.add(port)
        except OSError:
            pass
    if not open_ports:
        return None
    # HTTP/HTTPS alone identifies far too many unrelated devices (routers,
    # printers, switches). Keep discovery results limited to hosts exposing a
    # CCTV/ONVIF/native-video service; HTTP is used only as a vendor hint.
    cctv_ports = {554, 8000, 8899, 34567, 37777, 37778, 49152}
    if not open_ports.intersection(cctv_ports):
        return None
    http_fingerprint = http_device_fingerprint(ip) if 80 in open_ports else ""
    vendor = vendor_from_http_fingerprint(http_fingerprint)
    kind = classify_host(ip, open_ports)
    channels_count: int | None = None
    detected_hikvision_kind = hikvision_web_kind(ip, http_fingerprint) if http_fingerprint else None
    if detected_hikvision_kind:
        vendor = "Hikvision"
        kind = detected_hikvision_kind
    # The XM NETIP service (34567) is shared by cameras and recorders, so it
    # is not a type marker. A successful authenticated channel inventory is.
    if known_nvr:
        kind = "nvr"
    elif user and 34567 in open_ports:
        try:
            channels_count = len(fetch_nvr_channels(NVR(name="", ip=ip, port=34567, user=user, password=password)))
            kind = "nvr" if channels_count > 1 else "camera"
        except (HTTPException, OSError):
            pass
    if user and 8000 in open_ports:
        # Hikvision uses port 8000 on both cameras and NVRs. Its recorder
        # endpoint returns the actual channel inventory, unlike port guessing.
        hikvision_channels = fetch_hikvision_channels(
            NVR(name="", ip=ip, port=8000, user=user, password=password))
        if hikvision_channels is not None:
            vendor = "Hikvision"
            kind = "nvr"
            channels_count = len(hikvision_channels)
    if vendor == "Hikvision" and kind != "nvr":
        # Port 8000 is used by both Hikvision cameras and recorders. ISAPI is
        # authoritative when credentials were supplied; otherwise prefer the
        # safer camera classification instead of adding an IP camera as NVR.
        kind = hikvision_device_kind(ip, user, password) or detected_hikvision_kind or "camera"
    rtsp_path = ("/mode=real&idc=1&ids=2" if vendor in {"Qualvision", "Kenik"}
                 else "/Streaming/Channels/102" if vendor == "Hikvision" else "/")
    name_prefix = f"{('Rejestrator' if kind == 'nvr' else 'Kamera')} {vendor}" if vendor else ('Rejestrator' if kind == 'nvr' else 'Kamera')
    return {"ip": ip, "type": kind, "name": f"{name_prefix} {ip}",
            "port": (34567 if kind == "nvr" and 34567 in open_ports
                     else 8000 if kind == "nvr" and 8000 in open_ports
                     else 554 if 554 in open_ports else min(open_ports)),
            "ports": sorted(open_ports), "channels_count": channels_count, "vendor": vendor,
            "rtsp_path": rtsp_path, "method": "Skan IP"}


def ws_discover() -> list[dict]:
    """Best-effort ONVIF WS-Discovery (plug-and-play multicast)."""
    message_id = f"uuid:{secrets.token_hex(16)}"
    probe = f'''<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://docs.oasis-open.org/ws-dd/ns/discovery"><e:Header><w:MessageID>{message_id}</w:MessageID><w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action>http://docs.oasis-open.org/ws-dd/ns/discovery/Probe</w:Action></e:Header><e:Body><d:Probe/></e:Body></e:Envelope>'''.encode()
    found: dict[str, dict] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.settimeout(1.2)
        sock.sendto(probe, ("239.255.255.250", 3702))
        while True:
            try:
                payload, _ = sock.recvfrom(65535)
            except socket.timeout:
                break
            text = payload.decode("utf-8", errors="ignore")
            locations = re.findall(r"<[^>]*:?(?:XAddrs|Scopes)[^>]*>(.*?)</", text, re.I | re.S)
            urls = re.findall(r"https?://([^/:\s]+)", " ".join(locations))
            types = " ".join(re.findall(r"<[^>]*:Types[^>]*>(.*?)</", text, re.I | re.S))
            for ip in urls:
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    continue
                kind = classify_host(ip, set(), types)
                found[ip] = {"ip": ip, "type": kind, "name": f"{'Rejestrator' if kind == 'nvr' else 'Kamera'} {ip}", "port": 554 if kind == "camera" else 34567, "ports": [], "method": "ONVIF Plug & Play"}
    except OSError:
        pass
    finally:
        try: sock.close()
        except UnboundLocalError: pass
    return list(found.values())


def ssdp_discover() -> list[dict]:
    """Discover UPnP devices through the actual SSDP M-SEARCH protocol."""
    message = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    found: dict[str, dict] = {}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(2.5)
        sock.sendto(message, ("239.255.255.250", 1900))
        while True:
            try:
                payload, sender = sock.recvfrom(65535)
            except socket.timeout:
                break
            text = payload.decode("utf-8", errors="ignore")
            headers = dict(line.split(":", 1) for line in text.splitlines()[1:] if ":" in line)
            location = next((value.strip() for key, value in headers.items() if key.lower() == "location"), "")
            host = urllib.parse.urlsplit(location).hostname or sender[0]
            try:
                ipaddress.ip_address(host)
            except ValueError:
                continue
            found[host] = {"ip": host, "method": "UPnP/SSDP"}
    except OSError:
        pass
    finally:
        try:
            sock.close()
        except UnboundLocalError:
            pass
    return list(found.values())


def _update_discovery_timing(job: dict) -> None:
    started = float(job.get("started_at") or 0.0)
    if started <= 0:
        return
    elapsed = max(0.0, time.time() - started)
    completed = int(job.get("completed") or 0)
    total = int(job.get("total") or 0)
    rate = (completed / elapsed) if elapsed > 0.2 and completed > 0 else 0.0
    remaining = max(0, total - completed)
    eta = (remaining / rate) if rate > 0 and remaining > 0 else (0.0 if remaining == 0 else None)
    job["elapsed_seconds"] = round(elapsed, 1)
    job["rate_per_second"] = round(rate, 1)
    job["eta_seconds"] = round(eta, 1) if eta is not None else None


def full_local_scan_worker(networks: list[ipaddress.IPv4Network], user: str, password: str) -> None:
    found: dict[str, dict] = {}
    cancelled = False
    try:
        for idx, network in enumerate(networks, start=1):
            network_total = max(0, network.num_addresses - 2)
            with DISCOVERY_JOB_LOCK:
                if DISCOVERY_CANCEL.is_set():
                    DISCOVERY_JOB["cancelled"] = True
                    DISCOVERY_JOB["phase"] = "cancelled"
                    cancelled = True
                    break
                DISCOVERY_JOB["phase"] = "scanning"
                DISCOVERY_JOB["network"] = str(network)
                DISCOVERY_JOB["network_index"] = idx
                DISCOVERY_JOB["network_completed"] = 0
                DISCOVERY_JOB["network_total"] = network_total
                DISCOVERY_JOB["current_ip"] = ""
                DISCOVERY_JOB["batch_start"] = ""
                DISCOVERY_JOB["batch_end"] = ""
            hosts = (str(host) for host in network.hosts())
            while not DISCOVERY_CANCEL.is_set():
                batch = []
                try:
                    for _ in range(96):
                        batch.append(next(hosts))
                except StopIteration:
                    pass
                if not batch:
                    break
                with DISCOVERY_JOB_LOCK:
                    DISCOVERY_JOB["batch_start"] = batch[0]
                    DISCOVERY_JOB["batch_end"] = batch[-1]
                    DISCOVERY_JOB["current_ip"] = batch[0]
                    _update_discovery_timing(DISCOVERY_JOB)
                with ThreadPoolExecutor(max_workers=48) as pool:
                    future_to_ip = {pool.submit(scan_host, ip, user, password): ip for ip in batch}
                    for future in as_completed(future_to_ip):
                        ip = future_to_ip[future]
                        result = future.result()
                        with DISCOVERY_JOB_LOCK:
                            DISCOVERY_JOB["completed"] += 1
                            DISCOVERY_JOB["network_completed"] += 1
                            DISCOVERY_JOB["current_ip"] = ip
                            if result:
                                found[result["ip"]] = result
                                DISCOVERY_JOB["devices"] = sorted(found.values(), key=lambda item: item["ip"])
                            _update_discovery_timing(DISCOVERY_JOB)
                        if result:
                            remember_discovery_network(result["ip"])
        with DISCOVERY_JOB_LOCK:
            DISCOVERY_JOB["devices"] = sorted(found.values(), key=lambda item: item["ip"])
            _update_discovery_timing(DISCOVERY_JOB)
            if DISCOVERY_CANCEL.is_set():
                DISCOVERY_JOB["cancelled"] = True
                DISCOVERY_JOB["phase"] = "cancelled"
                cancelled = True
            elif not DISCOVERY_JOB.get("error"):
                DISCOVERY_JOB["phase"] = "done"
        status_log.log(
            severity="info",
            category="discovery",
            code="FULL_SCAN_CANCELLED" if cancelled else "FULL_SCAN_COMPLETED",
            title="Anulowano skanowanie sieci" if cancelled else "Zakończono pełne skanowanie sieci",
            message=(
                f"Skanowanie sieci {', '.join(str(n) for n in networks)} zostało anulowane. Znaleziono urządzeń: {len(found)}."
                if cancelled
                else f"Przeskanowano sieci {', '.join(str(n) for n in networks)}. Znaleziono urządzeń: {len(found)}."
            ),
            dedup_window=0,
        )
    except Exception as exc:
        logging.exception("Pełne skanowanie lokalnych sieci nie powiodło się")
        with DISCOVERY_JOB_LOCK:
            DISCOVERY_JOB["phase"] = "error"
            DISCOVERY_JOB["error"] = "Skanowanie zostało przerwane przez błąd."
            _update_discovery_timing(DISCOVERY_JOB)
        status_log.log_classified(
            exc,
            title="Błąd pełnego skanowania sieci",
            context="connection",
            dedup_window=0,
        )
    finally:
        with DISCOVERY_JOB_LOCK:
            DISCOVERY_JOB["running"] = False


def full_local_scan_networks() -> list[ipaddress.IPv4Network]:
    """Use configured, known and previously confirmed reachable LANs."""
    networks = [*configured_discovery_networks(), *known_device_networks(),
                *saved_discovery_networks()]
    return list(dict.fromkeys(network for network in networks if network.num_addresses > 2))


def discovery_network_candidates() -> list[dict]:
    """Build a compact, editable chooser covering all private IPv4 ranges.

    This endpoint feeds a modal dialog, so an unrelated writer holding the
    SQLite file must never leave its UI waiting. Saved network hints are
    optional; the three standard private ranges are always available.
    """
    configured = {str(network) for network in configured_discovery_networks()}
    try:
        known_networks = [*known_device_networks(), *saved_discovery_networks()]
    except sqlite3.Error:
        known_networks = []
    known = {str(network) for network in known_networks}
    try:
        conn = connect_db(timeout=0.2)
        try:
            preferences = {cidr: (bool(enabled), bool(hidden), bool(custom)) for cidr, enabled, hidden, custom in
                           conn.execute("SELECT cidr, enabled, hidden, custom FROM discovery_scan_networks").fetchall()}
        finally:
            conn.close()
    except sqlite3.Error:
        preferences = {}
    base = [ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    candidates = {str(network): network for network in [*base, *configured_discovery_networks(),
                  *known_networks]}
    for cidr, (_, _, custom) in preferences.items():
        if not custom:
            continue
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            if network.version == 4 and network.is_private:
                candidates[cidr] = network
        except ValueError:
            continue
    return [{"cidr": cidr, "enabled": preferences.get(cidr, (cidr in configured or cidr in known, False, False))[0],
             "known": cidr in configured or cidr in known}
            for cidr, network in sorted(candidates.items(), key=lambda item: (int(item[1].network_address), item[1].prefixlen))
            if not preferences.get(cidr, (False, False, False))[1]]


def save_discovery_network_preferences(networks: list[str]) -> list[ipaddress.IPv4Network]:
    selected: list[ipaddress.IPv4Network] = []
    for value in networks:
        try:
            network = ipaddress.ip_network(value, strict=False)
            if network.version != 4 or not network.is_private:
                raise ValueError
            selected.append(network)
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Nieprawidłowa podsieć skanowania: {value}")
    if len(selected) > 256:
        raise HTTPException(status_code=422, detail="Można wybrać maksymalnie 256 podsieci.")
    known_candidates = [item["cidr"] for item in discovery_network_candidates()]
    conn = connect_db()
    try:
        conn.executemany("INSERT INTO discovery_scan_networks (cidr, enabled, hidden) VALUES (?, 0, 0) ON CONFLICT(cidr) DO UPDATE SET enabled = 0, hidden = 0",
                         [(cidr,) for cidr in known_candidates])
        conn.executemany("INSERT INTO discovery_scan_networks (cidr, enabled, hidden) VALUES (?, 1, 0) ON CONFLICT(cidr) DO UPDATE SET enabled = 1, hidden = 0",
                         [(str(network),) for network in selected])
        conn.commit()
    finally:
        conn.close()
    return list(dict.fromkeys(selected))


def get_rtsp_url_for_stream(stream_name: str) -> str | None:
    """Resolve the direct RTSP source URL for a given stream name."""
    url = STREAM_RTSP_SOURCES.get(stream_name)
    if url:
        return url.split("#")[0]

    try:
        m_cam = re.match(r"^camera_(\d+)_s_(\d+)$", stream_name)
        if m_cam:
            cam_id, stream_id = int(m_cam.group(1)), int(m_cam.group(2))
            conn = connect_db()
            try:
                row = conn.execute("SELECT ip, port, user, password, rtsp_path FROM cameras WHERE id = ?", (cam_id,)).fetchone()
            finally:
                conn.close()
            if row:
                ip, port, user, password, path = row
                prof_path = camera_rtsp_path_for_stream(path, stream_id)
                clean_url = camera_rtsp_url(ip, port, user, password, prof_path).split("#")[0]
                STREAM_RTSP_SOURCES[stream_name] = clean_url
                return clean_url

        m_nvr = re.match(r"^nvr_(\d+)_ch_(\d+)_s_(\d+)$", stream_name)
        if m_nvr:
            dvr_id, ch, stream_id = int(m_nvr.group(1)), int(m_nvr.group(2)), int(m_nvr.group(3))
            cam_cfg = get_nvr_channel_camera_config(dvr_id, ch)
            if cam_cfg and cam_cfg.get("enabled", True) and cam_cfg.get("ip"):
                candidates = _candidate_direct_rtsp_paths(cam_cfg, stream_id)
                rtsp_port, chosen_path = candidates[0]
                clean_url = camera_rtsp_url(
                    cam_cfg["ip"], rtsp_port, cam_cfg.get("user") or "",
                    cam_cfg.get("password") or "", chosen_path
                ).split("#")[0]
                STREAM_RTSP_SOURCES[stream_name] = clean_url
                return clean_url

            conn = connect_db()
            try:
                row = conn.execute("SELECT ip, port, user, password FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
            finally:
                conn.close()
            if row:
                ip, port, user, password = row
                hikvision = False if port == 34567 else is_hikvision_nvr(ip, user, password)
                clean_url = nvr_rtsp_url(ip, user, password, ch, stream_id, hikvision).split("#")[0]
                STREAM_RTSP_SOURCES[stream_name] = clean_url
                return clean_url
    except Exception:
        pass
    return None


def stream_needs_color_normalization(stream_name: str) -> bool:
    """Detect broken H.264/HEVC VUI colour metadata (e.g. GBR matrix on YUV streams) once per active stream.

    Probes through the local go2rtc RTSP multiplexer first so ffprobe reuses
    go2rtc's single upstream RTSP session instead of opening a second competing
    connection directly to the camera.
    """
    cached = STREAM_COLOR_NORMALIZATION.get(stream_name)
    if cached is not None:
        return cached

    ffprobe = os.environ.get("FFPROBE_BIN") or shutil.which("ffprobe")
    if not ffprobe:
        return False

    candidate_sources = [f"{GO2RTC_RTSP}/{urllib.parse.quote(stream_name)}"]
    direct = get_rtsp_url_for_stream(stream_name)
    if direct and direct not in candidate_sources:
        candidate_sources.append(direct)

    normalize = False
    probed_successfully = False

    for source in candidate_sources:
        try:
            probe = subprocess.run(
                [
                    ffprobe, "-v", "error", "-allowed_media_types", "video",
                    "-rtsp_transport", "tcp", "-timeout", "4000000",
                    "-analyzeduration", "1000000", "-probesize", "1000000",
                    "-read_intervals", "%+#1",
                    "-show_entries", "stream=color_space,color_transfer,color_primaries:frame=color_space,color_transfer,color_primaries",
                    "-of", "default=noprint_wrappers=1", source,
                ],
                capture_output=True, text=True, timeout=6, check=False,
            )
            lines = [line.strip() for line in probe.stdout.splitlines() if "=" in line]
            if lines:
                probed_successfully = True
                color_spaces = {v.lower().strip() for k, v in (line.split("=", 1) for line in lines) if k == "color_space"}
                color_transfers = {v.lower().strip() for k, v in (line.split("=", 1) for line in lines) if k == "color_transfer"}
                color_primaries = {v.lower().strip() for k, v in (line.split("=", 1) for line in lines) if k == "color_primaries"}

                normalize = bool(
                    {"gbr", "reserved"}.intersection(color_spaces)
                    or any("gbr" in cs for cs in color_spaces)
                    or {"reserved", "reserved0"}.intersection(color_transfers)
                    or {"reserved", "reserved0"}.intersection(color_primaries)
                )
                break
        except (OSError, subprocess.TimeoutExpired):
            continue

    if probed_successfully:
        STREAM_COLOR_NORMALIZATION[stream_name] = normalize
    return normalize


@app.get("/")
async def index(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")


@app.get("/pending")
async def pending_page(request: Request):
    user = _current_db_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    if user["role"] != "pending":
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="pending.html",
        context={"email": user["email"]},
    )


@app.get("/login")
async def login_page(request: Request, error: str | None = None, test: int = 0):
    cfg = security_store.get_raw_config()
    is_test = bool(test) or not cfg["enabled"]
    providers = list(cfg["providers"]) or list(auth_settings.providers)
    if not cfg["enabled"] and not auth_settings.enabled and not test:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"providers": providers, "error": error, "is_test": is_test},
    )


@app.get("/login/{provider}")
async def start_login(request: Request, provider: str, test: int = 0):
    registry, cfg = _get_oauth_registry()
    providers = set(cfg["providers"]) | set(auth_settings.providers)
    if provider not in providers:
        raise HTTPException(status_code=404, detail="Wybrany dostawca logowania nie jest skonfigurowany.")
    if test or not cfg["enabled"]:
        request.session["oauth_test_mode"] = True
    else:
        request.session.pop("oauth_test_mode", None)
    client = registry.create_client(provider)
    redirect_uri = (
        security_store.resolve_callback_url(_request_origin(request), provider)
        if cfg["providers"]
        else callback_url(request, provider)
    )
    return await client.authorize_redirect(request, redirect_uri)


@app.get("/auth/{provider}/callback", name="auth_callback")
async def auth_callback(request: Request, provider: str):
    registry, cfg = _get_oauth_registry()
    providers = set(cfg["providers"]) | set(auth_settings.providers)
    if provider not in providers:
        raise HTTPException(status_code=404, detail="Wybrany dostawca logowania nie jest skonfigurowany.")
    is_test_mode = bool(request.session.get("oauth_test_mode")) or not cfg["enabled"]
    try:
        client = registry.create_client(provider)
        token = await client.authorize_access_token(request)
        userinfo = token.get("userinfo") or await client.userinfo(token=token)
        email = userinfo.get("email") or userinfo.get("preferred_username")
        subject = userinfo.get("sub")
        if not email or not subject:
            raise ValueError("Dostawca nie przekazał wymaganych danych konta.")
        display_name = str(userinfo.get("name") or email)
    except Exception:
        return RedirectResponse(url="/login?error=Nie+udało+się+potwierdzić+logowania.", status_code=303)

    if is_test_mode and not cfg["enabled"]:
        user = security_store.complete_initial_verification(
            provider=provider, subject=str(subject), email=str(email), name=display_name
        )
        _audit_event(
            code="AUTH_ENABLED_BY_TEST_LOGIN",
            title="Włączono uwierzytelnianie (test zakończony sukcesem)",
            message=f"Użytkownik {user['email']} przeszedł testowe logowanie przez {provider} i został właścicielem oraz super-administratorem.",
            detail=f"ip={request.client.host if request.client else ''}",
        )
    else:
        user = security_store.record_login(
            provider=provider, subject=str(subject), email=str(email), name=display_name
        )
        _audit_event(
            code="USER_LOGIN",
            title="Logowanie użytkownika",
            message=f"Zalogowano {user['email']} (rola: {user['role_label']}) przez {provider}.",
            detail=f"ip={request.client.host if request.client else ''}",
        )

    request.session.clear()
    request.session["user"] = {
        "id": user["id"],
        "provider": provider,
        "subject": str(subject),
        "email": user["email"],
        "name": user["name"],
        "role": user["role"],
        "is_owner": user["is_owner"],
    }
    if user["role"] == "pending":
        return RedirectResponse(url="/pending", status_code=303)
    return RedirectResponse(url="/", status_code=303)


@app.get("/logout")
async def logout(request: Request):
    cfg = security_store.get_raw_config()
    request.session.clear()
    return RedirectResponse(url="/login" if (cfg["enabled"] or auth_settings.enabled) else "/", status_code=303)


@app.get("/api/session")
async def get_session(request: Request):
    """Return only the currently signed-in user's display information."""
    cfg = security_store.get_raw_config()
    db_user = _current_db_user(request)
    if db_user:
        return {
            "auth_enabled": bool(cfg["enabled"]),
            "user": {
                "id": db_user["id"],
                "email": db_user["email"],
                "name": db_user["name"],
                "role": db_user["role"],
                "role_label": db_user["role_label"],
                "is_owner": db_user["is_owner"],
                "expires_at": db_user.get("expires_at"),
            },
        }
    return {"auth_enabled": bool(cfg["enabled"]), "user": request.session.get("user")}


@app.get("/auth/owner-transfer/confirm")
def confirm_owner_transfer(token: str):
    ok = security_store.confirm_owner_transfer_by_token(token)
    if not ok:
        raise HTTPException(status_code=404, detail="Link potwierdzenia jest nieprawidłowy lub wygasł.")
    _audit_event(
        code="OWNER_TRANSFER_CONFIRMED",
        title="Zmiana właściciela potwierdzona mailowo",
        message="Dotychczasowy właściciel potwierdził przekazanie roli właściciela.",
    )
    return RedirectResponse(url="/login", status_code=303)


# ---------------------------------------------------------------------------
# Security, OAuth, SSL, Users, Invitations, Download Approvals, SMTP & Audit
# ---------------------------------------------------------------------------

@app.get("/api/security/status")
def security_status(request: Request):
    cfg = security_store.get_public_config()
    db_user = _current_db_user(request)
    can_enable, enable_reason = security_store.can_enable_auth()
    return {
        **cfg,
        "can_enable": can_enable,
        "can_enable_reason": enable_reason,
        "role_labels": ROLE_LABELS,
        "roles": list(ROLES),
        "download_modes": list(DOWNLOAD_MODES),
        "pending_owner_transfers": security_store.list_pending_owner_transfers(),
        "current_user": (
            {
                "id": db_user["id"],
                "email": db_user["email"],
                "name": db_user["name"],
                "role": db_user["role"],
                "role_label": db_user["role_label"],
                "is_owner": db_user["is_owner"],
            }
            if db_user
            else None
        ),
    }


@app.post("/api/security/config")
def save_security_config(request: Request, payload: dict = Body(...)):
    actor = _require_privileged_user(request)
    try:
        updated = security_store.update_oauth_config(
            google_client_id=payload.get("google_client_id"),
            google_client_secret=payload.get("google_client_secret"),
            microsoft_client_id=payload.get("microsoft_client_id"),
            microsoft_client_secret=payload.get("microsoft_client_secret"),
            allowed_origins=payload.get("allowed_origins"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit_event(
        code="AUTH_CONFIG_UPDATED",
        title="Zaktualizowano konfigurację poświadczeń",
        message=f"Użytkownik {actor['email']} zapisał konfigurację OAuth / adresów logowania.",
    )
    return updated


@app.post("/api/security/ssl/generate")
def generate_security_ssl(request: Request, payload: dict = Body(...)):
    actor = _require_privileged_user(request)
    url = str(payload.get("url", "")).strip()
    days = int(payload.get("days", 825) or 825)
    try:
        info = security_store.generate_ssl_for_origin(url, days=days)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _audit_event(
        code="SSL_CERT_GENERATED",
        title="Wygenerowano certyfikat SSL (self-signed)",
        message=f"Użytkownik {actor['email']} wygenerował certyfikat dla adresu {info['url']}.",
    )
    return info


@app.post("/api/security/disable")
def disable_security_auth(request: Request):
    actor = _require_privileged_user(request, require_super_admin=True)
    security_store.disable_auth()
    _audit_event(
        code="AUTH_DISABLED",
        title="Wyłączono uwierzytelnianie",
        message=f"Super-administrator {actor['email']} wyłączył wymóg logowania.",
    )
    return {"enabled": False}


@app.get("/api/security/users")
def list_security_users(request: Request):
    _require_privileged_user(request)
    users = security_store.list_users()
    for u in users:
        u["permissions"] = security_store.get_user_camera_permissions(u["id"])
    return {"users": users}


@app.post("/api/security/users/{user_id}/role")
def change_security_user_role(user_id: int, request: Request, payload: dict = Body(...)):
    actor = _require_privileged_user(request)
    try:
        updated = security_store.update_user_role(
            actor=actor,
            target_user_id=user_id,
            new_role=str(payload.get("role", "")),
            expires_at=payload.get("expires_at"),
            active=payload.get("active"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit_event(
        code="USER_ROLE_CHANGED",
        title="Zmieniono rolę użytkownika",
        message=f"{actor['email']} zmienił rolę {updated['email']} na {updated['role_label']}.",
    )
    return updated


@app.post("/api/security/users/{user_id}/permissions")
def update_security_user_permissions(user_id: int, request: Request, payload: dict = Body(...)):
    actor = _require_privileged_user(request)
    perms = payload.get("permissions") or []
    try:
        saved = security_store.set_user_camera_permissions(
            actor=actor, target_user_id=user_id, permissions=perms
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    _audit_event(
        code="USER_PERMISSIONS_CHANGED",
        title="Zmieniono uprawnienia do kamer",
        message=f"{actor['email']} zaktualizował uprawnienia kamer dla użytkownika ID={user_id}.",
    )
    return {"permissions": saved}


@app.delete("/api/security/users/{user_id}")
def delete_security_user(user_id: int, request: Request):
    actor = _require_privileged_user(request)
    try:
        security_store.delete_user(actor=actor, target_user_id=user_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    _audit_event(
        code="USER_DELETED",
        title="Usunięto konto użytkownika",
        message=f"{actor['email']} usunął użytkownika ID={user_id}.",
    )
    return {"deleted": True}


@app.get("/api/security/invitations")
def list_security_invitations(request: Request):
    _require_privileged_user(request)
    return {"invitations": security_store.list_invitations()}


@app.post("/api/security/invitations")
def create_security_invitation(request: Request, payload: dict = Body(...)):
    actor = _require_privileged_user(request)
    try:
        inv = security_store.create_invitation(
            actor=actor,
            email=str(payload.get("email", "")),
            role=str(payload.get("role", "user")),
            expires_at=payload.get("expires_at"),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    login_link = f"{_request_origin(request)}/login"
    email_sent, email_err = security_store.send_email(
        inv["email"],
        "Zaproszenie do systemu NVR",
        f"Zostałeś zaproszony do systemu NVR (rola: {ROLE_LABELS.get(inv['role'], inv['role'])}).\n"
        f"Zaloguj się pod adresem: {login_link}\n",
    )
    _audit_event(
        code="USER_INVITED",
        title="Utworzono zaproszenie do aplikacji",
        message=f"{actor['email']} zaprosił {inv['email']} (rola: {inv['role']}).",
        detail=f"email_sent={email_sent}",
    )
    return {**inv, "invite_url": login_link, "email_sent": email_sent, "email_error": email_err}


@app.delete("/api/security/invitations/{invitation_id}")
def delete_security_invitation(invitation_id: int, request: Request):
    _require_privileged_user(request)
    security_store.delete_invitation(invitation_id)
    return {"deleted": True}


@app.get("/api/security/download-requests")
def list_security_download_requests(request: Request):
    cfg = security_store.get_raw_config()
    db_user = _current_db_user(request)
    if cfg["enabled"] and db_user and db_user["role"] not in PRIVILEGED_ROLES:
        return {"requests": security_store.list_download_requests(user_id=db_user["id"])}
    _require_privileged_user(request)
    return {"requests": security_store.list_download_requests()}


@app.post("/api/security/download-requests")
def create_security_download_request(request: Request, payload: dict = Body(...)):
    db_user = _current_db_user(request)
    if not db_user:
        raise HTTPException(status_code=401, detail="Wymagane jest zalogowanie.")
    if db_user["role"] == "pending":
        raise HTTPException(status_code=403, detail="Konto oczekuje na akceptację.")
    req = security_store.create_download_request(
        user_id=db_user["id"],
        dvr_id=int(payload.get("dvr_id", 0)),
        channel=int(payload.get("channel", 0)),
        recording_date=str(payload.get("recording_date", "")),
        start_time=str(payload.get("start_time", "")),
        end_time=str(payload.get("end_time", "")),
        job_id=str(payload.get("job_id", "")),
    )
    _audit_event(
        code="DOWNLOAD_REQUEST_CREATED",
        title="Nowa prośba o pobranie nagrania",
        message=f"Użytkownik {db_user['email']} poprosił o zgodę na pobranie nagrania.",
        device_id=req["dvr_id"],
        channel=req["channel"],
    )
    return req


@app.post("/api/security/download-requests/{request_id}/approve")
def approve_security_download_request(request_id: int, request: Request, payload: dict = Body(default={})):
    actor = _require_privileged_user(request)
    try:
        updated = security_store.approve_download_request(
            actor=actor,
            request_id=request_id,
            mode=str(payload.get("mode", "once")),
            expires_at=payload.get("expires_at"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit_event(
        code="DOWNLOAD_REQUEST_APPROVED",
        title="Zatwierdzono prośbę o pobranie nagrania",
        message=f"{actor['email']} zatwierdził wniosek ID={request_id} (tryb: {updated['mode']}).",
        device_id=updated["dvr_id"],
        channel=updated["channel"],
    )
    return updated


@app.post("/api/security/download-requests/{request_id}/reject")
def reject_security_download_request(request_id: int, request: Request):
    actor = _require_privileged_user(request)
    try:
        updated = security_store.reject_download_request(actor=actor, request_id=request_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit_event(
        code="DOWNLOAD_REQUEST_REJECTED",
        title="Odrzucono prośbę o pobranie nagrania",
        message=f"{actor['email']} odrzucił wniosek ID={request_id}.",
    )
    return updated


@app.get("/api/security/smtp")
def get_security_smtp(request: Request):
    _require_privileged_user(request)
    return security_store.get_public_config()["smtp"]


@app.post("/api/security/smtp")
def save_security_smtp(request: Request, payload: dict = Body(...)):
    actor = _require_privileged_user(request)
    saved = security_store.update_smtp_config(
        enabled=bool(payload.get("enabled")),
        host=str(payload.get("host", "")),
        port=int(payload.get("port", 587) or 587),
        user=str(payload.get("user", "")),
        password=payload.get("password"),
        sender=str(payload.get("from", "")),
        use_tls=bool(payload.get("use_tls", True)),
    )
    _audit_event(
        code="SMTP_CONFIG_UPDATED",
        title="Zaktualizowano ustawienia SMTP",
        message=f"{actor['email']} zaktualizował konfigurację serwera poczty.",
    )
    return saved


@app.post("/api/security/smtp/test")
def test_security_smtp(request: Request, payload: dict = Body(default={})):
    actor = _require_privileged_user(request)
    to_addr = str(payload.get("to") or actor.get("email") or "").strip()
    if not to_addr or "@" not in to_addr:
        raise HTTPException(status_code=422, detail="Podaj poprawny adres odbiorcy testu.")
    ok, err = security_store.send_email(
        to_addr,
        "Test SMTP — NVR",
        "To jest wiadomość testowa z systemu NVR.",
    )
    if not ok:
        raise HTTPException(status_code=502, detail=f"Błąd wysyłki SMTP: {err}")
    return {"sent": True, "to": to_addr}


@app.get("/api/security/owner-transfer")
def get_owner_transfers(request: Request):
    _require_privileged_user(request)
    return {
        "owner": security_store.get_owner(),
        "pending": security_store.list_pending_owner_transfers(),
    }


@app.post("/api/security/owner-transfer")
def initiate_security_owner_transfer(request: Request):
    actor = _require_privileged_user(request, require_super_admin=True)
    try:
        req = security_store.initiate_owner_transfer(actor=actor)
    except (PermissionError, LookupError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    owner = security_store.get_owner()
    if owner:
        confirm_url = f"{_request_origin(request)}/auth/owner-transfer/confirm?token={req['confirm_token']}"
        security_store.send_email(
            owner["email"],
            "Procedura zmiany właściciela NVR (14 dni)",
            f"Super-administrator {actor['email']} zainicjował procedurę zmiany właściciela.\n"
            f"Jeśli nie reagujesz, zmiana nastąpi automatycznie po 14 dniach.\n"
            f"Aby potwierdzić zmianę od razu, kliknij: {confirm_url}\n"
            f"Aby zablokować zmianę, zaloguj się do Ustawień systemu NVR.",
        )
    _audit_event(
        code="OWNER_TRANSFER_INITIATED",
        title="Zainicjowano procedurę zmiany właściciela (14 dni)",
        message=f"Super-administrator {actor['email']} uruchomił procedurę 14-dniowego przekazania roli właściciela.",
    )
    return req


@app.post("/api/security/owner-transfer/{request_id}/cancel")
def cancel_security_owner_transfer(request_id: int, request: Request, payload: dict = Body(default={})):
    actor = _require_privileged_user(request, require_super_admin=True)
    try:
        updated = security_store.cancel_owner_transfer(
            owner=actor,
            request_id=request_id,
            demote_initiator=bool(payload.get("demote_initiator")),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit_event(
        code="OWNER_TRANSFER_CANCELLED",
        title="Anulowano zmianę właściciela",
        message=f"Właściciel {actor['email']} anulował wniosek ID={request_id} (degradacja inicjatora={bool(payload.get('demote_initiator'))}).",
    )
    return updated


@app.get("/api/security/audit")
def get_security_audit(request: Request, limit: int = 200, offset: int = 0, search: str = ""):
    _require_privileged_user(request)
    return status_log.query(category="audit", search=search, limit=limit, offset=offset, include_audit=True)


@app.get("/api/dvrs")
def get_dvrs():
    conn = connect_db()
    c = conn.cursor()
    c.execute("SELECT id, name, ip, port FROM dvrs")
    dvr_rows = c.fetchall()
    cam_ip_map: dict[tuple[int, int], str] = {}
    try:
        for did, ch_num, cam_ip in c.execute(
            "SELECT dvr_id, channel_number, cam_ip FROM nvr_channel_cameras WHERE enabled = 1 AND cam_ip != ''"
        ).fetchall():
            cam_ip_map[(int(did), int(ch_num))] = cam_ip
    except sqlite3.Error:
        pass

    result = []
    for r in dvr_rows:
        dvr_id = r[0]
        c.execute(
            "SELECT channel_number, name FROM channels WHERE dvr_id = ? ORDER BY channel_number ASC",
            (dvr_id,)
        )
        channels = [
            {
                "channel_number": ch[0],
                "name": ch[1],
                "camera_ip": cam_ip_map.get((dvr_id, ch[0]), ""),
            }
            for ch in c.fetchall()
        ]
        result.append({
            "id": dvr_id,
            "name": r[1],
            "ip": r[2],
            "port": r[3],
            "channels": channels
        })

    conn.close()
    return result


@app.get("/api/dvrs/{dvr_id}/channels")
def get_dvr_channels(dvr_id: int):
    conn = connect_db()
    c = conn.cursor()
    c.execute(
        "SELECT channel_number, name FROM channels WHERE dvr_id = ? ORDER BY channel_number ASC",
        (dvr_id,)
    )
    rows = c.fetchall()
    conn.close()
    return [{"channel_number": r[0], "name": r[1]} for r in rows]


_DVR_STATUS_CACHE_LOCK = Lock()
_DVR_STATUS_CACHE: dict = {"at": 0.0, "payload": {"channels": {}}}


@app.get("/api/dvrs/status")
def get_dvr_channel_status():
    """Return the current NVR-reported state in parallel with a shared server-side cache."""
    cache_ttl = status_log.get_settings()["status_poll_cache_seconds"]
    now = time.time()
    with _DVR_STATUS_CACHE_LOCK:
        if _DVR_STATUS_CACHE["at"] > 0 and (now - _DVR_STATUS_CACHE["at"]) < cache_ttl:
            return _DVR_STATUS_CACHE["payload"]

    conn = connect_db()
    try:
        rows = conn.execute("SELECT id, ip, port, user, password FROM dvrs").fetchall()
    finally:
        conn.close()

    def _probe_status(item: tuple) -> tuple[str, dict[str, bool] | None]:
        dvr_id, ip, port, user, password = item
        if port == 8000 and is_hikvision_nvr(ip, user, password):
            return str(dvr_id), None
        root = tdk_send_command(ip, user, password, "get.channelmanagement.status", timeout=3.5)
        if root is None:
            return str(dvr_id), None
        states: dict[str, bool] = {}
        for channel in root.findall(".//channel"):
            channel_id = channel.findtext("id")
            connection = (channel.findtext(".//connection") or "").strip().lower()
            if channel_id and channel_id.isdigit():
                ch_num = int(channel_id)
                is_connected = connection == "connected"
                states[str(ch_num)] = is_connected
                if not is_connected:
                    status_log.log(
                        severity="medium",
                        category="video",
                        code="CHANNEL_DISCONNECTED",
                        title=f"Kanał {ch_num} bez sygnału",
                        message=f"Rejestrator {ip} odpowiada, ale kanał {ch_num} zgłasza brak podłączonej kamery lub brak obrazu ({connection or 'disconnected'}).",
                        hint="Sprawdź zasilanie kamery, przewód sieciowy oraz ustawienia kanału w rejestratorze.",
                        device_type="nvr",
                        device_id=dvr_id,
                        device_ip=ip,
                        channel=ch_num,
                        dedup_window=300.0,
                    )
        return str(dvr_id), states

    result: dict[str, dict[str, bool]] = {}
    if rows:
        with ThreadPoolExecutor(max_workers=min(8, len(rows))) as pool:
            for dvr_key, statuses in pool.map(_probe_status, rows):
                if statuses is not None:
                    result[dvr_key] = statuses
    payload = {"channels": result}
    with _DVR_STATUS_CACHE_LOCK:
        _DVR_STATUS_CACHE["at"] = time.time()
        _DVR_STATUS_CACHE["payload"] = payload
    return payload


@app.post("/api/dvrs/test")
def test_dvr_connection(nvr: NVR):
    channels = fetch_nvr_channels(nvr)
    return {"status": "ok", "channels_count": len(channels), "channels": channels}


@app.post("/api/dvrs")
def add_dvr(nvr: NVR):
    channels = fetch_nvr_channels(nvr)
    vendor = nvr.vendor or ("Hikvision" if (nvr.port != 34567 and is_hikvision_nvr(nvr.ip, nvr.user, nvr.password)) else None)

    conn = connect_db()
    c = conn.cursor()
    c.execute(
        "INSERT INTO dvrs (name, ip, port, user, password, vendor) VALUES (?, ?, ?, ?, ?, ?)",
        (nvr.name, nvr.ip, nvr.port, nvr.user, nvr.password, vendor)
    )
    dvr_id = c.lastrowid

    for ch in channels:
        c.execute(
            "INSERT INTO channels (dvr_id, channel_number, name) VALUES (?, ?, ?)",
            (dvr_id, ch["channel_number"], ch["name"])
        )

    conn.commit()
    conn.close()
    status_log.log(
        severity="info",
        category="device",
        code="NVR_ADDED",
        title="Dodano rejestrator NVR",
        message=f"Dodano rejestrator „{nvr.name}” ({nvr.ip}:{nvr.port}, kanały: {len(channels)}).",
        device_type="nvr",
        device_id=dvr_id,
        device_name=nvr.name,
        device_ip=nvr.ip,
        dedup_window=0,
    )
    Thread(target=get_nvr_channel_camera_config, args=(dvr_id, 1), daemon=True).start()
    return {"status": "success", "dvr_id": dvr_id, "channels_count": len(channels)}


@app.get("/api/devices/{device_type}/{device_id}/config")
def get_device_config(device_type: Literal["nvr", "camera"], device_id: int):
    conn = connect_db()
    try:
        if device_type == "nvr":
            row = conn.execute("SELECT name, ip, port, user FROM dvrs WHERE id = ?", (device_id,)).fetchone()
            fields = ["name", "ip", "port", "user"]
        else:
            row = conn.execute("SELECT name, ip, port, user, rtsp_path FROM cameras WHERE id = ?", (device_id,)).fetchone()
            fields = ["name", "ip", "port", "user", "rtsp_path"]
    finally:
        conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono urządzenia.")
    return {"id": device_id, "type": device_type, **dict(zip(fields, row))}


def parse_tdk_datetime(raw: str) -> datetime | None:
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        return None
    if cleaned.endswith("z"):
        cleaned = cleaned[:-1]
    cleaned = cleaned.replace("t", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y.%m.%d %H:%M:%S"):
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    return None


def build_tdk_time_payload(general_root: ET.Element, tz_label: str, dt_label: str,
                           dst_enabled: bool | None = None,
                           force_full: bool = False,
                           target_year: int | None = None) -> str:
    current_dst = (general_root.findtext(".//dstset/enabled") or "").strip().lower() == "true"
    if dst_enabled is None:
        if not force_full and not current_dst:
            return (
                f"<system><general>"
                f"<timezone>{html.escape(tz_label)}</timezone>"
                f"<datetime>{html.escape(dt_label)}</datetime>"
                f"</general></system>"
            )
        target_dst = False
    else:
        target_dst = bool(dst_enabled)

    datesplit = (general_root.findtext(".//datesplit/value") or "-").strip() or "-"
    dateformat = (general_root.findtext(".//dateformat/value") or "yyyymmdd").strip() or "yyyymmdd"
    timeformat = (general_root.findtext(".//timeformat/value") or "24hour").strip() or "24hour"
    dst_type = (general_root.findtext(".//dstset/type/value") or "week").strip() or "week"
    if target_dst:
        dst_type = "week"
    year_str = str(target_year or datetime.now().year)

    def dst_edge(edge: str, default_month: str, default_hour: str) -> str:
        if target_dst:
            return (
                f"<{edge}><year>{year_str}</year><month>{default_month}</month>"
                f"<day>00</day><week>-1</week>"
                f"<hour>{default_hour}</hour><minute>00</minute></{edge}>"
            )
        year = (general_root.findtext(f".//dstset/{edge}/year") or year_str).strip()
        month = (general_root.findtext(f".//dstset/{edge}/month") or default_month).strip()
        day = (general_root.findtext(f".//dstset/{edge}/day") or "00").strip()
        week = (general_root.findtext(f".//dstset/{edge}/week") or "-1").strip()
        hour = (general_root.findtext(f".//dstset/{edge}/hour") or default_hour).strip()
        minute = (general_root.findtext(f".//dstset/{edge}/minute") or "00").strip()
        return (
            f"<{edge}><year>{html.escape(year)}</year><month>{html.escape(month)}</month>"
            f"<day>{html.escape(day)}</day><week>{html.escape(week)}</week>"
            f"<hour>{html.escape(hour)}</hour><minute>{html.escape(minute)}</minute></{edge}>"
        )

    dst_str = "true" if target_dst else "false"
    return (
        f"<system><general>"
        f"<timezone>{html.escape(tz_label)}</timezone>"
        f"<datetime>{html.escape(dt_label)}</datetime>"
        f"<datesplit><value>{html.escape(datesplit)}</value></datesplit>"
        f"<dateformat><value>{html.escape(dateformat)}</value></dateformat>"
        f"<timeformat><value>{html.escape(timeformat)}</value></timeformat>"
        f"<dstset><enabled>{dst_str}</enabled><type><value>{html.escape(dst_type)}</value></type>"
        f"{dst_edge('start', '03', '02')}{dst_edge('end', '10', '03')}</dstset>"
        f"</general></system>"
    )


def tdk_configure_ntp(ip: str, user: str, password: str, *, enable: bool,
                      server: str | None = None, interval_minutes: int | None = None) -> None:
    ntp_root = tdk_send_command(ip, user, password, "get.network.ntp", timeout=6)
    current_server = (ntp_root.findtext(".//ntp/server") if ntp_root is not None else None) or "pool.ntp.org"
    current_port = (ntp_root.findtext(".//ntp/port") if ntp_root is not None else None) or "123"
    current_interval = (ntp_root.findtext(".//ntp/updatetime") if ntp_root is not None else None) or "10"
    chosen_server = (server or "").strip() or current_server.strip() or "pool.ntp.org"
    chosen_port = current_port.strip() if current_port.strip().isdigit() else "123"
    if interval_minutes is not None:
        chosen_interval = str(max(1, min(1440, int(interval_minutes))))
    else:
        chosen_interval = current_interval.strip() if current_interval.strip().isdigit() else "10"
    payload = (
        f"<network><ntp>"
        f"<enable>{'true' if enable else 'false'}</enable>"
        f"<server>{html.escape(chosen_server)}</server>"
        f"<port>{chosen_port}</port>"
        f"<updatetime>{chosen_interval}</updatetime>"
        f"</ntp></network>"
    )
    tdk_send_command(ip, user, password, "set.network.ntp", payload, timeout=6)


def tdk_read_recorder_time(ip: str, port: int, user: str, password: str,
                           include_ntp: bool = False) -> dict | None:
    root = tdk_send_command(ip, user, password, "get.system.general", timeout=8)
    if root is None:
        return None
    err = (root.findtext(".//error") or "").strip()
    if err != "0":
        raise RuntimeError(f"Rejestrator odrzucił odczyt czasu /tdkcgi (kod={err}).")
    parsed = parse_tdk_datetime(root.findtext(".//datetime") or "")
    if parsed is None:
        raise RuntimeError("Rejestrator nie zwrócił poprawnego pola datetime w /tdkcgi.")
    tz_value = (root.findtext(".//timezone") or "").strip()
    dst_enabled = (root.findtext(".//dstset/enabled") or "").strip().lower() == "true"
    info: dict = {
        "recorder_local_time": parsed.isoformat(),
        "timezone": tz_value,
        "dst_enabled": dst_enabled,
        "dst_supported": True,
    }
    if include_ntp:
        ntp_root = tdk_send_command(ip, user, password, "get.network.ntp", timeout=5)
        if ntp_root is not None and (ntp_root.findtext(".//error") or "").strip() == "0":
            info["ntp_enabled"] = (ntp_root.findtext(".//ntp/enable") or "").strip().lower() == "true"
            info["ntp_server"] = (ntp_root.findtext(".//ntp/server") or "").strip()
    return enrich_device_time_info(info)


def tdk_set_recorder_time(ip: str, port: int, user: str, password: str,
                          value: datetime, settings: dict | None = None) -> dict | None:
    started = time_module.monotonic()
    general_root = tdk_send_command(ip, user, password, "get.system.general", timeout=8)
    if general_root is None:
        return None
    err = (general_root.findtext(".//error") or "").strip()
    if err != "0":
        raise RuntimeError(f"Rejestrator odrzucił dostęp do konfiguracji czasu (kod={err}).")

    cfg = settings or {}
    source_mode = cfg.get("source")
    desired_dst: bool | None = cfg.get("dst_enabled") if "dst_enabled" in cfg else None
    override_minutes = parse_gmt_offset_minutes(cfg.get("timezone_offset", ""))
    explicit_wall: datetime | None = cfg.get("wall_datetime")

    if source_mode == "manual":
        tdk_configure_ntp(ip, user, password, enable=False)
    elif source_mode == "ntp" and cfg.get("ntp_server", "").strip():
        tdk_configure_ntp(
            ip, user, password, enable=True,
            server=cfg["ntp_server"].strip(),
            interval_minutes=cfg.get("interval_minutes"),
        )

    def attempt_write(force_full: bool) -> tuple[bool, dict | None]:
        elapsed = timedelta(seconds=time_module.monotonic() - started)
        effective = value + elapsed
        local_dt = effective.astimezone(app_timezone())
        if override_minutes is not None:
            tz_label = format_gmt_offset(override_minutes)
            if explicit_wall is not None:
                wall_dt = explicit_wall + elapsed
            elif desired_dst and override_minutes == standard_offset_minutes(local_dt):
                wall_dt = local_dt.replace(tzinfo=None)
            else:
                wall_dt = effective.astimezone(timezone(timedelta(minutes=override_minutes))).replace(tzinfo=None)
        else:
            if desired_dst:
                tz_label = format_gmt_offset(standard_offset_minutes(local_dt))
            else:
                tz_label = tdk_timezone_label(local_dt)
            wall_dt = (explicit_wall + elapsed) if explicit_wall is not None else local_dt.replace(tzinfo=None)

        dt_label = wall_dt.strftime("%Y-%m-%dt%H:%M:%Sz")
        xml_body = build_tdk_time_payload(
            general_root, tz_label, dt_label,
            dst_enabled=desired_dst, force_full=force_full, target_year=wall_dt.year,
        )
        resp = tdk_send_command(ip, user, password, "set.system.general", xml_body, timeout=8)
        if resp is None or (resp.findtext(".//error") or "").strip() != "0":
            return False, None
        verified = tdk_read_recorder_time(ip, port, user, password)
        if not verified:
            return False, None

        def matches(readback: dict) -> bool:
            actual_dt = datetime.fromisoformat(readback["recorder_local_time"])
            expected_dt = wall_dt.replace(microsecond=0)
            tz_ok = readback.get("timezone", "").lower() == tz_label.lower()
            clock_ok = abs((actual_dt - expected_dt).total_seconds()) <= 120
            dst_ok = True if desired_dst is None else (bool(readback.get("dst_enabled")) == bool(desired_dst))
            return tz_ok and clock_ok and dst_ok

        if not matches(verified):
            # Newer R008.40xx firmware commits dstset/clock asynchronously (~300-600 ms).
            time_module.sleep(0.6)
            rechecked = tdk_read_recorder_time(ip, port, user, password)
            if rechecked:
                verified = rechecked
        return matches(verified), verified

    ok, verified = attempt_write(force_full=False)
    if not ok:
        # Force-override path: disable internal NTP lock and enforce full DST/general schema.
        tdk_configure_ntp(ip, user, password, enable=False)
        ok, verified = attempt_write(force_full=True)
        if not ok:
            raise RuntimeError("Rejestrator nie potwierdził zmiany czasu po wymuszeniu zapisu.")
    return verified


def hikvision_read_recorder_time(ip: str, user: str, password: str) -> dict | None:
    payload = hikvision_isapi_get(ip, user, password, "/ISAPI/System/time", timeout=6)
    if not payload:
        return None
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return None
    if xml_local_name(root) != "Time":
        return None
    local_time = xml_descendant_text(root, "localTime")
    if not local_time:
        return None
    tz_text = xml_descendant_text(root, "timeZone")
    time_mode = xml_descendant_text(root, "timeMode")
    return enrich_device_time_info({
        "recorder_local_time": local_time,
        "timezone": tz_text,
        "time_mode": time_mode,
        "dst_enabled": "dst" in tz_text.lower(),
        "dst_supported": True,
        "ntp_enabled": time_mode.strip().lower() == "ntp",
    })


def hikvision_set_recorder_time(ip: str, user: str, password: str, value: datetime,
                                settings: dict | None = None) -> dict | None:
    current = hikvision_read_recorder_time(ip, user, password)
    if current is None:
        return None
    cfg = settings or {}
    dst_enabled = bool(cfg.get("dst_enabled", False))
    override_minutes = parse_gmt_offset_minutes(cfg.get("timezone_offset", ""))
    explicit_wall: datetime | None = cfg.get("wall_datetime")
    local_dt = value.astimezone(app_timezone()).replace(microsecond=0)
    if override_minutes is not None:
        tz_label = hikvision_timezone_for_minutes(override_minutes, dst_enabled=dst_enabled)
        if explicit_wall is not None:
            effective_offset = override_minutes + (60 if dst_enabled and bool(local_dt.dst()) else 0)
            local_dt = explicit_wall.replace(microsecond=0, tzinfo=timezone(timedelta(minutes=effective_offset)))
    else:
        tz_label = hikvision_timezone_label(local_dt, dst_enabled=dst_enabled)
        if explicit_wall is not None:
            local_dt = explicit_wall.replace(microsecond=0, tzinfo=app_timezone())
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Time version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
        "<timeMode>manual</timeMode>"
        f"<localTime>{html.escape(local_dt.isoformat())}</localTime>"
        f"<timeZone>{html.escape(tz_label)}</timeZone>"
        "</Time>"
    ).encode("utf-8")
    resp = hikvision_isapi_post(ip, user, password, "/ISAPI/System/time", body, timeout=8, method="PUT")
    if not resp:
        raise RuntimeError("Rejestrator Hikvision odrzucił zapis czasu ISAPI.")
    verified = hikvision_read_recorder_time(ip, user, password)
    if not verified:
        raise RuntimeError("Nie udało się zweryfikować czasu Hikvision ISAPI po zapisie.")
    actual_dt = hikvision_datetime(verified["recorder_local_time"])
    if actual_dt is None or abs((actual_dt - local_dt.replace(tzinfo=None)).total_seconds()) > 120:
        raise RuntimeError("Rejestrator Hikvision nie zaktualizował zegara do wskazanego czasu.")
    return verified


def xm_read_recorder_time(ip: str, port: int, user: str, password: str) -> dict:
    cam = SafeDVRIPCam(ip, user=user, password=password, port=port)
    try:
        ok, msg = cam.safe_login()
        if not ok:
            raise RuntimeError(msg)
        dt = cam.get_time()
        return enrich_device_time_info({"recorder_local_time": dt.isoformat(), "dst_supported": False})
    finally:
        try:
            cam.close()
        except Exception:
            pass


def xm_set_recorder_time(ip: str, port: int, user: str, password: str, value: datetime,
                         settings: dict | None = None) -> dict:
    explicit_wall: datetime | None = (settings or {}).get("wall_datetime")
    local_dt = (explicit_wall.replace(microsecond=0) if explicit_wall is not None
                else value.astimezone(app_timezone()).replace(tzinfo=None, microsecond=0))
    cam = SafeDVRIPCam(ip, user=user, password=password, port=port)
    try:
        ok, msg = cam.safe_login()
        if not ok:
            raise RuntimeError(msg)
        cam.set_time(local_dt)
        actual_dt = cam.get_time()
    finally:
        try:
            cam.close()
        except Exception:
            pass
    if abs((actual_dt - local_dt).total_seconds()) > 120:
        raise RuntimeError("Rejestrator NETIP nie potwierdził zmiany czasu.")
    return enrich_device_time_info({"recorder_local_time": actual_dt.isoformat(), "dst_supported": False})


def read_nvr_device_time(ip: str, port: int, user: str, password: str,
                         include_ntp: bool = False) -> tuple[str, dict]:
    if is_hikvision_nvr(ip, user, password):
        hik = hikvision_read_recorder_time(ip, user, password)
        if hik is not None:
            return "Hikvision ISAPI", hik
    tdk = tdk_read_recorder_time(ip, port, user, password, include_ntp=include_ntp)
    if tdk is not None:
        return "Qualvision /tdkcgi", tdk
    hik = hikvision_read_recorder_time(ip, user, password)
    if hik is not None:
        return "Hikvision ISAPI", hik
    try:
        from tools.inspect_recorder_config import read_time
        return "natywny protokół rejestratora", enrich_device_time_info(read_time(ip, port, user, password))
    except Exception:
        return "XM NETIP", xm_read_recorder_time(ip, port, user, password)


def set_nvr_device_time(ip: str, port: int, user: str, password: str,
                        value: datetime, settings: dict | None = None) -> tuple[str, dict]:
    if is_hikvision_nvr(ip, user, password):
        hik = hikvision_set_recorder_time(ip, user, password, value, settings=settings)
        if hik is not None:
            return "Hikvision ISAPI", hik
    tdk = tdk_set_recorder_time(ip, port, user, password, value, settings=settings)
    if tdk is not None:
        return "Qualvision /tdkcgi", tdk
    hik = hikvision_set_recorder_time(ip, user, password, value, settings=settings)
    if hik is not None:
        return "Hikvision ISAPI", hik
    return "XM NETIP", xm_set_recorder_time(ip, port, user, password, value, settings=settings)


def device_time(device_type: Literal["nvr", "camera"], device_id: int) -> dict:
    conn = connect_db()
    try:
        table = "cameras" if device_type == "camera" else "dvrs"
        row = conn.execute(f"SELECT ip, port, user, password FROM {table} WHERE id = ?", (device_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono urządzenia.")
    ip, port, user, password = row
    try:
        if device_type == "camera":
            return {"source": "ONVIF", "time": onvif_read_device_time(ip, user, password)}
        protocol_source, info = read_nvr_device_time(ip, port, user, password, include_ntp=True)
        return {"source": protocol_source, "time": info}
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Nie udało się odczytać czasu urządzenia.") from exc


@app.get("/api/devices/{device_type}/{device_id}/time")
def get_device_time(device_type: Literal["nvr", "camera"], device_id: int):
    return device_time(device_type, device_id)


def parse_manual_date_and_clock(manual_date: str, manual_clock: str, manual_time: str = "") -> datetime:
    date_part = (manual_date or "").strip()
    clock_part = (manual_clock or "").strip()
    if date_part and clock_part:
        if len(clock_part.split(":")) == 2:
            clock_part += ":00"
        return datetime.fromisoformat(f"{date_part}T{clock_part}").replace(tzinfo=None, microsecond=0)
    if date_part and not clock_part:
        now_clock = datetime.now(app_timezone()).strftime("%H:%M:%S")
        return datetime.fromisoformat(f"{date_part}T{now_clock}").replace(tzinfo=None, microsecond=0)
    if clock_part and not date_part:
        if len(clock_part.split(":")) == 2:
            clock_part += ":00"
        today_date = datetime.now(app_timezone()).strftime("%Y-%m-%d")
        return datetime.fromisoformat(f"{today_date}T{clock_part}").replace(tzinfo=None, microsecond=0)
    raw = (manual_time or "").strip()
    if raw:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(app_timezone())
        return parsed.replace(tzinfo=None, microsecond=0)
    raise ValueError("Podaj ręcznie ustawianą datę i/lub godzinę.")


@app.post("/api/devices/{device_type}/{device_id}/time/sync")
def sync_device_time(device_type: Literal["nvr", "camera"], device_id: int,
                     payload: DeviceTimeSyncRequest | None = Body(default=None)):
    conn = connect_db()
    try:
        table = "cameras" if device_type == "camera" else "dvrs"
        row = conn.execute(f"SELECT ip, port, user, password FROM {table} WHERE id = ?", (device_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        label = "kamery" if device_type == "camera" else "rejestratora"
        raise HTTPException(status_code=404, detail=f"Nie znaleziono {label}.")
    ip, port, user, password = row

    saved_settings = load_time_sync_settings()
    req = payload or DeviceTimeSyncRequest()
    dst_enabled = saved_settings["dst_enabled"] if req.dst_enabled is None else bool(req.dst_enabled)
    tz_offset = (req.timezone_offset or "").strip()
    override_minutes = parse_gmt_offset_minutes(tz_offset)

    effective_settings: dict = {
        **saved_settings,
        "dst_enabled": dst_enabled,
        "timezone_offset": tz_offset,
    }

    try:
        if req.mode == "manual":
            wall_dt = parse_manual_date_and_clock(req.manual_date, req.manual_clock, req.manual_time)
            effective_settings["source"] = "manual"
            effective_settings["wall_datetime"] = wall_dt
            if override_minutes is not None and not (dst_enabled and override_minutes == 60):
                target_time = wall_dt.replace(tzinfo=timezone(timedelta(minutes=override_minutes))).astimezone(timezone.utc)
            else:
                target_time = wall_dt.replace(tzinfo=app_timezone()).astimezone(timezone.utc)
        elif req.mode == "ntp":
            server = req.ntp_server.strip() or saved_settings["ntp_server"]
            effective_settings["source"] = "ntp"
            effective_settings["ntp_server"] = server
            target_time = resolve_time_source(effective_settings)
        elif req.mode == "container":
            effective_settings["source"] = "container"
            target_time = datetime.now(timezone.utc)
        else:
            # mode == "auto": follow configured non-manual source, falling back to container clock
            if saved_settings["source"] == "ntp" and saved_settings["ntp_server"].strip():
                effective_settings["source"] = "ntp"
                target_time = resolve_time_source(effective_settings)
            else:
                effective_settings["source"] = "container"
                target_time = datetime.now(timezone.utc)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=502, detail="Nie udało się pobrać czasu z serwera NTP.") from exc

    if device_type == "camera":
        try:
            cam_tz = (posix_timezone_for_minutes(override_minutes, dst_enabled=dst_enabled)
                      if override_minutes is not None else None)
            info = onvif_set_device_time(
                ip, user, password, target_time, timezone_name=cam_tz, dst_enabled=dst_enabled
            )
            return {"status": "ok", "source": "ONVIF", "mode": effective_settings["source"], "time": info}
        except Exception as exc:
            raise HTTPException(status_code=502, detail="Kamera nie przyjęła ustawienia czasu ONVIF.") from exc
    try:
        protocol_source, info = set_nvr_device_time(
            ip, port, user, password, target_time, settings=effective_settings
        )
        return {"status": "ok", "source": protocol_source, "mode": effective_settings["source"], "time": info}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Rejestrator nie przyjął ustawienia czasu ({exc}).") from exc


def load_time_sync_settings() -> dict:
    conn = connect_db()
    try:
        row = conn.execute("""SELECT source, ntp_server, manual_time, interval_minutes,
                              target_keys, enabled, last_run_at, dst_enabled
                           FROM time_sync_settings WHERE id = 1""").fetchone()
    finally:
        conn.close()
    if not row:
        return {"source": "container", "ntp_server": "pool.ntp.org", "manual_time": "",
                "interval_minutes": 10, "target_keys": [], "enabled": True,
                "last_run_at": 0, "dst_enabled": True}
    try:
        targets = json.loads(row[4])
    except (TypeError, json.JSONDecodeError):
        targets = []
    return {"source": row[0], "ntp_server": row[1], "manual_time": row[2],
            "interval_minutes": row[3], "target_keys": targets if isinstance(targets, list) else [],
            "enabled": bool(row[5]), "last_run_at": row[6],
            "dst_enabled": True if row[7] is None else bool(row[7])}


def resolve_time_source(settings: dict) -> datetime:
    source = settings["source"]
    if source == "container":
        return datetime.now(timezone.utc)
    if source == "manual":
        value = settings["manual_time"].strip()
        if not value:
            raise ValueError("Podaj ręcznie ustawianą datę i godzinę.")
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            # The settings form expresses manual time in the operator's local time.
            parsed = parsed.replace(tzinfo=app_timezone())
        return parsed.astimezone(timezone.utc)
    if source == "ntp":
        server = settings["ntp_server"].strip()
        if not server:
            raise ValueError("Podaj adres serwera NTP.")
        packet = b"\x1b" + 47 * b"\0"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            client.sendto(packet, (server, 123))
            response, _ = client.recvfrom(48)
        if len(response) < 48:
            raise ValueError("Serwer NTP zwrócił niepełną odpowiedź.")
        seconds = struct.unpack("!Q", response[40:48])[0] / 2 ** 32 - 2208988800
        return datetime.fromtimestamp(seconds, timezone.utc)
    raise ValueError("Nieznane źródło czasu.")


def selected_time_sync_devices(target_keys: list[str]) -> list[tuple[str, int, str, str, int, str, str]]:
    conn = connect_db()
    try:
        devices = [("nvr", *row) for row in conn.execute("SELECT id, name, ip, port, user, password FROM dvrs").fetchall()]
        devices += [("camera", *row) for row in conn.execute("SELECT id, name, ip, port, user, password FROM cameras").fetchall()]
    finally:
        conn.close()
    requested = set(target_keys)
    return [device for device in devices if not requested or f"{device[0]}:{device[1]}" in requested]


def run_time_sync(settings: dict | None = None) -> dict:
    settings = settings or load_time_sync_settings()
    source_time = resolve_time_source(settings)
    resolved_at = time_module.monotonic()
    dst_enabled = bool(settings.get("dst_enabled", True))
    devices = selected_time_sync_devices(settings["target_keys"])
    results = []
    for index, (device_type, device_id, name, ip, port, user, password) in enumerate(devices):
        current_target_time = source_time + timedelta(seconds=time_module.monotonic() - resolved_at)
        if device_type != "camera":
            try:
                protocol_source, set_time = set_nvr_device_time(
                    ip, port, user, password, current_target_time, settings=settings
                )
                results.append({"key": f"{device_type}:{device_id}", "name": name, "ip": ip,
                                "status": "ok", "protocol": protocol_source, "time": set_time})
            except Exception as exc:
                logging.warning("Time sync failed for NVR %s (%s): %s", name, ip, exc)
                results.append({"key": f"{device_type}:{device_id}", "name": name, "ip": ip,
                                "status": "error", "detail": str(exc) or "Rejestrator nie przyjął ustawienia czasu."})
        else:
            try:
                set_time = onvif_set_device_time(
                    ip, user, password, current_target_time, dst_enabled=dst_enabled
                )
                results.append({"key": f"camera:{device_id}", "name": name, "ip": ip,
                                "status": "ok", "protocol": "ONVIF", "time": set_time})
            except Exception as exc:
                logging.warning("Time sync failed for camera %s (%s): %s", name, ip, exc)
                results.append({"key": f"camera:{device_id}", "name": name, "ip": ip,
                                "status": "error", "detail": "Kamera nie przyjęła ustawienia czasu ONVIF."})
        if index < len(devices) - 1:
            # Baseline one second, with ±1 second jitter, prevents simultaneous bursts.
            time_module.sleep(random.uniform(0, 2))
    now = time_module.time()
    conn = connect_db()
    try:
        conn.execute("UPDATE time_sync_settings SET last_run_at = ? WHERE id = 1", (now,))
        conn.commit()
    finally:
        conn.close()
    return {"source": settings["source"], "dst_enabled": dst_enabled,
            "time": source_time.isoformat(), "results": results}


async def time_sync_scheduler():
    while True:
        try:
            settings = load_time_sync_settings()
            due = time_module.time() - float(settings["last_run_at"]) >= max(1, settings["interval_minutes"]) * 60
            # Periodic background updates only run for live clock sources (container / NTP),
            # never repeatedly resetting devices to a static manual timestamp.
            if settings["enabled"] and settings["source"] != "manual" and due:
                await asyncio.to_thread(run_time_sync, settings)
        except asyncio.CancelledError:
            raise
        except Exception:
            logging.exception("Automatyczna synchronizacja czasu nie powiodła się")
        await asyncio.sleep(15)


@app.get("/api/time-sync/source-preview")
def preview_time_source(source: Literal["container", "ntp"] = "container", ntp_server: str = ""):
    settings = load_time_sync_settings()
    probe = {**settings, "source": source}
    if ntp_server.strip():
        probe["ntp_server"] = ntp_server.strip()
    try:
        utc_dt = resolve_time_source(probe)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=502, detail="Nie udało się pobrać czasu ze wskazanego serwera NTP.") from exc
    local_dt = utc_dt.astimezone(app_timezone()).replace(microsecond=0)
    return {
        "source": source,
        "ntp_server": probe["ntp_server"] if source == "ntp" else "",
        "utc_time": utc_dt.replace(microsecond=0).isoformat(),
        "local_time": local_dt.isoformat(),
        "date": local_dt.strftime("%Y-%m-%d"),
        "clock": local_dt.strftime("%H:%M:%S"),
        "timezone": tdk_timezone_label(local_dt).upper(),
        "dst_active_now": bool(local_dt.dst()),
    }


@app.get("/api/time-sync/devices")
def list_devices_time_status():
    devices = selected_time_sync_devices([])
    ref_utc = datetime.now(timezone.utc)
    ref_local = ref_utc.astimezone(app_timezone()).replace(microsecond=0)

    def probe_one(item: tuple[str, int, str, str, int, str, str]) -> dict:
        device_type, device_id, name, ip, port, user, password = item
        base = {"key": f"{device_type}:{device_id}", "type": device_type, "id": device_id,
                "name": name, "ip": ip, "port": port}
        try:
            if device_type == "camera":
                info = onvif_read_device_time(ip, user, password)
                return {**base, "status": "ok", "protocol": "ONVIF", "time": info}
            protocol_source, info = read_nvr_device_time(ip, port, user, password, include_ntp=True)
            return {**base, "status": "ok", "protocol": protocol_source, "time": info}
        except Exception as exc:
            return {**base, "status": "error", "detail": str(exc) or "Brak odpowiedzi zegara."}

    ordered: list[dict] = []
    if devices:
        with ThreadPoolExecutor(max_workers=min(8, len(devices))) as pool:
            ordered = list(pool.map(probe_one, devices))
    return {
        "reference": {
            "date": ref_local.strftime("%Y-%m-%d"),
            "clock": ref_local.strftime("%H:%M:%S"),
            "local_time": ref_local.isoformat(),
            "timezone": tdk_timezone_label(ref_local).upper(),
            "dst_active_now": bool(ref_local.dst()),
        },
        "devices": ordered,
    }


@app.get("/api/time-sync/settings")
def get_time_sync_settings():
    return load_time_sync_settings()


@app.put("/api/time-sync/settings")
def update_time_sync_settings(update: TimeSyncSettings):
    if not 1 <= update.interval_minutes <= 1440:
        raise HTTPException(status_code=422, detail="Interwał musi mieścić się w zakresie 1–1440 minut.")
    settings = update.model_dump()
    try:
        # Validate eagerly, so a bad manual date or NTP hostname is reported on save.
        if settings["source"] == "manual":
            resolve_time_source(settings)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    conn = connect_db()
    try:
        conn.execute("""UPDATE time_sync_settings
                        SET source = ?, ntp_server = ?, manual_time = ?, interval_minutes = ?,
                            target_keys = ?, enabled = ?, dst_enabled = ? WHERE id = 1""",
                     (settings["source"], settings["ntp_server"], settings["manual_time"],
                      settings["interval_minutes"], json.dumps(settings["target_keys"]),
                      int(settings["enabled"]), int(settings["dst_enabled"])))
        conn.commit()
    finally:
        conn.close()
    return load_time_sync_settings()


@app.post("/api/time-sync/run")
def run_time_sync_now():
    try:
        return run_time_sync()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=502, detail="Nie udało się pobrać czasu ze wskazanego serwera.") from exc


@app.put("/api/dvrs/{dvr_id}")
def update_dvr(dvr_id: int, update: NVRUpdate):
    conn = connect_db()
    try:
        current = conn.execute("SELECT password FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
        if not current:
            raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora.")
        nvr = NVR(name=update.name, ip=update.ip, port=update.port, user=update.user,
                  password=update.password or current[0])
        channels = fetch_nvr_channels(nvr)
        vendor = update.vendor or ("Hikvision" if (nvr.port != 34567 and is_hikvision_nvr(nvr.ip, nvr.user, nvr.password)) else None)
        conn.execute("UPDATE dvrs SET name = ?, ip = ?, port = ?, user = ?, password = ?, vendor = ? WHERE id = ?",
                     (nvr.name, nvr.ip, nvr.port, nvr.user, nvr.password, vendor, dvr_id))
        conn.execute("DELETE FROM channels WHERE dvr_id = ?", (dvr_id,))
        conn.executemany("INSERT INTO channels (dvr_id, channel_number, name) VALUES (?, ?, ?)",
                         [(dvr_id, channel["channel_number"], channel["name"]) for channel in channels])
        conn.commit()
    finally:
        conn.close()
    invalidate_nvr_channel_streams(dvr_id)
    Thread(target=get_nvr_channel_camera_config, args=(dvr_id, 1), daemon=True).start()
    return {"status": "success", "channels_count": len(channels)}


def sync_dvr_channel_names(dvr_id: int) -> dict:
    conn = connect_db()
    try:
        row = conn.execute("SELECT name, ip, port, user, password FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora.")
        name, ip, port, user, password = row
        nvr = NVR(name=name, ip=ip, port=port, user=user, password=password)
        channels = fetch_nvr_channels(nvr)
        for ch in channels:
            ch_num = ch["channel_number"]
            ch_name = ch["name"]
            existing = conn.execute("SELECT 1 FROM channels WHERE dvr_id = ? AND channel_number = ?",
                                    (dvr_id, ch_num)).fetchone()
            if existing:
                conn.execute("UPDATE channels SET name = ? WHERE dvr_id = ? AND channel_number = ?",
                             (ch_name, dvr_id, ch_num))
            else:
                conn.execute("INSERT INTO channels (dvr_id, channel_number, name) VALUES (?, ?, ?)",
                             (dvr_id, ch_num, ch_name))
        conn.commit()
    finally:
        conn.close()
    return {"status": "success", "dvr_id": dvr_id, "channels": channels}


@app.post("/api/dvrs/{dvr_id}/sync-names")
def endpoint_sync_dvr_names(dvr_id: int):
    return sync_dvr_channel_names(dvr_id)


@app.post("/api/dvrs/sync-names")
def endpoint_sync_all_dvr_names():
    conn = connect_db()
    try:
        dvr_ids = [r[0] for r in conn.execute("SELECT id FROM dvrs").fetchall()]
    finally:
        conn.close()
    results = {}
    for did in dvr_ids:
        try:
            results[str(did)] = sync_dvr_channel_names(did)
        except Exception as e:
            results[str(did)] = {"status": "error", "detail": str(e)}
    return {"status": "success", "results": results}


@app.delete("/api/dvrs/{dvr_id}")
def delete_dvr(dvr_id: int):
    conn = connect_db()
    try:
        exists = conn.execute("SELECT 1 FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora.")
        conn.execute("DELETE FROM device_category_items WHERE device_type = 'nvr' AND device_id = ?", (dvr_id,))
        conn.execute("DELETE FROM nvr_channel_credentials WHERE dvr_id = ?", (dvr_id,))
        conn.execute("DELETE FROM nvr_channel_cameras WHERE dvr_id = ?", (dvr_id,))
        conn.execute("DELETE FROM channels WHERE dvr_id = ?", (dvr_id,))
        conn.execute("DELETE FROM dvrs WHERE id = ?", (dvr_id,))
        conn.commit()
    finally:
        conn.close()
    invalidate_nvr_channel_streams(dvr_id)
    return {"status": "success", "deleted_id": dvr_id, "type": "nvr"}


def _load_dvr_row(dvr_id: int) -> tuple[str, str, int, str, str]:
    conn = connect_db()
    try:
        row = conn.execute("SELECT name, ip, port, user, password FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora.")
    return row


def _stored_channel_names(dvr_id: int) -> dict[int, str]:
    conn = connect_db()
    try:
        rows = conn.execute("SELECT channel_number, name FROM channels WHERE dvr_id = ?", (dvr_id,)).fetchall()
    finally:
        conn.close()
    return {int(ch): (name or "") for ch, name in rows}


def _persist_channel_name(dvr_id: int, channel_number: int, name: str) -> None:
    conn = connect_db()
    try:
        existing = conn.execute(
            "SELECT 1 FROM channels WHERE dvr_id = ? AND channel_number = ?",
            (dvr_id, channel_number),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE channels SET name = ? WHERE dvr_id = ? AND channel_number = ?",
                (name, dvr_id, channel_number),
            )
        else:
            conn.execute(
                "INSERT INTO channels (dvr_id, channel_number, name) VALUES (?, ?, ?)",
                (dvr_id, channel_number, name),
            )
        conn.commit()
    finally:
        conn.close()


def _save_channel_password_override(dvr_id: int, channel_number: int, password: str | None) -> None:
    conn = connect_db()
    try:
        if password is None:
            conn.execute(
                "DELETE FROM nvr_channel_credentials WHERE dvr_id = ? AND channel_number = ?",
                (dvr_id, channel_number),
            )
        elif password:
            conn.execute(
                """INSERT INTO nvr_channel_credentials (dvr_id, channel_number, password)
                   VALUES (?, ?, ?)
                   ON CONFLICT(dvr_id, channel_number) DO UPDATE SET password = excluded.password""",
                (dvr_id, channel_number, password),
            )
        conn.commit()
    finally:
        conn.close()


def tdk_encode_channel_password_tag(nvr_ip: str, nvr_user: str, nvr_password: str,
                                    new_cam_password: str) -> str:
    """Encode a newly supplied camera password for set.channelmanagement.config."""
    if not new_cam_password:
        return ""
    sec_root = tdk_send_command(nvr_ip, nvr_user, nvr_password, "g.secure.ability", timeout=6)
    if sec_root is not None and (sec_root.findtext(".//error") or "").strip() == "0":
        version_text = (sec_root.findtext(".//version") or "0").strip()
        salt = (sec_root.findtext(".//salt") or "").strip()
        try:
            sec_version = int(version_text)
        except ValueError:
            sec_version = 0
        if sec_version >= 1 and salt:
            key_hex = hashlib.sha256(f"{nvr_user}:{salt}:{nvr_password}".encode("utf-8")).hexdigest()
            encrypted = tdk_aes_encrypt_with_key(new_cam_password, key_hex)
            return f"<password>{html.escape(encrypted)}</password>"
    return f"<password>{html.escape(new_cam_password)}</password>"


def tdk_fetch_live_channel_names(ip: str, user: str, password: str) -> dict[int, str]:
    names: dict[int, str] = {}
    root = tdk_send_command(ip, user, password, "g.enc.chname", timeout=8)
    if root is not None and (root.findtext(".//error") or "").strip() == "0":
        for idx, ch_el in enumerate(root.findall(".//ch")):
            id_text = (ch_el.findtext("id") or "").strip()
            ch_num = int(id_text) if id_text.isdigit() else (idx + 1)
            names[ch_num] = (ch_el.findtext("name") or "").strip()
        if names:
            return names
    alt = tdk_send_command(ip, user, password, "get.encode.channelname", timeout=8)
    if alt is not None and (alt.findtext(".//error") or "").strip() == "0":
        for idx, ch_el in enumerate(alt.findall(".//channel")):
            id_text = (ch_el.findtext("id") or "").strip()
            ch_num = int(id_text) if id_text.isdigit() else (idx + 1)
            names[ch_num] = (ch_el.findtext("name") or "").strip()
    return names


def tdk_read_channel_osd(ip: str, user: str, password: str,
                         channel_number: int) -> tuple[ET.Element | None, dict]:
    root = tdk_send_command(ip, user, password, "get.encode.osd", f"<channel>{channel_number}</channel>", timeout=10)
    ch_el = None
    if root is not None and (root.findtext(".//error") or "").strip() == "0":
        ch_el = next(
            (c for c in root.findall(".//channel") if (c.findtext("id") or "").strip() == str(channel_number)),
            None,
        )
    if ch_el is None:
        all_root = tdk_send_command(ip, user, password, "get.encode.osd", "", timeout=12)
        if all_root is not None and (all_root.findtext(".//error") or "").strip() == "0":
            ch_el = next(
                (c for c in all_root.findall(".//channel") if (c.findtext("id") or "").strip() == str(channel_number)),
                None,
            )
    if ch_el is None:
        return None, {"osd_supported": False, "osd_show_time": None, "osd_show_name": None}
    time_en = (ch_el.findtext(".//timeosd/enable") or "").strip().lower() == "true"
    name_en = (ch_el.findtext(".//channelosd/enable") or "").strip().lower() == "true"
    return ch_el, {
        "osd_supported": True,
        "osd_show_time": time_en,
        "osd_show_name": name_en,
    }


def _tdk_pos_xml(osd_section: ET.Element | None) -> str:
    if osd_section is None:
        return ""
    if (osd_section.findtext("preview") or "").strip().lower() != "true":
        return ""
    pos = osd_section.find("pos")
    if pos is None:
        return ""
    left = (pos.findtext("left/value") or "0").strip()
    top = (pos.findtext("top/value") or "0").strip()
    right = (pos.findtext("right/value") or "0").strip()
    bottom = (pos.findtext("bottom/value") or "0").strip()
    return (
        f"<pos><left><value>{html.escape(left)}</value></left>"
        f"<top><value>{html.escape(top)}</value></top>"
        f"<right><value>{html.escape(right)}</value></right>"
        f"<bottom><value>{html.escape(bottom)}</value></bottom></pos>"
    )


def tdk_write_channel_osd(ip: str, user: str, password: str, channel_number: int,
                          show_time: bool | None, show_name: bool | None) -> dict:
    ch_el, current = tdk_read_channel_osd(ip, user, password, channel_number)
    if ch_el is None or not current["osd_supported"]:
        raise RuntimeError("Rejestrator nie udostępnił konfiguracji OSD dla wybranego kanału.")
    target_time = current["osd_show_time"] if show_time is None else bool(show_time)
    target_name = current["osd_show_name"] if show_name is None else bool(show_name)

    time_sec = ch_el.find(".//timeosd")
    chan_sec = ch_el.find(".//channelosd")
    time_size = (time_sec.findtext("size") or "").strip() if time_sec is not None else ""
    chan_size = (chan_sec.findtext("size") or "").strip() if chan_sec is not None else ""

    parts = [f"<channel><id>{channel_number}</id><osd>"]
    parts.append("<timeosd>")
    parts.append(_tdk_pos_xml(time_sec))
    parts.append(f"<enable>{'true' if target_time else 'false'}</enable>")
    if time_size:
        parts.append(f"<size>{html.escape(time_size)}</size>")
    parts.append("</timeosd>")

    parts.append("<channelosd>")
    parts.append(_tdk_pos_xml(chan_sec))
    parts.append(f"<enable>{'true' if target_name else 'false'}</enable>")
    if chan_size:
        parts.append(f"<size>{html.escape(chan_size)}</size>")
    parts.append("</channelosd>")

    model_sec = ch_el.find(".//modelosd")
    if model_sec is not None:
        m_en = (model_sec.findtext("enable") or "false").strip().lower()
        m_left = (model_sec.findtext("pos/left/value") or "0").strip()
        m_top = (model_sec.findtext("pos/top/value") or "0").strip()
        m_right = (model_sec.findtext("pos/right/value") or "0").strip()
        m_bottom = (model_sec.findtext("pos/bottom/value") or "0").strip()
        parts.append(
            f"<modelosd><pos><left><value>{html.escape(m_left)}</value></left>"
            f"<top><value>{html.escape(m_top)}</value></top>"
            f"<right><value>{html.escape(m_right)}</value></right>"
            f"<bottom><value>{html.escape(m_bottom)}</value></bottom></pos>"
            f"<enable>{html.escape(m_en)}</enable></modelosd>"
        )

    overlay_sec = ch_el.find(".//osdoverlay")
    if overlay_sec is not None:
        parts.append(ET.tostring(overlay_sec, encoding="unicode"))

    parts.append("</osd></channel>")
    payload = "".join(parts)
    resp = tdk_send_command(ip, user, password, "set.encode.osd", payload, timeout=10)
    if resp is None or (resp.findtext(".//error") or "").strip() != "0":
        err = resp.findtext(".//error") if resp is not None else "brak odpowiedzi"
        raise RuntimeError(f"Rejestrator odrzucił zapis ustawień OSD (kod={err}).")
    _, updated = tdk_read_channel_osd(ip, user, password, channel_number)
    return updated


def hikvision_read_channel_osd(ip: str, user: str, password: str, channel_number: int) -> dict:
    payload = hikvision_isapi_get(
        ip, user, password, f"/ISAPI/System/Video/inputs/channels/{channel_number}/overlays", timeout=6
    )
    if not payload:
        return {"osd_supported": False, "osd_show_time": None, "osd_show_name": None}
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return {"osd_supported": False, "osd_show_time": None, "osd_show_name": None}
    dt_node = next((el for el in root.iter() if xml_local_name(el) == "DateTimeOverlay"), None)
    ch_node = next((el for el in root.iter() if xml_local_name(el) == "channelNameOverlay"), None)
    if dt_node is None and ch_node is None:
        return {"osd_supported": False, "osd_show_time": None, "osd_show_name": None}
    show_time = xml_descendant_text(dt_node, "enabled").lower() == "true" if dt_node is not None else None
    show_name = xml_descendant_text(ch_node, "enabled").lower() == "true" if ch_node is not None else None
    return {"osd_supported": True, "osd_show_time": show_time, "osd_show_name": show_name}


def hikvision_write_channel_osd(ip: str, user: str, password: str, channel_number: int,
                                show_time: bool | None, show_name: bool | None) -> dict:
    path = f"/ISAPI/System/Video/inputs/channels/{channel_number}/overlays"
    payload = hikvision_isapi_get(ip, user, password, path, timeout=6)
    if not payload:
        raise RuntimeError("Rejestrator Hikvision nie udostępnił konfiguracji OSD kanału.")
    root = ET.fromstring(payload)
    for el in root.iter():
        local = xml_local_name(el)
        if local == "DateTimeOverlay" and show_time is not None:
            for child in el:
                if xml_local_name(child) == "enabled":
                    child.text = "true" if show_time else "false"
        elif local == "channelNameOverlay" and show_name is not None:
            for child in el:
                if xml_local_name(child) == "enabled":
                    child.text = "true" if show_name else "false"
    updated_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    resp = hikvision_isapi_post(ip, user, password, path, updated_bytes, timeout=8, method="PUT")
    if not resp:
        raise RuntimeError("Rejestrator Hikvision odrzucił zapis ustawień OSD.")
    return hikvision_read_channel_osd(ip, user, password, channel_number)


def list_nvr_managed_channels(dvr_id: int) -> dict:
    dvr_name, nvr_ip, nvr_port, nvr_user, nvr_password = _load_dvr_row(dvr_id)
    stored_names = _stored_channel_names(dvr_id)

    if is_hikvision_nvr(nvr_ip, nvr_user, nvr_password):
        raw = hikvision_isapi_get(nvr_ip, nvr_user, nvr_password, "/ISAPI/ContentMgmt/InputProxy/channels", timeout=8)
        status_raw = hikvision_isapi_get(
            nvr_ip, nvr_user, nvr_password, "/ISAPI/ContentMgmt/InputProxy/channels/status", timeout=6
        )
        online_by_id: dict[int, bool] = {}
        if status_raw:
            try:
                st_root = ET.fromstring(status_raw)
                for item in st_root.iter():
                    if xml_local_name(item) == "InputProxyChannelStatus":
                        cid = xml_descendant_text(item, "id")
                        if cid.isdigit():
                            online_by_id[int(cid)] = xml_descendant_text(item, "online").lower() == "true"
            except ET.ParseError:
                pass
        channels: list[dict] = []
        if raw:
            root = ET.fromstring(raw)
            for item in root.iter():
                if xml_local_name(item) != "InputProxyChannel":
                    continue
                cid = xml_descendant_text(item, "id")
                if not cid.isdigit():
                    continue
                ch_num = int(cid)
                desc = next((c for c in item.iter() if xml_local_name(c) == "sourceInputPortDescriptor"), None)
                cam_ip = xml_descendant_text(desc, "ipAddress") if desc is not None else ""
                port_txt = xml_descendant_text(desc, "managePortNo") if desc is not None else "8000"
                cam_user = xml_descendant_text(desc, "userName") if desc is not None else "admin"
                proto = xml_descendant_text(desc, "proxyProtocol") if desc is not None else "HIKVISION"
                ch_name = xml_descendant_text(item, "name") or stored_names.get(ch_num) or f"Kanał {ch_num}"
                is_online = online_by_id.get(ch_num, bool(cam_ip))
                channels.append({
                    "channel_number": ch_num,
                    "name": ch_name,
                    "ip": cam_ip,
                    "port": int(port_txt) if port_txt.isdigit() else 8000,
                    "user": cam_user,
                    "protocol": proto,
                    "enabled": bool(cam_ip),
                    "connected": is_online,
                    "connection_state": "connected" if is_online else ("noconfig" if not cam_ip else "disconnected"),
                    "timesync": True,
                    "model": "",
                    "main_resolution": "",
                    "sub_resolution": "",
                    "has_password": bool(cam_ip),
                })
        return {
            "dvr_id": dvr_id,
            "dvr_name": dvr_name,
            "dvr_ip": nvr_ip,
            "protocol_family": "hikvision",
            "supported_protocols": ["HIKVISION", "ONVIF", "RTSP"],
            "total_channels": len(channels),
            "channels": sorted(channels, key=lambda c: c["channel_number"]),
        }

    cfg_root = tdk_send_command(nvr_ip, nvr_user, nvr_password, "get.channelmanagement.config", timeout=15)
    if cfg_root is not None and (cfg_root.findtext(".//error") or "").strip() == "0":
        live_names = tdk_fetch_live_channel_names(nvr_ip, nvr_user, nvr_password)
        status_map = fetch_tdkcgi_channel_status(
            NVR(name=dvr_name, ip=nvr_ip, port=nvr_port, user=nvr_user, password=nvr_password)
        ) or {}
        protocols_seen: list[str] = []
        channels = []
        for idx, ch_elem in enumerate(cfg_root.findall(".//channel")):
            id_str = (ch_elem.findtext("id") or "").strip()
            ch_num = int(id_str) if id_str.isdigit() else (idx + 1)
            cfg = ch_elem.find("config")
            if cfg is None:
                continue
            cam_ip = (cfg.findtext("ipaddress") or "").strip()
            if cam_ip in ("0.0.0.0", "127.0.0.1"):
                cam_ip = ""
            port_str = (cfg.findtext("port") or "34567").strip()
            cam_port = int(port_str) if port_str.isdigit() else 34567
            cam_user = (cfg.findtext("username") or "").strip()
            proto = (cfg.findtext("protocol") or "QUVII").strip()
            if proto and proto not in protocols_seen:
                protocols_seen.append(proto)
            conn_state = (cfg.findtext("connection") or "").strip().lower()
            is_connected = status_map.get(ch_num, conn_state == "connected")
            if is_connected:
                conn_state = "connected"
            elif not cam_ip and not conn_state:
                conn_state = "noconfig"
            enabled_val = (cfg.findtext("enabled") or "").strip().lower() in ("true", "1")
            ts_val = (cfg.findtext("timesync") or "1").strip() in ("1", "true")
            cfg_name = (cfg.findtext("channelname") or "").strip()
            ch_name = live_names.get(ch_num) or cfg_name or stored_names.get(ch_num) or f"Kanał {ch_num}"
            raw_pw = cfg.findtext("password") or ""
            main_res = (cfg.findtext("main") or "").split(":")[-1]
            sub_res = (cfg.findtext("sub") or "").split(":")[-1]
            channels.append({
                "channel_number": ch_num,
                "name": ch_name,
                "ip": cam_ip,
                "port": cam_port,
                "user": cam_user,
                "protocol": proto,
                "enabled": enabled_val,
                "connected": bool(is_connected),
                "connection_state": conn_state or ("connected" if is_connected else "noconfig"),
                "timesync": ts_val,
                "model": (cfg.findtext("DeviceModel") or "").strip(),
                "main_resolution": "" if main_res in ("0x0", "-1") else main_res,
                "sub_resolution": "" if sub_res in ("0x0", "-1") else sub_res,
                "has_password": bool(raw_pw),
            })
        for default_proto in ("QUVII", "Kenik", "onvif", "rtsp"):
            if all(p.lower() != default_proto.lower() for p in protocols_seen):
                protocols_seen.append(default_proto)
        return {
            "dvr_id": dvr_id,
            "dvr_name": dvr_name,
            "dvr_ip": nvr_ip,
            "protocol_family": "tdk",
            "supported_protocols": protocols_seen,
            "total_channels": len(channels),
            "channels": sorted(channels, key=lambda c: c["channel_number"]),
        }

    # Fallback when recorder is temporarily offline or uses XM NETIP without channelmanagement
    fallback_channels = [
        {
            "channel_number": ch_num,
            "name": ch_name or f"Kanał {ch_num}",
            "ip": "",
            "port": nvr_port,
            "user": "admin",
            "protocol": "QUVII",
            "enabled": False,
            "connected": False,
            "connection_state": "offline",
            "timesync": True,
            "model": "",
            "main_resolution": "",
            "sub_resolution": "",
            "has_password": False,
        }
        for ch_num, ch_name in sorted(stored_names.items())
    ]
    return {
        "dvr_id": dvr_id,
        "dvr_name": dvr_name,
        "dvr_ip": nvr_ip,
        "recorder_online": False,
        "protocol_family": "offline",
        "supported_protocols": ["QUVII", "Kenik", "onvif", "rtsp"],
        "total_channels": len(fallback_channels),
        "channels": fallback_channels,
    }


@app.get("/api/dvrs/{dvr_id}/channels/manage")
def endpoint_list_nvr_managed_channels(dvr_id: int):
    return list_nvr_managed_channels(dvr_id)


@app.get("/api/dvrs/{dvr_id}/channels/{channel_number}/detail")
def endpoint_get_nvr_channel_detail(dvr_id: int, channel_number: int):
    inventory = list_nvr_managed_channels(dvr_id)
    channel = next((c for c in inventory["channels"] if c["channel_number"] == channel_number), None)
    if channel is None:
        raise HTTPException(status_code=404, detail="Nie znaleziono wskazanego kanału w rejestratorze.")
    _, nvr_ip, _, nvr_user, nvr_password = _load_dvr_row(dvr_id)
    family = inventory["protocol_family"]
    if family == "tdk":
        _, osd = tdk_read_channel_osd(nvr_ip, nvr_user, nvr_password, channel_number)
    elif family == "hikvision":
        osd = hikvision_read_channel_osd(nvr_ip, nvr_user, nvr_password, channel_number)
    else:
        osd = {"osd_supported": False, "osd_show_time": None, "osd_show_name": None}
    return {
        "dvr_id": dvr_id,
        "protocol_family": family,
        "supported_protocols": inventory["supported_protocols"],
        "channel": {**channel, **osd},
    }


@app.put("/api/dvrs/{dvr_id}/channels/{channel_number}")
def endpoint_update_nvr_channel(dvr_id: int, channel_number: int, update: ChannelConfigUpdate):
    if channel_number < 1:
        raise HTTPException(status_code=422, detail="Numer kanału musi być dodatni.")
    clean_ip = update.ip.strip()
    if clean_ip:
        if not (1 <= update.port <= 65535):
            raise HTTPException(status_code=422, detail="Port kamery musi mieścić się w zakresie 1–65535.")
        if any(ch in clean_ip for ch in ("<", ">", " ", '"', "'")):
            raise HTTPException(status_code=422, detail="Nieprawidłowy adres IP kamery.")
    clean_name = update.name.strip() or f"Kanał {channel_number}"
    clean_user = update.user.strip() or "admin"

    _, nvr_ip, _, nvr_user, nvr_password = _load_dvr_row(dvr_id)

    if is_hikvision_nvr(nvr_ip, nvr_user, nvr_password):
        if clean_ip:
            ch_path = f"/ISAPI/ContentMgmt/InputProxy/channels/{channel_number}"
            existing_raw = hikvision_isapi_get(nvr_ip, nvr_user, nvr_password, ch_path, timeout=6)
            if existing_raw:
                root = ET.fromstring(existing_raw)
                for el in root.iter():
                    local = xml_local_name(el)
                    if local == "name":
                        el.text = clean_name
                    elif local == "ipAddress":
                        el.text = clean_ip
                    elif local == "managePortNo":
                        el.text = str(update.port)
                    elif local == "userName":
                        el.text = clean_user
                    elif local == "proxyProtocol" and update.protocol.strip():
                        el.text = update.protocol.strip()
                if update.password:
                    desc = next((c for c in root.iter() if xml_local_name(c) == "sourceInputPortDescriptor"), None)
                    if desc is not None:
                        pw_el = next((c for c in desc if xml_local_name(c) == "adminPassword"), None)
                        if pw_el is None:
                            pw_el = ET.SubElement(desc, "adminPassword")
                        pw_el.text = update.password
                resp = hikvision_isapi_post(
                    nvr_ip, nvr_user, nvr_password, ch_path,
                    ET.tostring(root, encoding="utf-8", xml_declaration=True),
                    timeout=10, method="PUT",
                )
                if not resp:
                    raise HTTPException(status_code=502, detail="Rejestrator Hikvision odrzucił zapis konfiguracji kanału.")
        _persist_channel_name(dvr_id, channel_number, clean_name)
        if update.password:
            _save_channel_password_override(dvr_id, channel_number, update.password)
        if update.osd_show_time is not None or update.osd_show_name is not None:
            try:
                hikvision_write_channel_osd(
                    nvr_ip, nvr_user, nvr_password, channel_number,
                    update.osd_show_time, update.osd_show_name,
                )
            except Exception as exc:
                raise HTTPException(status_code=502, detail=str(exc)) from exc
        invalidate_nvr_channel_streams(dvr_id, channel_number)
        return endpoint_get_nvr_channel_detail(dvr_id, channel_number)

    cfg_root = tdk_send_command(nvr_ip, nvr_user, nvr_password, "get.channelmanagement.config", timeout=15)
    if cfg_root is None or (cfg_root.findtext(".//error") or "").strip() != "0":
        raise HTTPException(status_code=502, detail="Rejestrator nie udostępnił tabeli konfiguracji kanałów.")
    ch_elem = next(
        (c for c in cfg_root.findall(".//channel") if (c.findtext("id") or "").strip() == str(channel_number)),
        None,
    )
    if ch_elem is None or ch_elem.find("config") is None:
        raise HTTPException(status_code=404, detail="Nie znaleziono wskazanego kanału w rejestratorze.")
    cfg = ch_elem.find("config")

    cur_ip = (cfg.findtext("ipaddress") or "").strip()
    if cur_ip in ("0.0.0.0", "127.0.0.1"):
        cur_ip = ""
    cur_port_str = (cfg.findtext("port") or "34567").strip()
    cur_port = int(cur_port_str) if cur_port_str.isdigit() else 34567
    cur_user = (cfg.findtext("username") or "").strip()
    cur_proto = (cfg.findtext("protocol") or "QUVII").strip()
    cur_ts = (cfg.findtext("timesync") or "1").strip() in ("1", "true")

    target_proto = update.protocol.strip() or cur_proto or "QUVII"
    connection_changed = (
        clean_ip != cur_ip
        or (bool(clean_ip) and (
            update.port != cur_port
            or clean_user != cur_user
            or target_proto.lower() != cur_proto.lower()
            or bool(update.timesync) != cur_ts
            or bool(update.password)
        ))
    )

    if connection_changed:
        if not clean_ip:
            del_resp = tdk_send_command(
                nvr_ip, nvr_user, nvr_password,
                "set.channelmanagement.delete", f"<channel>{channel_number}</channel>", timeout=10,
            )
            if del_resp is None or (del_resp.findtext(".//error") or "").strip() != "0":
                raise HTTPException(status_code=502, detail="Rejestrator odrzucił usunięcie kamery z kanału.")
            _save_channel_password_override(dvr_id, channel_number, None)
        else:
            conn_val = (cfg.findtext("connection") or "disconnected").strip()
            main_val = (cfg.findtext("main") or "-1:0x0").strip()
            sub_val = (cfg.findtext("sub") or "-1:0x0").strip()
            type_val = (cfg.findtext("type") or "manual").strip() or "manual"
            mainparam = cfg.findtext("mainparam") or ""
            subparam = cfg.findtext("subparam") or ""
            remoteid = (cfg.findtext("remoteid") or "1").strip() or "1"
            ts_str = "1" if update.timesync else "0"
            pw_tag = tdk_encode_channel_password_tag(nvr_ip, nvr_user, nvr_password, update.password)
            ch_payload = (
                f"<channel><id>{channel_number}</id><config>"
                f"<connection>{html.escape(conn_val)}</connection>"
                f"<main>{html.escape(main_val)}</main>"
                f"<sub>{html.escape(sub_val)}</sub>"
                f"<enabled>true</enabled>"
                f"<type>{html.escape(type_val)}</type>"
                f"<ipaddress>{html.escape(clean_ip)}</ipaddress>"
                f"<port>{update.port}</port>"
                f"<username>{html.escape(clean_user)}</username>"
                f"{pw_tag}"
                f"<protocol>{html.escape(target_proto)}</protocol>"
                f"<timesync>{ts_str}</timesync>"
                f"<mainparam>{html.escape(mainparam)}</mainparam>"
                f"<subparam>{html.escape(subparam)}</subparam>"
                f"<remoteid>{html.escape(remoteid)}</remoteid>"
                f"</config></channel>"
            )
            set_resp = tdk_send_command(
                nvr_ip, nvr_user, nvr_password, "set.channelmanagement.config", ch_payload, timeout=12
            )
            if set_resp is None or (set_resp.findtext(".//error") or "").strip() != "0":
                err_code = set_resp.findtext(".//error") if set_resp is not None else "brak odpowiedzi"
                raise HTTPException(
                    status_code=502,
                    detail=f"Rejestrator odrzucił zapis parametrów kamery na kanale (kod={err_code}).",
                )
            if update.password:
                _save_channel_password_override(dvr_id, channel_number, update.password)

    name_payload = f"<channel><id>{channel_number}</id><name>{html.escape(clean_name)}</name></channel>"
    name_resp = tdk_send_command(nvr_ip, nvr_user, nvr_password, "set.encode.channelname", name_payload, timeout=10)
    if name_resp is None or (name_resp.findtext(".//error") or "").strip() != "0":
        raise HTTPException(status_code=502, detail="Rejestrator odrzucił zmianę nazwy kamery.")
    _persist_channel_name(dvr_id, channel_number, clean_name)

    if update.osd_show_time is not None or update.osd_show_name is not None:
        try:
            tdk_write_channel_osd(
                nvr_ip, nvr_user, nvr_password, channel_number,
                update.osd_show_time, update.osd_show_name,
            )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    invalidate_nvr_channel_streams(dvr_id, channel_number)
    return endpoint_get_nvr_channel_detail(dvr_id, channel_number)


@app.get("/api/dvrs/{dvr_id}/channels/{channel_number}/thumbnail")
def endpoint_nvr_channel_thumbnail(dvr_id: int, channel_number: int):
    if channel_number < 1:
        raise HTTPException(status_code=422, detail="Numer kanału musi być dodatni.")
    stream_name = ensure_go2rtc_stream(dvr_id, channel_number, stream=2)
    frame_url = f"{GO2RTC_API}/api/frame.jpeg?src={urllib.parse.quote(stream_name)}"
    try:
        with urllib.request.urlopen(frame_url, timeout=8) as resp:
            jpeg = resp.read()
        if jpeg.startswith(b"\xff\xd8"):
            return Response(content=jpeg, media_type="image/jpeg", headers={"Cache-Control": "no-store"})
    except Exception:
        pass

    ffmpeg = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")
    if ffmpeg:
        rtsp_url = f"{GO2RTC_RTSP}/{stream_name}"
        try:
            proc = subprocess.run(
                [ffmpeg, "-v", "error", "-rtsp_transport", "tcp", "-timeout", "5000000",
                 "-i", rtsp_url, "-frames:v", "1", "-vf", "scale='min(640,iw)':-2",
                 "-f", "image2", "-vcodec", "mjpeg", "pipe:1"],
                capture_output=True, timeout=10, check=False,
            )
            if proc.returncode == 0 and proc.stdout.startswith(b"\xff\xd8"):
                return Response(content=proc.stdout, media_type="image/jpeg", headers={"Cache-Control": "no-store"})
        except Exception:
            pass
    raise HTTPException(status_code=502, detail="Brak obrazu ze strumienia pomocniczego kamery.")


def _resolve_channel_camera_endpoint(dvr_id: int, channel_number: int,
                                     explicit_password: str = "") -> tuple[dict, list[str]]:
    _, nvr_ip, nvr_port, nvr_user, nvr_password = _load_dvr_row(dvr_id)
    candidates: list[str] = []
    if explicit_password:
        candidates.append(explicit_password)

    try:
        with connect_db() as conn:
            override = conn.execute(
                "SELECT password FROM nvr_channel_credentials WHERE dvr_id = ? AND channel_number = ?",
                (dvr_id, channel_number),
            ).fetchone()
            if override and override[0] and override[0] not in candidates:
                candidates.append(override[0])
    except sqlite3.Error:
        pass

    cam_ip = ""
    cam_port = 34567
    cam_user = "admin"
    cam_proto = ""
    timesync_enabled = True

    if is_hikvision_nvr(nvr_ip, nvr_user, nvr_password):
        inv = list_nvr_managed_channels(dvr_id)
        ch = next((c for c in inv["channels"] if c["channel_number"] == channel_number), None)
        if ch:
            cam_ip = ch["ip"]
            cam_port = ch["port"]
            cam_user = ch["user"] or "admin"
            cam_proto = ch["protocol"]
            timesync_enabled = ch["timesync"]
    else:
        cfg_root = tdk_send_command(nvr_ip, nvr_user, nvr_password, "get.channelmanagement.config", timeout=12)
        if cfg_root is not None and (cfg_root.findtext(".//error") or "").strip() == "0":
            ch_el = next(
                (c for c in cfg_root.findall(".//channel") if (c.findtext("id") or "").strip() == str(channel_number)),
                None,
            )
            if ch_el is not None and ch_el.find("config") is not None:
                cfg = ch_el.find("config")
                cam_ip = (cfg.findtext("ipaddress") or "").strip()
                if cam_ip in ("0.0.0.0", "127.0.0.1"):
                    cam_ip = ""
                p_str = (cfg.findtext("port") or "34567").strip()
                cam_port = int(p_str) if p_str.isdigit() else 34567
                cam_user = (cfg.findtext("username") or "admin").strip() or "admin"
                cam_proto = (cfg.findtext("protocol") or "").strip()
                timesync_enabled = (cfg.findtext("timesync") or "1").strip() in ("1", "true")
                raw_pw = cfg.findtext("password") or ""
                if raw_pw and set(raw_pw) != {"*"} and raw_pw not in candidates:
                    candidates.append(raw_pw)

    if cam_ip:
        try:
            with connect_db() as conn:
                standalone = conn.execute("SELECT password FROM cameras WHERE ip = ?", (cam_ip,)).fetchone()
            if standalone and standalone[0] and standalone[0] not in candidates:
                candidates.append(standalone[0])
        except sqlite3.Error:
            pass

    if nvr_password and nvr_password not in candidates:
        candidates.append(nvr_password)
    if "" not in candidates:
        candidates.append("")

    meta = {
        "nvr_ip": nvr_ip,
        "nvr_port": nvr_port,
        "nvr_user": nvr_user,
        "nvr_password": nvr_password,
        "cam_ip": cam_ip,
        "cam_port": cam_port,
        "cam_user": cam_user,
        "cam_protocol": cam_proto,
        "timesync": timesync_enabled,
    }
    return meta, candidates


def probe_channel_camera_clock(cam_ip: str, cam_port: int, cam_user: str,
                               candidates: list[str]) -> tuple[str, dict, str]:
    from tools.inspect_recorder_config import read_time as read_native_0x31
    for pw in candidates:
        try:
            tdk = tdk_read_recorder_time(cam_ip, cam_port, cam_user, pw)
            if tdk is not None:
                return "Qualvision /tdkcgi", tdk, pw
        except Exception:
            pass
        try:
            onvif = onvif_read_device_time(cam_ip, cam_user, pw)
            if onvif:
                return "ONVIF", onvif, pw
        except Exception:
            pass
        try:
            hik = hikvision_read_recorder_time(cam_ip, cam_user, pw)
            if hik is not None:
                return "Hikvision ISAPI", hik, pw
        except Exception:
            pass
        for probe_port in ({cam_port, 34567} if cam_port else {34567}):
            try:
                native = read_native_0x31(cam_ip, probe_port, cam_user, pw)
                if native:
                    return "QUVII (0x31)", enrich_device_time_info(native), pw
            except Exception:
                pass
    raise RuntimeError("Nie udało się odczytać zegara bezpośrednio z kamery (sprawdź połączenie lub hasło kamery).")


def compare_channel_camera_and_nvr_time(dvr_id: int, channel_number: int,
                                        explicit_password: str = "") -> dict:
    meta, candidates = _resolve_channel_camera_endpoint(dvr_id, channel_number, explicit_password)
    try:
        nvr_proto, nvr_info = read_nvr_device_time(
            meta["nvr_ip"], meta["nvr_port"], meta["nvr_user"], meta["nvr_password"]
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail="Brak połączenia z rejestratorem podczas odczytu czasu.",
        ) from exc
    if not meta["cam_ip"]:
        return {
            "configured": False,
            "nvr_protocol": nvr_proto,
            "nvr_time": nvr_info,
            "camera_time": None,
            "delta_seconds": None,
            "mismatch": False,
            "detail": "Kanał nie ma przypisanego adresu IP kamery.",
        }
    try:
        cam_proto, cam_info, _ = probe_channel_camera_clock(
            meta["cam_ip"], meta["cam_port"], meta["cam_user"], candidates
        )
    except Exception as exc:
        return {
            "configured": True,
            "cam_ip": meta["cam_ip"],
            "nvr_protocol": nvr_proto,
            "nvr_time": nvr_info,
            "camera_time": None,
            "camera_error": str(exc),
            "delta_seconds": None,
            "mismatch": False,
        }
    nvr_dt = datetime.fromisoformat(nvr_info["device_local_time"])
    cam_dt = datetime.fromisoformat(cam_info["device_local_time"])
    delta = round((cam_dt - nvr_dt).total_seconds())
    return {
        "configured": True,
        "cam_ip": meta["cam_ip"],
        "timesync": meta["timesync"],
        "nvr_protocol": nvr_proto,
        "nvr_time": nvr_info,
        "camera_protocol": cam_proto,
        "camera_time": cam_info,
        "delta_seconds": delta,
        "mismatch": abs(delta) > 5,
    }


@app.get("/api/dvrs/{dvr_id}/channels/{channel_number}/time")
def endpoint_get_nvr_channel_camera_time(dvr_id: int, channel_number: int):
    return compare_channel_camera_and_nvr_time(dvr_id, channel_number)


@app.post("/api/dvrs/{dvr_id}/channels/{channel_number}/time/sync")
def endpoint_sync_nvr_channel_camera_time(
    dvr_id: int,
    channel_number: int,
    payload: ChannelCameraTimeSyncRequest | None = Body(default=None),
):
    explicit_pw = (payload.password if payload else "") or ""
    meta, candidates = _resolve_channel_camera_endpoint(dvr_id, channel_number, explicit_pw)
    if not meta["cam_ip"]:
        raise HTTPException(status_code=422, detail="Kanał nie ma przypisanego adresu IP kamery.")

    try:
        _, nvr_info = read_nvr_device_time(
            meta["nvr_ip"], meta["nvr_port"], meta["nvr_user"], meta["nvr_password"]
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail="Brak połączenia z rejestratorem podczas odczytu czasu.",
        ) from exc
    nvr_wall_dt = datetime.fromisoformat(nvr_info["device_local_time"])
    nvr_dst = bool(nvr_info.get("dst_enabled", True))
    nvr_tz_raw = nvr_info.get("timezone") or ""
    nvr_tz_min = parse_gmt_offset_minutes(nvr_tz_raw)
    if nvr_tz_min is not None and not (nvr_dst and nvr_tz_min == 60):
        target_utc = nvr_wall_dt.replace(tzinfo=timezone(timedelta(minutes=nvr_tz_min))).astimezone(timezone.utc)
    else:
        target_utc = nvr_wall_dt.replace(tzinfo=app_timezone()).astimezone(timezone.utc)

    sync_settings = {
        "source": "manual",
        "dst_enabled": nvr_dst,
        "timezone_offset": nvr_tz_raw if nvr_tz_min is not None else "",
        "wall_datetime": nvr_wall_dt,
    }

    applied = False
    last_err = ""
    for pw in candidates:
        try:
            res = tdk_set_recorder_time(
                meta["cam_ip"], meta["cam_port"], meta["cam_user"], pw, target_utc, settings=sync_settings
            )
            if res is not None:
                applied = True
                break
        except Exception as exc:
            last_err = str(exc)
        try:
            cam_tz = (posix_timezone_for_minutes(nvr_tz_min, dst_enabled=nvr_dst)
                      if nvr_tz_min is not None else None)
            onvif_set_device_time(meta["cam_ip"], meta["cam_user"], pw, target_utc,
                                  timezone_name=cam_tz, dst_enabled=nvr_dst)
            applied = True
            break
        except Exception as exc:
            last_err = str(exc)
        try:
            hik = hikvision_set_recorder_time(meta["cam_ip"], meta["cam_user"], pw, target_utc, settings=sync_settings)
            if hik is not None:
                applied = True
                break
        except Exception as exc:
            last_err = str(exc)

    if not applied and not is_hikvision_nvr(meta["nvr_ip"], meta["nvr_user"], meta["nvr_password"]):
        cfg_root = tdk_send_command(
            meta["nvr_ip"], meta["nvr_user"], meta["nvr_password"], "get.channelmanagement.config", timeout=12
        )
        ch_el = (
            next(
                (c for c in cfg_root.findall(".//channel") if (c.findtext("id") or "").strip() == str(channel_number)),
                None,
            )
            if cfg_root is not None else None
        )
        cfg = ch_el.find("config") if ch_el is not None else None
        if cfg is not None:
            ch_payload = (
                f"<channel><id>{channel_number}</id><config>"
                f"<connection>{html.escape((cfg.findtext('connection') or 'connected').strip())}</connection>"
                f"<main>{html.escape((cfg.findtext('main') or '-1:0x0').strip())}</main>"
                f"<sub>{html.escape((cfg.findtext('sub') or '-1:0x0').strip())}</sub>"
                f"<enabled>true</enabled>"
                f"<type>{html.escape((cfg.findtext('type') or 'manual').strip() or 'manual')}</type>"
                f"<ipaddress>{html.escape(meta['cam_ip'])}</ipaddress>"
                f"<port>{meta['cam_port']}</port>"
                f"<username>{html.escape(meta['cam_user'])}</username>"
                f"<protocol>{html.escape(meta['cam_protocol'] or 'QUVII')}</protocol>"
                f"<timesync>1</timesync>"
                f"<mainparam>{html.escape(cfg.findtext('mainparam') or '')}</mainparam>"
                f"<subparam>{html.escape(cfg.findtext('subparam') or '')}</subparam>"
                f"<remoteid>{html.escape((cfg.findtext('remoteid') or '1').strip() or '1')}</remoteid>"
                f"</config></channel>"
            )
            set_res = tdk_send_command(
                meta["nvr_ip"], meta["nvr_user"], meta["nvr_password"],
                "set.channelmanagement.config", ch_payload, timeout=10,
            )
            if set_res is not None and (set_res.findtext(".//error") or "").strip() == "0":
                time_module.sleep(1.0)
                recheck = compare_channel_camera_and_nvr_time(dvr_id, channel_number, explicit_pw)
                if recheck.get("camera_time") and not recheck.get("mismatch"):
                    return recheck

    if not applied:
        raise HTTPException(
            status_code=502,
            detail=f"Kamera {meta['cam_ip']} nie przyjęła bezpośredniego zapisu czasu ({last_err or 'sprawdź hasło kamery'}).",
        )
    if explicit_pw:
        _save_channel_password_override(dvr_id, channel_number, explicit_pw)
    return compare_channel_camera_and_nvr_time(dvr_id, channel_number, explicit_pw)


@app.delete("/api/cameras/{camera_id}")
def delete_camera(camera_id: int):
    conn = connect_db()
    try:
        exists = conn.execute("SELECT 1 FROM cameras WHERE id = ?", (camera_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Nie znaleziono kamery.")
        conn.execute("DELETE FROM device_category_items WHERE device_type = 'camera' AND device_id = ?", (camera_id,))
        conn.execute("DELETE FROM cameras WHERE id = ?", (camera_id,))
        conn.commit()
    finally:
        conn.close()
    return {"status": "success", "deleted_id": camera_id, "type": "camera"}


@app.delete("/api/dvrs/{dvr_id}/channels/{channel_number}")
def delete_dvr_channel(dvr_id: int, channel_number: int):
    conn = connect_db()
    try:
        cursor = conn.execute("DELETE FROM channels WHERE dvr_id = ? AND channel_number = ?", (dvr_id, channel_number))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Nie znaleziono kanału.")
        conn.commit()
    finally:
        conn.close()
    return {"status": "success", "dvr_id": dvr_id, "channel_number": channel_number}


@app.delete("/api/devices/{device_type}/{device_id}")
def delete_device(device_type: Literal["nvr", "camera"], device_id: int):
    if device_type == "nvr":
        return delete_dvr(device_id)
    elif device_type == "camera":
        return delete_camera(device_id)
    raise HTTPException(status_code=400, detail="Nieobsługiwany typ urządzenia.")


@app.get("/api/cache/info")
def get_cache_info():
    total_bytes = 0
    file_count = 0
    for folder in [Path("data/archive-tmp"), Path("data/archive-jobs")]:
        if folder.exists():
            for root, _, files in os.walk(folder):
                for f in files:
                    try:
                        total_bytes += os.path.getsize(os.path.join(root, f))
                        file_count += 1
                    except OSError:
                        pass
    total_mb = round(total_bytes / (1024 * 1024), 1)
    total_gb = round(total_bytes / (1024 * 1024 * 1024), 2)
    return {
        "total_bytes": total_bytes,
        "total_mb": total_mb,
        "total_gb": total_gb,
        "file_count": file_count,
        "cache_size_mb": total_mb,
        "cache_size_gb": total_gb,
        "items_count": file_count,
    }


@app.post("/api/cache/clean")
def clean_cache():
    freed_bytes = 0
    deleted_files = 0
    tmp_dir = Path("data/archive-tmp")
    if tmp_dir.exists():
        for item in tmp_dir.iterdir():
            try:
                if item.is_file():
                    freed_bytes += item.stat().st_size
                    item.unlink()
                    deleted_files += 1
                elif item.is_dir():
                    size = sum(f.stat().st_size for f in item.rglob('*') if f.is_file())
                    freed_bytes += size
                    shutil.rmtree(item, ignore_errors=True)
            except Exception:
                pass

    conn = connect_db()
    try:
        active_paths = [r[0] for r in conn.execute("SELECT result_path FROM download_jobs WHERE status = 'processing'").fetchall() if r[0]]
    finally:
        conn.close()
    with download_jobs.active_trackers_guard:
        for tracker in download_jobs.active_trackers.values():
            work_dir = getattr(tracker, "work_dir", None)
            if work_dir:
                active_paths.append(str(work_dir))

    jobs_dir = Path("data/archive-jobs")
    if jobs_dir.exists():
        for item in jobs_dir.iterdir():
            if item.is_dir():
                is_active = any(str(item) in str(ap) for ap in active_paths)
                if not is_active:
                    try:
                        size = sum(f.stat().st_size for f in item.rglob('*') if f.is_file())
                        freed_bytes += size
                        shutil.rmtree(item, ignore_errors=True)
                        deleted_files += 1
                    except Exception:
                        pass

    freed_mb = round(freed_bytes / (1024 * 1024), 1)
    status_log.log(
        severity="info",
        category="cache",
        code="CACHE_CLEANED",
        title="Wyczyszczono pamięć podręczną",
        message=f"Usunięto {deleted_files} plików/katalogów tymczasowych (zwolniono {freed_mb} MB).",
        dedup_window=0,
    )
    return {
        "status": "success",
        "freed_bytes": freed_bytes,
        "freed_mb": freed_mb,
        "freed_gb": round(freed_bytes / (1024 * 1024 * 1024), 2),
        "deleted_files": deleted_files
    }


@app.get("/api/devices")
def get_devices():
    conn = connect_db()
    try:
        rows = conn.execute("SELECT id, name, ip, port, vendor FROM dvrs ORDER BY name").fetchall()
        devices = [{"id": r[0], "type": "nvr", "name": r[1], "ip": r[2], "port": r[3], "vendor": r[4],
                    "channels_count": conn.execute("SELECT COUNT(*) FROM channels WHERE dvr_id = ?", (r[0],)).fetchone()[0]} for r in rows]
        devices += [{"id": r[0], "type": "camera", "name": r[1], "ip": r[2], "port": r[3],
                     "channels_count": 1, "vendor": camera_vendor_from_rtsp_path(r[4])}
                    for r in conn.execute("SELECT id, name, ip, port, rtsp_path FROM cameras ORDER BY name").fetchall()]
        memberships = conn.execute("SELECT category_id, device_type, device_id FROM device_category_items").fetchall()
        categories = [{"id": r[0], "name": r[1], "hidden": bool(r[2]), "system": r[3] == "all", "device_keys": []}
                      for r in conn.execute("SELECT id, name, hidden, system_key FROM device_categories ORDER BY system_key DESC, name").fetchall()]
    finally:
        conn.close()
    by_id = {c["id"]: c for c in categories}
    for category_id, kind, item_id in memberships:
        if category_id in by_id:
            by_id[category_id]["device_keys"].append(f"{kind}:{item_id}")
    return {"devices": devices, "categories": categories}


@app.post("/api/devices/scan")
def scan_devices(request: DeviceScanRequest):
    # Explicitly supplied addresses are the priority; ONVIF multicast is the
    # fallback when no scope was provided.
    try:
        targets = parse_scan_targets(request.targets) if request.targets.strip() else []
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    found: dict[str, dict] = {}
    conn = connect_db()
    try:
        known_nvr_ips = {row[0] for row in conn.execute("SELECT ip FROM dvrs")}
    finally:
        conn.close()
    if targets:
        with ThreadPoolExecutor(max_workers=min(48, len(targets))) as pool:
            futures = [pool.submit(scan_host, ip, request.user, request.password, ip in known_nvr_ips) for ip in targets]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found[result["ip"]] = result
                    remember_discovery_network(result["ip"])
    else:
        pnp_methods: dict[str, str] = {}
        for result in ws_discover():
            pnp_methods[result["ip"]] = "ONVIF WS-Discovery"
        for result in ssdp_discover():
            pnp_methods[result["ip"]] = (
                "ONVIF WS-Discovery + UPnP/SSDP" if result["ip"] in pnp_methods else "UPnP/SSDP"
            )
        # Prefer real LANs learned from saved devices. Container routes are a
        # fallback when no device has been saved yet.
        routed_targets = list(dict.fromkeys([*pnp_methods, *(known_device_network_targets() or routed_ipv4_targets())]))
        with ThreadPoolExecutor(max_workers=min(48, len(routed_targets) or 1)) as pool:
            futures = [pool.submit(scan_host, ip, request.user, request.password, ip in known_nvr_ips) for ip in routed_targets]
            for future in as_completed(futures):
                result = future.result()
                if result:
                    result["method"] = pnp_methods.get(result["ip"], "Skan dostępnej podsieci")
                    found.setdefault(result["ip"], result)
                    remember_discovery_network(result["ip"])
    return {"devices": sorted(found.values(), key=lambda item: item["ip"]),
            "method": "Skan wskazanego zakresu IP" if targets else "ONVIF + UPnP/SSDP + podsieci zapisanych urządzeń"}


@app.post("/api/devices/full-scan/start")
def start_full_local_scan(request: DeviceScanRequest):
    networks = save_discovery_network_preferences(request.networks) if request.networks else full_local_scan_networks()
    if not networks:
        raise HTTPException(status_code=422, detail="Nie znaleziono lokalnej prywatnej podsieci do przeskanowania.")
    total = sum(network.num_addresses - 2 for network in networks)
    with DISCOVERY_JOB_LOCK:
        if DISCOVERY_JOB["running"]:
            raise HTTPException(status_code=409, detail="Pełne skanowanie już trwa.")
        DISCOVERY_CANCEL.clear()
        DISCOVERY_JOB.update({
            "running": True, "cancelled": False, "phase": "scanning",
            "network": str(networks[0]), "network_index": 1,
            "network_completed": 0, "network_total": max(0, networks[0].num_addresses - 2),
            "completed": 0, "total": total,
            "current_ip": "", "batch_start": "", "batch_end": "",
            "started_at": time.time(), "elapsed_seconds": 0.0, "rate_per_second": 0.0, "eta_seconds": None,
            "devices": [], "error": "", "networks": [str(network) for network in networks],
        })
        status_log.log(
            severity="info",
            category="discovery",
            code="FULL_SCAN_STARTED",
            title="Rozpoczęto pełne skanowanie sieci",
            message=f"Skanowanie sieci: {', '.join(str(n) for n in networks)} ({total} adresów IP).",
            dedup_window=0,
        )
        Thread(target=full_local_scan_worker, args=(networks, request.user, request.password), daemon=True).start()
    return {"networks": [str(network) for network in networks], "total": total}


@app.get("/api/devices/full-scan/candidates")
def get_full_local_scan_candidates():
    return {"networks": discovery_network_candidates()}


@app.post("/api/devices/full-scan/candidates")
def add_full_local_scan_candidates(selection: DiscoveryNetworkSelection):
    existing = [item["cidr"] for item in discovery_network_candidates() if item["enabled"]]
    save_discovery_network_preferences([*existing, *selection.networks])
    custom_networks = [str(ipaddress.ip_network(value, strict=False)) for value in selection.networks]
    conn = connect_db()
    try:
        conn.executemany("UPDATE discovery_scan_networks SET custom = 1, hidden = 0 WHERE cidr = ?",
                         [(network,) for network in custom_networks])
        conn.commit()
    finally:
        conn.close()
    return {"networks": discovery_network_candidates()}


@app.delete("/api/devices/full-scan/candidates")
def remove_full_local_scan_candidates(selection: DiscoveryNetworkSelection):
    conn = connect_db()
    try:
        conn.executemany("INSERT INTO discovery_scan_networks (cidr, enabled, hidden) VALUES (?, 0, 1) ON CONFLICT(cidr) DO UPDATE SET enabled = 0, hidden = 1",
                         [(value,) for value in selection.networks])
        conn.commit()
    finally:
        conn.close()
    return {"networks": discovery_network_candidates()}


@app.get("/api/devices/full-scan/status")
def full_local_scan_status():
    with DISCOVERY_JOB_LOCK:
        if DISCOVERY_JOB.get("running"):
            _update_discovery_timing(DISCOVERY_JOB)
        return dict(DISCOVERY_JOB)


@app.post("/api/devices/full-scan/cancel")
def cancel_full_local_scan():
    DISCOVERY_CANCEL.set()
    return {"status": "cancelling"}


@app.post("/api/cameras/test")
def test_camera(camera: Camera):
    try:
        with socket.create_connection((camera.ip, camera.port), timeout=3):
            pass
    except OSError as exc:
        info = status_log.log_classified(
            exc,
            title=f"Połączenie RTSP z kamerą ({camera.name or camera.ip})",
            context="connection",
            device_type="camera",
            device_name=camera.name or "",
            device_ip=camera.ip,
            port=camera.port,
            protocol="RTSP",
        )
        raise HTTPException(status_code=400, detail=info["message"]) from exc
    resolve_camera_connection(camera)
    verify_camera_rtsp(camera)
    return {"status": "ok", "type": "camera", "rtsp_path": camera.rtsp_path}


@app.post("/api/cameras")
def add_camera(camera: Camera):
    test_camera(camera)
    conn = connect_db()
    try:
        cursor = conn.execute("INSERT INTO cameras (name, ip, port, user, password, rtsp_path) VALUES (?, ?, ?, ?, ?, ?)",
                              (camera.name, camera.ip, camera.port, camera.user, camera.password, camera.rtsp_path))
        camera_id = cursor.lastrowid
        for category_id in set(camera.category_ids):
            exists = conn.execute("SELECT 1 FROM device_categories WHERE id = ?", (category_id,)).fetchone()
            if exists:
                conn.execute("INSERT OR IGNORE INTO device_category_items VALUES (?, 'camera', ?)", (category_id, camera_id))
        conn.commit()
    finally:
        conn.close()
    status_log.log(
        severity="info",
        category="device",
        code="CAMERA_ADDED",
        title="Dodano kamerę",
        message=f"Dodano kamerę „{camera.name}” ({camera.ip}:{camera.port}).",
        device_type="camera",
        device_id=camera_id,
        device_name=camera.name,
        device_ip=camera.ip,
        dedup_window=0,
    )
    return {"status": "success", "device_id": camera_id, "type": "camera"}


@app.put("/api/cameras/{camera_id}")
def update_camera(camera_id: int, camera: Camera):
    conn = connect_db()
    try:
        current = conn.execute("SELECT password FROM cameras WHERE id = ?", (camera_id,)).fetchone()
        if not current:
            raise HTTPException(status_code=404, detail="Nie znaleziono kamery.")
        camera.password = camera.password or current[0]
        test_camera(camera)
        conn.execute("""UPDATE cameras SET name = ?, ip = ?, port = ?, user = ?, password = ?, rtsp_path = ?
                        WHERE id = ?""",
                     (camera.name, camera.ip, camera.port, camera.user, camera.password, camera.rtsp_path, camera_id))
        conn.commit()
    finally:
        conn.close()
    return {"status": "success", "device_id": camera_id, "type": "camera"}


@app.post("/api/devices/nvr/{dvr_id}/convert-to-camera")
def convert_nvr_to_camera(dvr_id: int, camera: Camera):
    """Move a falsely classified recorder into the independent-camera list."""
    conn = connect_db()
    try:
        row = conn.execute("SELECT name, ip, port, user, password FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora.")
        old_name, old_ip, old_port, old_user, old_password = row
        camera.name = camera.name or old_name
        camera.ip = camera.ip or old_ip
        camera.port = camera.port or old_port
        camera.user = camera.user or old_user
        camera.password = camera.password or old_password
        test_camera(camera)
        cursor = conn.execute(
            "INSERT INTO cameras (name, ip, port, user, password, rtsp_path) VALUES (?, ?, ?, ?, ?, ?)",
            (camera.name, camera.ip, camera.port, camera.user, camera.password, camera.rtsp_path),
        )
        camera_id = cursor.lastrowid
        conn.execute("UPDATE device_category_items SET device_type = 'camera', device_id = ? WHERE device_type = 'nvr' AND device_id = ?",
                     (camera_id, dvr_id))
        conn.execute("DELETE FROM channels WHERE dvr_id = ?", (dvr_id,))
        conn.execute("DELETE FROM dvrs WHERE id = ?", (dvr_id,))
        conn.commit()
    finally:
        conn.close()
    return {"status": "success", "device_id": camera_id, "type": "camera"}


@app.post("/api/device-categories")
def add_device_category(category: DeviceCategory):
    name = category.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Nazwa kategorii nie może być pusta.")
    conn = connect_db()
    try:
        cursor = conn.execute("INSERT INTO device_categories (name, hidden) VALUES (?, ?)", (name, category.hidden))
        conn.commit()
        return {"id": cursor.lastrowid, "name": name, "hidden": category.hidden}
    finally:
        conn.close()


@app.put("/api/device-categories/{category_id}")
def update_device_category(category_id: int, category: DeviceCategory):
    conn = connect_db()
    try:
        if not conn.execute("SELECT 1 FROM device_categories WHERE id = ?", (category_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Nie znaleziono kategorii.")
        conn.execute("UPDATE device_categories SET name = ?, hidden = ? WHERE id = ?", (category.name.strip(), category.hidden, category_id))
        conn.commit()
    finally:
        conn.close()
    return {"status": "success"}


@app.delete("/api/device-categories/{category_id}")
def delete_device_category(category_id: int):
    conn = connect_db()
    try:
        system = conn.execute("SELECT system_key FROM device_categories WHERE id = ?", (category_id,)).fetchone()
        if not system:
            raise HTTPException(status_code=404, detail="Nie znaleziono kategorii.")
        if system[0] == "all":
            raise HTTPException(status_code=400, detail="Kategoria „Wszystkie urządzenia” jest stała i nie może zostać usunięta.")
        conn.execute("DELETE FROM device_category_items WHERE category_id = ?", (category_id,))
        conn.execute("DELETE FROM device_categories WHERE id = ?", (category_id,))
        conn.commit()
    finally:
        conn.close()
    return {"status": "success"}


@app.put("/api/device-categories/{category_id}/members")
def update_category_members(category_id: int, members: CategoryMembers):
    conn = connect_db()
    try:
        row = conn.execute("SELECT system_key FROM device_categories WHERE id = ?", (category_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Nie znaleziono kategorii.")
        if row[0] == "all":
            raise HTTPException(status_code=400, detail="Stała kategoria zawiera zawsze wszystkie urządzenia.")
        for key in set(members.device_keys):
            try:
                kind, raw_id = key.split(":", 1)
                item_id = int(raw_id)
            except ValueError:
                continue
            if kind not in {"nvr", "camera"}:
                continue
            table = "dvrs" if kind == "nvr" else "cameras"
            if conn.execute(f"SELECT 1 FROM {table} WHERE id = ?", (item_id,)).fetchone():
                conn.execute("DELETE FROM device_category_items WHERE device_type = ? AND device_id = ?", (kind, item_id))
                conn.execute("INSERT INTO device_category_items VALUES (?, ?, ?)", (category_id, kind, item_id))
        conn.commit()
    finally:
        conn.close()
    return {"status": "success"}


ALLOWED_CAMERA_VIEW_LAYOUTS = {
    "1x1": 1,
    "2x1": 2,
    "2x2": 4,
    "3x1": 3,
    "3x2": 6,
    "3x3": 9,
    "4x1": 4,
    "4x2": 8,
    "4x3": 12,
    "4x4": 16,
}


def _normalize_camera_view_payload(payload: CameraViewPayload) -> tuple[str, str, list[dict | None]]:
    name = (payload.name or "").strip()
    if not name:
        raise HTTPException(status_code=422, detail="Nazwa widoku nie może być pusta.")
    if len(name) > 80:
        raise HTTPException(status_code=422, detail="Nazwa widoku może mieć maksymalnie 80 znaków.")
    layout = (payload.layout or "2x2").strip()
    if layout not in ALLOWED_CAMERA_VIEW_LAYOUTS:
        raise HTTPException(status_code=422, detail="Nieprawidłowy układ siatki kamer.")
    max_slots = ALLOWED_CAMERA_VIEW_LAYOUTS[layout]
    normalized_slots: list[dict | None] = []
    for item in payload.slots[:max_slots]:
        if item is None:
            normalized_slots.append(None)
            continue
        key = (item.key or "").strip()
        if not key or ":" not in key:
            normalized_slots.append(None)
            continue
        normalized_slots.append({
            "key": key,
            "label": (item.label or "").strip()[:200],
            "hq": bool(item.hq),
        })
    while len(normalized_slots) < max_slots:
        normalized_slots.append(None)
    return name, layout, normalized_slots


def _serialize_camera_view_row(row) -> dict:
    try:
        raw_slots = json.loads(row[3] or "[]")
        if not isinstance(raw_slots, list):
            raw_slots = []
    except Exception:
        raw_slots = []
    return {
        "id": row[0],
        "name": row[1],
        "layout": row[2],
        "slots": raw_slots,
        "updated_at": row[4],
    }


@app.get("/api/camera-views")
def list_camera_views():
    conn = connect_db()
    try:
        rows = conn.execute(
            "SELECT id, name, layout, slots_json, updated_at FROM camera_views ORDER BY name COLLATE NOCASE ASC, id ASC"
        ).fetchall()
    finally:
        conn.close()
    return [_serialize_camera_view_row(row) for row in rows]


@app.post("/api/camera-views")
def create_camera_view(payload: CameraViewPayload):
    name, layout, slots = _normalize_camera_view_payload(payload)
    now = time.time()
    slots_json = json.dumps(slots, ensure_ascii=False)
    conn = connect_db()
    try:
        existing = conn.execute(
            "SELECT id FROM camera_views WHERE name = ? COLLATE NOCASE", (name,)
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Widok o tej nazwie już istnieje.")
        cursor = conn.execute(
            "INSERT INTO camera_views (name, layout, slots_json, updated_at) VALUES (?, ?, ?, ?)",
            (name, layout, slots_json, now),
        )
        conn.commit()
        view_id = cursor.lastrowid
    finally:
        conn.close()
    return {
        "id": view_id,
        "name": name,
        "layout": layout,
        "slots": slots,
        "updated_at": now,
    }


@app.put("/api/camera-views/{view_id}")
def update_camera_view(view_id: int, payload: CameraViewPayload):
    name, layout, slots = _normalize_camera_view_payload(payload)
    now = time.time()
    slots_json = json.dumps(slots, ensure_ascii=False)
    conn = connect_db()
    try:
        if not conn.execute("SELECT 1 FROM camera_views WHERE id = ?", (view_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Nie znaleziono widoku.")
        conflict = conn.execute(
            "SELECT id FROM camera_views WHERE name = ? COLLATE NOCASE AND id != ?",
            (name, view_id),
        ).fetchone()
        if conflict:
            raise HTTPException(status_code=409, detail="Inny widok ma już taką nazwę.")
        conn.execute(
            "UPDATE camera_views SET name = ?, layout = ?, slots_json = ?, updated_at = ? WHERE id = ?",
            (name, layout, slots_json, now, view_id),
        )
        conn.commit()
    finally:
        conn.close()
    return {
        "id": view_id,
        "name": name,
        "layout": layout,
        "slots": slots,
        "updated_at": now,
    }


@app.delete("/api/camera-views/{view_id}")
def delete_camera_view(view_id: int):
    conn = connect_db()
    try:
        cursor = conn.execute("DELETE FROM camera_views WHERE id = ?", (view_id,))
        conn.commit()
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Nie znaleziono widoku.")
    finally:
        conn.close()
    return {"status": "success"}


@app.put("/api/device-category-assignments")
def update_device_category_assignments(data: DeviceAssignments):
    """Assign every device to at most one custom category (folder semantics)."""
    conn = connect_db()
    try:
        valid_categories = {r[0] for r in conn.execute("SELECT id FROM device_categories WHERE system_key IS NULL")}
        for key, category_id in data.assignments.items():
            try:
                kind, raw_id = key.split(":", 1)
                device_id = int(raw_id)
            except ValueError:
                continue
            if kind not in {"nvr", "camera"}:
                continue
            table = "dvrs" if kind == "nvr" else "cameras"
            if not conn.execute(f"SELECT 1 FROM {table} WHERE id = ?", (device_id,)).fetchone():
                continue
            conn.execute("DELETE FROM device_category_items WHERE device_type = ? AND device_id = ?", (kind, device_id))
            if category_id in valid_categories:
                conn.execute("INSERT INTO device_category_items VALUES (?, ?, ?)", (category_id, kind, device_id))
        conn.commit()
    finally:
        conn.close()
    return {"status": "success"}


def _append_local_ice_candidates(answer_sdp: str, request: Request) -> str:
    ufrag_match = re.search(r"a=ice-ufrag:([^\r\n]+)", answer_sdp)
    ufrag_part = f" ufrag {ufrag_match.group(1)}" if ufrag_match else ""
    host_ip = getattr(getattr(request, "url", None), "hostname", None) or "127.0.0.1"
    if host_ip == "localhost":
        host_ip = "127.0.0.1"
    else:
        try:
            ipaddress.ip_address(host_ip)
        except ValueError:
            try:
                host_ip = socket.gethostbyname(host_ip)
            except OSError:
                pass
    local_candidates = (
        f"a=candidate:1001 1 udp 2130706431 {host_ip} 8555 typ host{ufrag_part}\r\n"
        f"a=candidate:1002 1 tcp 2105524479 {host_ip} 8555 typ host tcptype passive{ufrag_part}\r\n"
    )
    return answer_sdp.rstrip("\r\n") + "\r\n" + local_candidates


@app.get("/api/live/stream-info")
def get_live_stream_info(dvr_id: int | None = None, channel: int = 1,
                         camera_id: int | None = None, stream: int = 2):
    """Return sanitized routing metadata (direct camera IP vs NVR relay) for a live tile."""
    if camera_id is not None:
        stream_name = ensure_camera_stream(camera_id, stream)
    elif dvr_id is not None:
        stream_name = ensure_go2rtc_stream(dvr_id, channel, stream)
    else:
        raise HTTPException(status_code=422, detail="Wskaż kamerę lub kanał rejestratora.")
    info = STREAM_CONNECTION_INFO.get(stream_name) or {}
    return {
        "stream_name": stream_name,
        "source_mode": info.get("mode", "direct" if camera_id is not None else "nvr_relay"),
        "camera_ip": info.get("camera_ip") or "",
        "source_reason": info.get("reason") or "",
    }


@app.get("/api/live/streams-status")
def get_all_live_streams_status():
    """Diagnostic summary of registered live streams without exposing credentials."""
    items = []
    for name, info in sorted(STREAM_CONNECTION_INFO.items()):
        items.append({
            "stream_name": name,
            "source_mode": info.get("mode", "unknown"),
            "camera_ip": info.get("camera_ip") or "",
            "dvr_id": info.get("dvr_id"),
            "channel": info.get("channel"),
            "camera_id": info.get("camera_id"),
            "stream": info.get("stream"),
            "reason": info.get("reason") or "",
        })
    return {
        "total": len(items),
        "direct_count": sum(1 for x in items if x["source_mode"] == "direct"),
        "nvr_relay_count": sum(1 for x in items if x["source_mode"] == "nvr_relay"),
        "streams": items,
    }


@app.post("/api/webrtc")
def start_webrtc_session(offer: WebRTCOffer, request: Request):
    """Rejestruje strumień RTSP (#media=video) w go2rtc i zwraca SDP Answer z lokalnym kandydatem ICE."""
    try:
        stream_name = ensure_go2rtc_stream(offer.dvr_id, offer.channel, offer.stream)
        if stream_needs_color_normalization(stream_name):
            status_log.log(
                severity="low",
                category="bandwidth",
                code="COLOR_NORMALIZATION_FALLBACK",
                title="Wymagana konwersja kolorów strumienia",
                message=f"Kanał {offer.channel} (NVR #{offer.dvr_id}) wymaga zgodnej konwersji kolorów — przełączanie na tryb MP4.",
                hint="Użycie trybu MP4 może zwiększyć obciążenie CPU i opóźnienie podglądu.",
                device_type="nvr",
                device_id=offer.dvr_id,
                channel=offer.channel,
                dedup_window=300.0,
            )
            raise HTTPException(
                status_code=409,
                detail="Ten strumień wymaga zgodnej konwersji kolorów.",
            )

        w_req = urllib.request.Request(
            f"{GO2RTC_API}/api/webrtc?src={urllib.parse.quote(stream_name)}",
            data=offer.sdp.encode("utf-8"),
            headers={"Content-Type": "application/sdp"},
            method="POST",
        )
        with urllib.request.urlopen(w_req, timeout=30.0 if offer.stream == 1 else 15.0) as w_resp:
            answer_sdp = w_resp.read().decode("utf-8")

        answer_sdp = _append_local_ice_candidates(answer_sdp, request)
        info = STREAM_CONNECTION_INFO.get(stream_name) or {}
        return {
            "type": "answer",
            "sdp": answer_sdp,
            "source_mode": info.get("mode", "nvr_relay"),
            "camera_ip": info.get("camera_ip") or "",
            "source_reason": info.get("reason") or "",
        }
    except HTTPException:
        raise
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        info = status_log.log_classified(
            f"HTTP {e.code}: {err_body}",
            title=f"Błąd WebRTC (NVR #{offer.dvr_id}, kanał {offer.channel})",
            context="go2rtc",
            device_type="nvr",
            device_id=offer.dvr_id,
            channel=offer.channel,
        )
        raise HTTPException(status_code=502, detail=f"Błąd go2rtc ({e.code}): {info['message']}")
    except Exception as e:
        info = status_log.log_classified(
            e,
            title=f"Błąd połączenia WebRTC (NVR #{offer.dvr_id}, kanał {offer.channel})",
            context="go2rtc",
            device_type="nvr",
            device_id=offer.dvr_id,
            channel=offer.channel,
        )
        raise HTTPException(status_code=502, detail=info["message"])


@app.post("/api/cameras/{camera_id}/webrtc")
def start_camera_webrtc_session(camera_id: int, offer: WebRTCOffer, request: Request):
    """The offer shape stays compatible with the NVR endpoint; channel is ignored."""
    try:
        stream_name = ensure_camera_stream(camera_id, offer.stream)
        if stream_needs_color_normalization(stream_name):
            raise HTTPException(
                status_code=409,
                detail="Stream requires color space normalization; use MP4 fallback instead.",
            )
        w_req = urllib.request.Request(
            f"{GO2RTC_API}/api/webrtc?src={urllib.parse.quote(stream_name)}", data=offer.sdp.encode("utf-8"),
            headers={"Content-Type": "application/sdp"}, method="POST")
        with urllib.request.urlopen(w_req, timeout=20.0) as response:
            answer_sdp = response.read().decode("utf-8")
        answer_sdp = _append_local_ice_candidates(answer_sdp, request)
        info = STREAM_CONNECTION_INFO.get(stream_name) or {}
        return {
            "type": "answer",
            "sdp": answer_sdp,
            "source_mode": info.get("mode", "direct"),
            "camera_ip": info.get("camera_ip") or "",
            "source_reason": "",
        }
    except HTTPException:
        raise
    except Exception as exc:
        info = status_log.log_classified(
            exc,
            title=f"Błąd połączenia WebRTC (kamera #{camera_id})",
            context="go2rtc",
            device_type="camera",
            device_id=camera_id,
        )
        raise HTTPException(status_code=502, detail=info["message"]) from exc


@app.get("/api/stream.mp4")
def proxy_mp4_stream(dvr_id: int, channel: int, stream: int = 2):
    """Copy H.264 from the relay into fMP4 without its HTTP MP4 consumer."""
    stream_name = ensure_go2rtc_stream(dvr_id, channel, stream)
    binary = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")
    if not binary:
        raise HTTPException(status_code=503, detail="Brak FFmpeg do podglądu obrazu.")
    needs_norm = stream_needs_color_normalization(stream_name)
    source = (get_rtsp_url_for_stream(stream_name) if needs_norm else None) or f"{GO2RTC_RTSP}/{urllib.parse.quote(stream_name)}?video=h264"
    try:
        proxy = open_mp4_proxy(binary, source, needs_norm)
    except OSError as exc:
        raise HTTPException(status_code=502, detail="Nie udało się odebrać obrazu z przekaźnika.") from exc
    info = STREAM_CONNECTION_INFO.get(stream_name) or {}
    headers = {
        "Cache-Control": "no-store",
        "X-Stream-Mode": info.get("mode", "nvr_relay"),
        "X-Camera-IP": info.get("camera_ip") or "",
    }
    return StreamingResponse(proxy.chunks(), media_type="video/mp4", headers=headers,
                             background=BackgroundTask(proxy.close))


@app.get("/api/cameras/{camera_id}/stream.mp4")
def proxy_camera_mp4_stream(camera_id: int, stream: int = 2):
    stream_name = ensure_camera_stream(camera_id, stream)
    binary = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")
    if not binary:
        raise HTTPException(status_code=503, detail="Brak FFmpeg do podglądu obrazu.")
    needs_norm = stream_needs_color_normalization(stream_name)
    source = (get_rtsp_url_for_stream(stream_name) if needs_norm else None) or f"{GO2RTC_RTSP}/{urllib.parse.quote(stream_name)}?video=h264"
    try:
        proxy = open_mp4_proxy(binary, source, needs_norm)
    except OSError as exc:
        raise HTTPException(status_code=502, detail="Nie udało się odebrać obrazu z przekaźnika.") from exc
    info = STREAM_CONNECTION_INFO.get(stream_name) or {}
    headers = {
        "Cache-Control": "no-store",
        "X-Stream-Mode": info.get("mode", "direct"),
        "X-Camera-IP": info.get("camera_ip") or "",
    }
    return StreamingResponse(proxy.chunks(), media_type="video/mp4", headers=headers,
                             background=BackgroundTask(proxy.close))


def get_recording_dvr(dvr_id: int) -> tuple[str, str, int, str, str]:
    """Zwraca dane połączenia do NVR, nie wystawiając hasła poza proces."""
    conn = connect_db()
    try:
        row = conn.execute(
            "SELECT name, ip, port, user, password FROM dvrs WHERE id = ?", (dvr_id,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora w bazie.")
    return row


def validate_recording_request(date: str, filename: str | None, start_time: str | None, end_time: str | None) -> tuple[str, str]:
    try:
        datetime.strptime(date, "%Y-%m-%d")
        start = datetime.strptime(start_time or "00:00:00", "%H:%M:%S")
        end = datetime.strptime(end_time or "23:59:59", "%H:%M:%S")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Nieprawidłowy format daty lub godziny nagrania.") from exc
    if filename and not filename.startswith("hikvision:"):
        try:
            Recording.parse(filename)
        except ArchiveError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    elif end <= start:
        raise HTTPException(status_code=422, detail="Koniec nagrania musi być późniejszy niż początek.")
    return start.strftime("%H:%M:%S"), end.strftime("%H:%M:%S")


@app.get("/api/recordings/days")
def get_recording_days(dvr_id: int, channel: int, year: int, month: int):
    """Zwraca listę dni w podanym miesiącu i roku, dla których na danym kanale istnieją nagrania."""
    conn = connect_db()
    c = conn.cursor()
    c.execute("SELECT ip, user, password, vendor FROM dvrs WHERE id = ?", (dvr_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora w bazie.")

    ip, user, password = row[:3]
    vendor = row[3] if len(row) > 3 else None
    if vendor == "Hikvision" or is_hikvision_nvr(ip, user, password):
        month_start = datetime(year, month, 1)
        month_end = datetime(year + (month == 12), 1 if month == 12 else month + 1, 1)
        segments = hikvision_search_all_recordings(ip, user, password, channel, month_start, month_end)
        days = set()
        for segment in segments:
            day = max(segment["start"], month_start).date()
            last_day = min(segment["end"] - timedelta(microseconds=1), month_end - timedelta(microseconds=1)).date()
            while day <= last_day:
                if day.year == year and day.month == month:
                    days.add(day.day)
                day += timedelta(days=1)
        return {
            "dvr_id": dvr_id, "channel": channel, "year": year, "month": month,
            "days": sorted(days),
        }
    # Despite its name, this CGI field takes a channel number, not a bit mask.
    channel_mask = channel
    content = (
        f"<record>"
        f"<channelmask>{channel_mask}</channelmask>"
        f"<stream>all</stream>"
        f"<year>{year}</year>"
        f"<month>{month}</month>"
        f"</record>"
    )
    root = tdk_send_command(ip, user, password, "get.record.search", content, timeout=12.0)
    if root is None:
        raise HTTPException(status_code=502, detail="Brak odpowiedzi od rejestratora.")

    daymask_text = root.findtext(".//daymask") or ""
    days = []
    if daymask_text.strip():
        for d in daymask_text.split(","):
            d = d.strip()
            if d.isdigit():
                days.append(int(d))

    return {
        "dvr_id": dvr_id,
        "channel": channel,
        "year": year,
        "month": month,
        "days": sorted(set(days)),
    }


@app.get("/api/recordings/files")
def get_recording_files(dvr_id: int, channel: int, date: str):
    """Pobiera listę plików nagrań dla wybranego kontrolera, kanału i daty (YYYY-MM-DD)."""
    conn = connect_db()
    c = conn.cursor()
    c.execute("SELECT ip, user, password, vendor FROM dvrs WHERE id = ?", (dvr_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora w bazie.")

    ip, user, password = row[:3]
    vendor = row[3] if len(row) > 3 else None
    if vendor == "Hikvision" or is_hikvision_nvr(ip, user, password):
        return {"files": hikvision_recording_files(ip, user, password, channel, date),
                "date": date, "channel": channel, "dvr_id": dvr_id}
    cnt_session = (
        f"<record>"
        f"<filetype>video</filetype>"
        f"<occurtype>all</occurtype>"
        f"<stream>all</stream>"
        f"<channel>{channel}</channel>"
        f"<starttime>{date}t00:00:00z</starttime>"
        f"<endtime>{date}t23:59:59z</endtime>"
        f"</record>"
    )
    sess_root = tdk_send_command(ip, user, password, "g.rec.session", cnt_session, timeout=15.0)
    if sess_root is None:
        raise HTTPException(status_code=502, detail="Brak odpowiedzi od rejestratora podczas tworzenia sesji.")

    sid = sess_root.findtext(".//id")
    if not sid:
        return {"files": [], "date": date, "channel": channel, "dvr_id": dvr_id}

    cnt_msg = f"<record><id>{sid}</id></record>"
    msg_root = tdk_send_command(ip, user, password, "g.rec.msg", cnt_msg, timeout=15.0)
    if msg_root is None:
        return {"files": [], "date": date, "channel": channel, "dvr_id": dvr_id}

    files = []
    for f_el in msg_root.findall(".//filename"):
        raw_name = (f_el.text or "").strip()
        if not raw_name:
            continue
        parts = raw_name.split("_")
        if len(parts) < 3:
            continue
        try:
            start_str = parts[1]  # YYYY-MM-DD-HH-MM-SS
            dur_sec = int(parts[2])
            start_dt = datetime.strptime(start_str, "%Y-%m-%d-%H-%M-%S")
            end_dt = start_dt + timedelta(seconds=dur_sec)

            size_kb = int(parts[9]) if len(parts) > 9 and parts[9].isdigit() else 0
            size_mb = round(size_kb / 1024.0, 1)

            dur_hours = dur_sec // 3600
            dur_mins = (dur_sec % 3600) // 60
            dur_secs = dur_sec % 60
            dur_formatted = f"{dur_hours:02d}:{dur_mins:02d}:{dur_secs:02d}"

            files.append({
                "filename": raw_name,
                "start_time": start_dt.strftime("%Y-%m-%d %H:%M:%S"),
                "end_time": end_dt.strftime("%Y-%m-%d %H:%M:%S"),
                "time_only_start": start_dt.strftime("%H:%M:%S"),
                "time_only_end": end_dt.strftime("%H:%M:%S"),
                "duration_seconds": dur_sec,
                "duration_formatted": dur_formatted,
                "size_kb": size_kb,
                "size_mb": size_mb,
            })
        except Exception:
            continue

    files.sort(key=lambda x: x["start_time"])
    for i, item in enumerate(files):
        item["index"] = i + 1

    return {"files": files, "date": date, "channel": channel, "dvr_id": dvr_id}


try:
    ARCHIVE_JOB_LIMIT = max(1, int(os.environ.get("ARCHIVE_MAX_CONCURRENT_JOBS", "2")))
except ValueError:
    ARCHIVE_JOB_LIMIT = 2
ARCHIVE_JOBS = BoundedSemaphore(ARCHIVE_JOB_LIMIT)


def download_owner(request: Request) -> str:
    """Stable per-user key; anonymous browsers supply their own random id."""
    user = request.session.get("user") or {}
    provider, subject = user.get("provider"), user.get("subject")
    if provider and subject:
        return f"user:{provider}:{subject}"
    browser_id = request.headers.get("X-Download-Client", "")
    if not re.fullmatch(r"[a-f0-9-]{16,64}", browser_id):
        raise HTTPException(status_code=400, detail="Brak identyfikatora przeglądarki pobrań.")
    return f"browser:{browser_id}"


class DownloadJobRequest(BaseModel):
    dvr_id: int
    channel: int
    date: str
    filename: str | None = None
    start_time: str | None = None
    end_time: str | None = None
    format: Literal["avi", "mp4"] = "avi"
    quality: Literal["original", "1080p", "720p", "480p"] = "original"
    fps: Literal["original", "15", "10"] = "original"
    anonymize: bool = False
    alarm_only: bool = False


def estimate_requested_clip_seconds(filename: str | None, start_time: str | None, end_time: str | None) -> float:
    """Estimate requested clip length in seconds without touching the NVR."""
    if filename and not filename.startswith("hikvision:"):
        try:
            rec = Recording.parse(filename)
            span = (rec.end - rec.start).total_seconds()
            if span > 0:
                return float(span)
        except ArchiveError:
            pass
    try:
        start_dt = datetime.strptime(start_time or "00:00:00", "%H:%M:%S")
        end_dt = datetime.strptime(end_time or "23:59:59", "%H:%M:%S")
        if end_dt > start_dt:
            return max(1.0, float((end_dt - start_dt).total_seconds()))
    except ValueError:
        pass
    return 60.0


def estimate_quvii_selection_bytes(selections, available_files: list[dict] | None = None) -> int:
    """Estimate total NVR transfer bytes proportionally from QUVII archive file metadata."""
    size_by_name = {
        item["filename"]: int(item.get("size_kb") or 0) * 1024
        for item in (available_files or [])
        if item.get("filename") and int(item.get("size_kb") or 0) > 0
    }
    total_bytes = 0
    for recording, left, right in selections:
        file_bytes = size_by_name.get(recording.raw_filename, 0)
        if file_bytes <= 0:
            parts = recording.raw_filename.split("_")
            if len(parts) > 9 and parts[9].isdigit():
                file_bytes = int(parts[9]) * 1024
        if file_bytes <= 0:
            continue
        rec_dur = max(1.0, (recording.end - recording.start).total_seconds())
        span_dur = max(0.0, (right - left).total_seconds())
        total_bytes += int(file_bytes * min(1.0, span_dur / rec_dur))
    return max(0, total_bytes)


def default_anonymize_rate_per_clip_second() -> float:
    workers = max(1, anonymize_worker_count())
    return max(0.85, 3.2 / max(1.0, workers / 2.0))


def load_historical_job_rates(conn: sqlite3.Connection, dvr_id: int | None = None) -> dict[str, float]:
    """Load empirically measured per-clip-second rates strictly separated by anonymization mode."""
    dl_rate = None
    if dvr_id is not None:
        row = conn.execute(
            """SELECT SUM(download_seconds), SUM(clip_duration_seconds)
               FROM download_jobs
               WHERE status = 'ready' AND dvr_id = ? AND download_seconds > 0 AND clip_duration_seconds >= 5""",
            (dvr_id,),
        ).fetchone()
        if row and row[0] and row[1] and row[1] >= 10:
            dl_rate = float(row[0]) / float(row[1])
    if dl_rate is None:
        row = conn.execute(
            """SELECT SUM(download_seconds), SUM(clip_duration_seconds)
               FROM download_jobs
               WHERE status = 'ready' AND download_seconds > 0 AND clip_duration_seconds >= 5"""
        ).fetchone()
        if row and row[0] and row[1] and row[1] >= 10:
            dl_rate = float(row[0]) / float(row[1])
    if dl_rate is None:
        legacy_dl = conn.execute(
            """SELECT filename, start_time, end_time, duration_seconds
               FROM download_jobs
               WHERE status = 'ready' AND anonymized = 0 AND quality = 'original' AND fps = 'original'
                 AND duration_seconds > 0
               ORDER BY finished_at DESC LIMIT 25"""
        ).fetchall()
        sum_dur = sum_clip = 0.0
        for fname, st, et, dur in legacy_dl:
            clip_s = estimate_requested_clip_seconds(fname, st, et)
            if 5.0 <= clip_s <= 14400.0:
                sum_dur += float(dur) * 0.94
                sum_clip += clip_s
        if sum_clip >= 10.0:
            dl_rate = sum_dur / sum_clip
    dl_sec_per_clip_sec = min(4.0, max(0.015, dl_rate if dl_rate is not None else 0.18))

    copy_row = conn.execute(
        """SELECT SUM(process_seconds), SUM(clip_duration_seconds)
           FROM download_jobs
           WHERE status = 'ready' AND anonymized = 0 AND quality = 'original' AND fps = 'original'
             AND process_seconds > 0 AND clip_duration_seconds >= 5"""
    ).fetchone()
    if copy_row and copy_row[0] and copy_row[1] and copy_row[1] >= 10:
        copy_rate = min(0.25, max(0.004, float(copy_row[0]) / float(copy_row[1])))
    else:
        copy_rate = 0.02

    reenc_row = conn.execute(
        """SELECT SUM(process_seconds), SUM(clip_duration_seconds)
           FROM download_jobs
           WHERE status = 'ready' AND anonymized = 0 AND (quality != 'original' OR fps != 'original')
             AND process_seconds > 0 AND clip_duration_seconds >= 5"""
    ).fetchone()
    if reenc_row and reenc_row[0] and reenc_row[1] and reenc_row[1] >= 10:
        reenc_rate = min(2.5, max(0.025, float(reenc_row[0]) / float(reenc_row[1])))
    else:
        reenc_rate = 0.22

    anon_row = conn.execute(
        """SELECT SUM(process_seconds), SUM(clip_duration_seconds)
           FROM download_jobs
           WHERE status = 'ready' AND anonymized = 1 AND process_seconds > 0 AND clip_duration_seconds >= 5"""
    ).fetchone()
    anon_rate = None
    if anon_row and anon_row[0] and anon_row[1] and anon_row[1] >= 10:
        anon_rate = float(anon_row[0]) / float(anon_row[1])
    if anon_rate is None:
        legacy_anon = conn.execute(
            """SELECT filename, start_time, end_time, duration_seconds
               FROM download_jobs
               WHERE status = 'ready' AND anonymized = 1 AND duration_seconds > 0
               ORDER BY finished_at DESC LIMIT 25"""
        ).fetchall()
        sum_proc = sum_clip = 0.0
        for fname, st, et, dur in legacy_anon:
            clip_s = estimate_requested_clip_seconds(fname, st, et)
            if 5.0 <= clip_s <= 14400.0:
                est_dl = clip_s * dl_sec_per_clip_sec
                sum_proc += max(float(dur) * 0.45, float(dur) - est_dl)
                sum_clip += clip_s
        if sum_clip >= 10.0:
            anon_rate = sum_proc / sum_clip
    anon_proc_sec_per_clip_sec = min(
        15.0,
        max(0.25, anon_rate if anon_rate is not None else default_anonymize_rate_per_clip_second()),
    )

    return {
        "dl_sec_per_clip_sec": dl_sec_per_clip_sec,
        "copy_enc_sec_per_clip_sec": copy_rate,
        "reencode_sec_per_clip_sec": reenc_rate,
        "anon_proc_sec_per_clip_sec": anon_proc_sec_per_clip_sec,
    }


def estimate_job_stage_durations(clip_seconds: float, anonymized: bool, quality: str,
                                 fps_choice: str, rates: dict[str, float]) -> dict[str, float]:
    """Predict stage durations in seconds. When anonymized=False, anonymization is strictly 0.0."""
    clip_sec = max(1.0, float(clip_seconds or 60.0))
    fps_norm = fps_choice or "original"
    dl_est = max(0.8, clip_sec * rates["dl_sec_per_clip_sec"])
    if not anonymized:
        is_copy = (quality == "original" and fps_norm == "original")
        enc_rate = rates["copy_enc_sec_per_clip_sec"] if is_copy else rates["reencode_sec_per_clip_sec"]
        enc_est = max(0.4, (0.4 if is_copy else 0.7) + clip_sec * enc_rate)
        return {
            "download": dl_est,
            "prep": 0.0,
            "anonymize": 0.0,
            "encode": enc_est,
            "total": dl_est + enc_est,
        }

    prep_is_copy = (fps_norm == "original")
    prep_est = max(0.4, 0.4 + clip_sec * (rates["copy_enc_sec_per_clip_sec"] if prep_is_copy else rates["reencode_sec_per_clip_sec"]))
    final_is_copy = (quality == "original")
    enc_est = max(0.4, 0.4 + clip_sec * (rates["copy_enc_sec_per_clip_sec"] if final_is_copy else rates["reencode_sec_per_clip_sec"]))
    proc_total = max(prep_est + enc_est + 1.0, clip_sec * rates["anon_proc_sec_per_clip_sec"])
    anon_est = max(1.0, proc_total - prep_est - enc_est)
    return {
        "download": dl_est,
        "prep": prep_est,
        "anonymize": anon_est,
        "encode": enc_est,
        "total": dl_est + prep_est + anon_est + enc_est,
    }


class DownloadProgressTracker:
    """Continuous speed- and stage-aware progress & ETA calculator for a single download job."""

    def __init__(self, job_id: str, clip_seconds: float, anonymized: bool, quality: str,
                 fps_choice: str, rates: dict[str, float], expected_bytes: int = 0,
                 persist_callback=None, alarm_only: bool = False):
        self.job_id = job_id
        self.anonymized = bool(anonymized)
        self.alarm_only = bool(alarm_only)
        self.quality = quality or "original"
        self.fps_choice = fps_choice or "original"
        self.rates = dict(rates)
        self._persist_callback = persist_callback
        self._lock = Lock()

        self.clip_duration_seconds = max(1.0, float(clip_seconds or 60.0))
        self._initial_expected_bytes = max(0, int(expected_bytes or 0))
        self.expected_bytes = self._initial_expected_bytes
        self.downloaded_bytes = 0
        self.speed_bps = 0.0

        self.download_seconds = 0.0
        self.process_seconds = 0.0

        now_mono = time_module.monotonic()
        self._phase_started_at = now_mono
        self._dl_started_at: float | None = None
        self._proc_started_at: float | None = None
        self._last_persist_at = 0.0
        self._dl_samples: deque[tuple[float, int]] = deque()
        self._stage_samples: deque[tuple[float, float]] = deque()

        self._recompute_estimates_locked()
        self.phase = "download"
        self.stage = "Łączenie z rejestratorem"
        self.progress = 0.0
        self.download_eta_seconds = self.dl_est
        self.anonymize_eta_seconds = self.anon_est if self.anonymized else 0.0
        self.encode_eta_seconds = (self.prep_est + self.enc_est) if self.anonymized else self.enc_est
        self.eta_seconds = self.download_eta_seconds + self.anonymize_eta_seconds + self.encode_eta_seconds
        self.updated_at = time_module.time()

    def _recompute_estimates_locked(self):
        ests = estimate_job_stage_durations(
            self.clip_duration_seconds, self.anonymized, self.quality, self.fps_choice, self.rates
        )
        self.dl_est = ests["download"]
        self.prep_est = ests["prep"]
        self.anon_est = ests["anonymize"] if self.anonymized else 0.0
        self.enc_est = ests["encode"]

        if not self.anonymized:
            if self.alarm_only:
                self._spans = {"download": (0.0, 25.0), "motion": (25.0, 75.0), "encode": (75.0, 99.5)}
            elif self.quality == "original" and self.fps_choice == "original":
                self._spans = {"download": (0.0, 94.0), "encode": (94.0, 99.5)}
            else:
                dl_share = min(0.85, max(0.35, self.dl_est / max(0.1, self.dl_est + self.enc_est)))
                split = round(99.5 * dl_share, 1)
                self._spans = {"download": (0.0, split), "encode": (split, 99.5)}
        else:
            total = max(0.1, self.dl_est + self.prep_est + self.anon_est + self.enc_est)
            dl_share = min(0.48, max(0.10, self.dl_est / total))
            prep_share = min(0.10, max(0.025, self.prep_est / total))
            enc_share = min(0.12, max(0.025, self.enc_est / total))
            anon_share = max(0.30, 1.0 - dl_share - prep_share - enc_share)
            norm = dl_share + prep_share + anon_share + enc_share
            p1 = round(99.5 * (dl_share / norm), 1)
            p2 = round(99.5 * ((dl_share + prep_share) / norm), 1)
            p3 = round(99.5 * ((dl_share + prep_share + anon_share) / norm), 1)
            if self.alarm_only:
                m_end = round(p1 + (p2 - p1) * 0.6, 1)
                self._spans = {
                    "download": (0.0, p1),
                    "motion": (p1, m_end),
                    "prep": (m_end, p2),
                    "anonymize": (p2, p3),
                    "encode": (p3, 99.5),
                }
            else:
                self._spans = {
                    "download": (0.0, p1),
                    "prep": (p1, p2),
                    "anonymize": (p2, p3),
                    "encode": (p3, 99.5),
                }

    def configure_clip(self, clip_seconds: float, expected_bytes: int = 0):
        with self._lock:
            if clip_seconds and clip_seconds > 0:
                self.clip_duration_seconds = max(1.0, float(clip_seconds))
            if expected_bytes and expected_bytes > 0:
                self._initial_expected_bytes = int(expected_bytes)
                self.expected_bytes = int(expected_bytes)
            self._recompute_estimates_locked()
            if self.phase == "download" and self.downloaded_bytes == 0:
                self.download_eta_seconds = self.dl_est
                self.anonymize_eta_seconds = self.anon_est if self.anonymized else 0.0
                self.encode_eta_seconds = (self.prep_est + self.enc_est) if self.anonymized else self.enc_est
                self.eta_seconds = self.download_eta_seconds + self.anonymize_eta_seconds + self.encode_eta_seconds
                self.updated_at = time_module.time()

    def _maybe_persist(self, stage: str, progress: float, force: bool = False):
        if not self._persist_callback:
            return
        now_mono = time_module.monotonic()
        if force or (now_mono - self._last_persist_at) >= 0.45:
            self._last_persist_at = now_mono
            self._persist_callback(stage, round(max(0.0, min(99.5, progress)), 1))

    def start_download(self):
        now_mono = time_module.monotonic()
        with self._lock:
            self.phase = "download"
            self.stage = "Pobieranie materiału z rejestratora"
            self._dl_started_at = now_mono
            self._phase_started_at = now_mono
            self._dl_samples.clear()
            self._dl_samples.append((now_mono, 0))
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog, force=True)

    def on_download_progress(self, fraction: float | None, downloaded_bytes: int,
                             expected_bytes_hint: int = 0, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            if self._dl_started_at is None:
                self._dl_started_at = now_m
                self._dl_samples.append((now_m, 0))
            self.phase = "download"
            self.stage = "Pobieranie materiału z rejestratora"
            self.downloaded_bytes = max(0, int(downloaded_bytes))
            if expected_bytes_hint and expected_bytes_hint > 0:
                if self._initial_expected_bytes <= 0:
                    self._initial_expected_bytes = int(expected_bytes_hint)
                self.expected_bytes = max(self.downloaded_bytes, int(expected_bytes_hint))

            self._dl_samples.append((now_m, self.downloaded_bytes))
            while len(self._dl_samples) > 2 and (now_m - self._dl_samples[0][0]) > 4.0:
                self._dl_samples.popleft()

            elapsed_dl = max(0.001, now_m - self._dl_started_at)
            avg_bps = (self.downloaded_bytes / elapsed_dl) if elapsed_dl >= 0.08 else 0.0
            win_dt = now_m - self._dl_samples[0][0]
            win_db = self.downloaded_bytes - self._dl_samples[0][1]
            win_bps = (win_db / win_dt) if win_dt >= 0.20 and win_db >= 0 else avg_bps
            self.speed_bps = (0.70 * win_bps + 0.30 * avg_bps) if avg_bps > 0 else 0.0

            if fraction is not None:
                eff_fraction = min(1.0, max(0.0, float(fraction)))
                if eff_fraction >= 0.04 and self.downloaded_bytes > 0:
                    projected = int(self.downloaded_bytes / eff_fraction)
                    if self._initial_expected_bytes > 0:
                        blend = min(1.0, eff_fraction / 0.15)
                        self.expected_bytes = max(
                            self.downloaded_bytes,
                            int((1.0 - blend) * self._initial_expected_bytes + blend * projected),
                        )
                    else:
                        self.expected_bytes = max(self.downloaded_bytes, projected)
            else:
                if self.expected_bytes <= 0:
                    self.expected_bytes = max(int(self.clip_duration_seconds * 380_000), self.downloaded_bytes)
                if self.downloaded_bytes >= int(self.expected_bytes * 0.92):
                    self.expected_bytes = int(self.downloaded_bytes * 1.12)
                eff_fraction = min(0.98, self.downloaded_bytes / max(1, self.expected_bytes))

            if eff_fraction >= 1.0:
                rem_dl = 0.0
            elif self.speed_bps > 1024 and self.expected_bytes > self.downloaded_bytes and (elapsed_dl >= 0.25 or eff_fraction >= 0.02):
                raw_dl_eta = max(0.0, (self.expected_bytes - self.downloaded_bytes) / self.speed_bps)
                if elapsed_dl < 1.0:
                    blend = min(1.0, elapsed_dl / 1.0)
                    fallback_dl = max(0.5, self.dl_est - elapsed_dl)
                    rem_dl = (1.0 - blend) * fallback_dl + blend * raw_dl_eta
                else:
                    rem_dl = raw_dl_eta
            elif eff_fraction >= 0.02 and elapsed_dl >= 0.25:
                rate = eff_fraction / elapsed_dl
                rem_dl = max(0.0, (1.0 - eff_fraction) / rate)
            else:
                rem_dl = max(0.5, self.dl_est - elapsed_dl)

            span_start, span_end = self._spans["download"]
            target_prog = span_start + (span_end - span_start) * eff_fraction
            self.progress = max(self.progress, round(min(span_end, target_prog), 1))
            self.download_eta_seconds = max(0.0, rem_dl)
            if self.anonymized:
                self.anonymize_eta_seconds = self.anon_est
                self.encode_eta_seconds = self.prep_est + self.enc_est
            else:
                self.anonymize_eta_seconds = 0.0
                self.encode_eta_seconds = self.enc_est
            self.eta_seconds = self.download_eta_seconds + self.anonymize_eta_seconds + self.encode_eta_seconds
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog)

    def finish_download(self, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            if self._dl_started_at is not None:
                self.download_seconds = max(0.01, now_m - self._dl_started_at)
            if self._proc_started_at is None:
                self._proc_started_at = now_m
            if self.downloaded_bytes > 0:
                self.expected_bytes = self.downloaded_bytes
            self.speed_bps = 0.0
            self.download_eta_seconds = 0.0
            _, span_end = self._spans["download"]
            self.progress = max(self.progress, round(span_end, 1))
            self.updated_at = time_module.time()

    def _begin_stage_locked(self, phase: str, stage_label: str, now_m: float):
        if self._proc_started_at is None:
            self._proc_started_at = now_m
        self.phase = phase
        self.stage = stage_label
        self.speed_bps = 0.0
        self.download_eta_seconds = 0.0
        self._phase_started_at = now_m
        self._stage_samples.clear()
        self._stage_samples.append((now_m, 0.0))
        span_start, _ = self._spans.get(phase, (self.progress, 99.5))
        self.progress = max(self.progress, round(span_start, 1))

    def _remaining_from_fraction_locked(self, frac: float, est_duration: float, now_m: float,
                                        window_sec: float = 6.0) -> float:
        f = min(1.0, max(0.0, frac))
        if f >= 1.0:
            return 0.0
        self._stage_samples.append((now_m, f))
        while len(self._stage_samples) > 2 and (now_m - self._stage_samples[0][0]) > window_sec:
            self._stage_samples.popleft()
        elapsed = max(0.001, now_m - self._phase_started_at)
        if f >= 0.02 and elapsed >= 0.25:
            avg_rate = f / elapsed
            win_dt = now_m - self._stage_samples[0][0]
            win_df = f - self._stage_samples[0][1]
            win_rate = (win_df / win_dt) if win_dt >= 0.30 and win_df > 0 else avg_rate
            live_rate = 0.65 * win_rate + 0.35 * avg_rate
            live_rem = (1.0 - f) / max(1e-6, live_rate)
            blend = min(1.0, f / 0.12)
            est_rem = max(0.2, est_duration * (1.0 - f))
            return max(0.0, (1.0 - blend) * est_rem + blend * live_rem)
        return max(0.2, est_duration - elapsed)

    def start_motion(self, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            self._begin_stage_locked("motion", "Wykrywanie ruchu (tylko alarm)", now_m)
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog, force=True)

    def on_motion_progress(self, fraction: float | None, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            if self.phase != "motion":
                self._begin_stage_locked("motion", "Wykrywanie ruchu (tylko alarm)", now_m)
            f = min(1.0, max(0.0, float(fraction or 0.0)))
            span_start, span_end = self._spans.get("motion", (25.0, 35.0))
            self.progress = max(self.progress, round(span_start + (span_end - span_start) * f, 1))
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog)

    def start_prep(self, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            self._begin_stage_locked("prep", "Przygotowanie materiału HQ do anonimizacji", now_m)
            self.anonymize_eta_seconds = self.anon_est
            self.encode_eta_seconds = self.prep_est + self.enc_est
            self.eta_seconds = self.anonymize_eta_seconds + self.encode_eta_seconds
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog, force=True)

    def on_prep_progress(self, fraction: float, _encoded_sec: float = 0.0, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            if self.phase != "prep":
                self._begin_stage_locked("prep", "Przygotowanie materiału HQ do anonimizacji", now_m)
            f = min(1.0, max(0.0, float(fraction or 0.0)))
            rem_prep = self._remaining_from_fraction_locked(f, self.prep_est, now_m)
            span_start, span_end = self._spans["prep"]
            self.progress = max(self.progress, round(span_start + (span_end - span_start) * f, 1))
            self.anonymize_eta_seconds = self.anon_est
            self.encode_eta_seconds = rem_prep + self.enc_est
            self.eta_seconds = self.anonymize_eta_seconds + self.encode_eta_seconds
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog)

    def start_anonymize(self, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            self._begin_stage_locked("anonymize", "Wykrywanie i zasłanianie głów", now_m)
            self.anonymize_eta_seconds = self.anon_est
            self.encode_eta_seconds = self.enc_est
            self.eta_seconds = self.anonymize_eta_seconds + self.encode_eta_seconds
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog, force=True)

    def on_anonymize_progress(self, fraction: float | None, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            if self.phase != "anonymize":
                self._begin_stage_locked("anonymize", "Wykrywanie i zasłanianie głów", now_m)
            if fraction is None:
                elapsed = max(0.0, now_m - self._phase_started_at)
                rem_anon = max(0.5, self.anon_est - elapsed)
                f = min(0.95, elapsed / max(1.0, self.anon_est))
            else:
                f = min(1.0, max(0.0, float(fraction)))
                rem_anon = self._remaining_from_fraction_locked(f, self.anon_est, now_m, window_sec=8.0)
            span_start, span_end = self._spans["anonymize"]
            self.progress = max(self.progress, round(span_start + (span_end - span_start) * f, 1))
            self.anonymize_eta_seconds = rem_anon
            self.encode_eta_seconds = self.enc_est
            self.eta_seconds = rem_anon + self.enc_est
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog)

    def start_encode(self, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        is_copy = (self.quality == "original" and (self.anonymized or self.fps_choice == "original"))
        label = "Pakowanie kontenera wynikowego" if is_copy else "Kodowanie pliku wynikowego"
        with self._lock:
            self._begin_stage_locked("encode", label, now_m)
            self.anonymize_eta_seconds = 0.0
            self.encode_eta_seconds = self.enc_est
            self.eta_seconds = self.enc_est
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog, force=True)

    def on_encode_progress(self, fraction: float, _encoded_sec: float = 0.0, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            if self.phase != "encode":
                is_copy = (self.quality == "original" and (self.anonymized or self.fps_choice == "original"))
                label = "Pakowanie kontenera wynikowego" if is_copy else "Kodowanie pliku wynikowego"
                self._begin_stage_locked("encode", label, now_m)
            f = min(1.0, max(0.0, float(fraction or 0.0)))
            rem_enc = self._remaining_from_fraction_locked(f, self.enc_est, now_m)
            span_start, span_end = self._spans["encode"]
            self.progress = max(self.progress, round(span_start + (span_end - span_start) * f, 1))
            self.anonymize_eta_seconds = 0.0
            self.encode_eta_seconds = rem_enc
            self.eta_seconds = rem_enc
            self.updated_at = time_module.time()
            stage, prog = self.stage, self.progress
        self._maybe_persist(stage, prog)

    def finish_all(self, now_mono: float | None = None):
        now_m = time_module.monotonic() if now_mono is None else now_mono
        with self._lock:
            if self._proc_started_at is not None:
                self.process_seconds = max(0.01, now_m - self._proc_started_at)
            self.phase = "done"
            self.stage = "Gotowe do pobrania"
            self.progress = 100.0
            self.speed_bps = 0.0
            self.download_eta_seconds = 0.0
            self.anonymize_eta_seconds = 0.0
            self.encode_eta_seconds = 0.0
            self.eta_seconds = 0.0
            self.updated_at = time_module.time()

    def snapshot(self, now: float | None = None) -> dict:
        now_ts = time_module.time() if now is None else now
        with self._lock:
            age = min(1.5, max(0.0, now_ts - self.updated_at))
            dl_eta = max(0.0, self.download_eta_seconds - (age if self.phase == "download" else 0.0))
            anon_eta = (
                max(0.0, self.anonymize_eta_seconds - (age if self.phase == "anonymize" else 0.0))
                if self.anonymized
                else 0.0
            )
            enc_eta = max(0.0, self.encode_eta_seconds - (age if self.phase in ("prep", "encode") else 0.0))
            total_eta = dl_eta + anon_eta + enc_eta
            return {
                "phase": self.phase,
                "stage": self.stage,
                "progress": round(self.progress, 1),
                "downloaded_bytes": self.downloaded_bytes,
                "expected_bytes": self.expected_bytes,
                "speed_bps": round(self.speed_bps, 1),
                "clip_duration_seconds": round(self.clip_duration_seconds, 1),
                "download_eta_seconds": round(dl_eta, 1),
                "anonymize_eta_seconds": round(anon_eta, 1) if self.anonymized else 0.0,
                "encode_eta_seconds": round(enc_eta, 1),
                "eta_seconds": max(0, round(total_eta)),
                "updated_at": self.updated_at,
            }


def update_download_job(job_id: str, **values):
    if not values:
        return
    assignments = ", ".join(f"{column} = ?" for column in values)
    with connect_db() as conn:
        conn.execute(f"UPDATE download_jobs SET {assignments} WHERE id = ?", (*values.values(), job_id))


def job_row(row, now=None):
    now = time_module.time() if now is None else now
    columns = (
        "id", "created_at", "started_at", "finished_at", "dvr_id", "dvr_name", "channel",
        "camera_name", "recording_date", "start_time", "end_time", "filename", "output_format",
        "quality", "fps", "anonymized", "alarm_only", "status", "stage", "progress", "result_name", "error",
        "duration_seconds", "clip_duration_seconds", "downloaded_bytes",
    )
    data = dict(zip(columns[:len(row)], row))
    data["anonymized"] = bool(data["anonymized"])
    data["alarm_only"] = bool(data.get("alarm_only", False))
    data["progress"] = round(float(data["progress"]), 1)
    data["elapsed_seconds"] = round(max(0, (data["finished_at"] or now) - (data["started_at"] or data["created_at"])))
    clip_sec = float(data.get("clip_duration_seconds") or 0.0)
    if clip_sec <= 0:
        clip_sec = estimate_requested_clip_seconds(data.get("filename"), data.get("start_time"), data.get("end_time"))
    data["clip_duration_seconds"] = round(clip_sec, 1)
    data["downloaded_bytes"] = int(data.get("downloaded_bytes") or 0)
    data["expected_bytes"] = data["downloaded_bytes"] if data["status"] == "ready" else 0
    data["speed_bps"] = 0.0
    data["download_eta_seconds"] = 0.0
    data["anonymize_eta_seconds"] = 0.0
    data["encode_eta_seconds"] = 0.0
    return data


class DownloadJobs:
    def __init__(self, workers: int):
        self.workers = workers
        self.queue = Queue()
        self.stop_event = Event()
        self.threads = []
        self.dvr_locks = {}
        self.dvr_locks_guard = Lock()
        self.active_cancels: dict[str, Event] = {}
        self.active_cancels_guard = Lock()
        self.active_trackers: dict[str, DownloadProgressTracker] = {}
        self.active_trackers_guard = Lock()

    def get_live_telemetry(self, job_id: str, now: float | None = None) -> dict | None:
        with self.active_trackers_guard:
            tracker = self.active_trackers.get(job_id)
        return tracker.snapshot(now=now) if tracker is not None else None

    def start(self):
        if self.threads:
            return
        with connect_db() as conn:
            conn.execute("UPDATE download_jobs SET status = 'queued', started_at = NULL, stage = 'Oczekuje po restarcie' WHERE status = 'processing'")
            pending = conn.execute("SELECT id FROM download_jobs WHERE status = 'queued' ORDER BY created_at").fetchall()
        for (job_id,) in pending:
            self.queue.put(job_id)
        self.threads = [Thread(target=self._worker, daemon=True, name=f"download-worker-{number}")
                        for number in range(self.workers)]
        for thread in self.threads:
            thread.start()

    def stop(self):
        self.stop_event.set()
        for _ in self.threads:
            self.queue.put(None)
        for thread in self.threads:
            thread.join(timeout=2)
        self.threads = []

    def enqueue(self, job_id: str):
        self.queue.put(job_id)

    def cancel(self, job_id: str) -> bool:
        with self.active_cancels_guard:
            event = self.active_cancels.get(job_id)
            if event is not None:
                event.set()
                return True
        with connect_db() as conn:
            row = conn.execute("SELECT status FROM download_jobs WHERE id = ?", (job_id,)).fetchone()
            if row and row[0] == "queued":
                conn.execute("UPDATE download_jobs SET status = 'cancelled', stage = 'Anulowane przez użytkownika', finished_at = ? WHERE id = ?",
                             (time_module.time(), job_id))
                conn.commit()
                return True
        return False

    def _dvr_lock(self, dvr_id: int):
        with self.dvr_locks_guard:
            return self.dvr_locks.setdefault(dvr_id, Lock())

    def _worker(self):
        while not self.stop_event.is_set():
            try:
                job_id = self.queue.get(timeout=0.5)
            except Empty:
                continue
            if job_id is None:
                return
            try:
                self._run(job_id)
            except Exception:
                logging.getLogger(__name__).exception("Nieobsłużony błąd zadania pobrania %s", job_id)
            finally:
                self.queue.task_done()

    def _run(self, job_id: str):
        with connect_db() as conn:
            row = conn.execute(
                """SELECT id, dvr_id, channel, recording_date, filename, start_time, end_time,
                          output_format, quality, fps, anonymized, alarm_only, clip_duration_seconds
                   FROM download_jobs WHERE id = ? AND status = 'queued'""",
                (job_id,),
            ).fetchone()
            rates = load_historical_job_rates(conn, row[1]) if row else None
        if not row:
            return
        (_, dvr_id, channel, date, filename, start_time, end_time,
         output_format, quality, fps_choice, anonymized, alarm_only, stored_clip_sec) = row
        recorder_lock = self._dvr_lock(dvr_id)
        if not recorder_lock.acquire(blocking=False):
            # A number of NVRs allow only one archive session at a time.
            # Keep the global worker available for a different recorder.
            update_download_job(job_id, stage="Oczekuje na eksport z tego rejestratora", progress=0)
            self.queue.put(job_id)
            time_module.sleep(0.2)
            return

        cancel_event = Event()
        with self.active_cancels_guard:
            self.active_cancels[job_id] = cancel_event

        def report(stage, progress):
            update_download_job(job_id, stage=stage, progress=round(max(0.0, min(99.5, float(progress))), 1))

        est_clip_sec = float(stored_clip_sec or 0.0) or estimate_requested_clip_seconds(filename, start_time, end_time)
        tracker = DownloadProgressTracker(
            job_id=job_id,
            clip_seconds=est_clip_sec,
            anonymized=bool(anonymized),
            quality=quality,
            fps_choice=fps_choice,
            rates=rates,
            persist_callback=report,
            alarm_only=bool(alarm_only),
        )
        with self.active_trackers_guard:
            self.active_trackers[job_id] = tracker

        started = time_module.time()
        update_download_job(job_id, status="processing", stage="Łączenie z rejestratorem", progress=0.0,
                            started_at=started, error=None, clip_duration_seconds=round(est_clip_sec, 2))

        folder = None
        acquired = False
        try:
            if cancel_event.is_set():
                update_download_job(job_id, status="cancelled", stage="Anulowane przez użytkownika", progress=0,
                                    finished_at=time_module.time(), duration_seconds=time_module.time() - started)
                return
            # The legacy direct endpoint shares this same limiter, so every
            # user together can never make more than two recorder transfers.
            ARCHIVE_JOBS.acquire()
            acquired = True
            folder, result, result_name = build_queued_recording(
                dvr_id, channel, date, filename, start_time, end_time, output_format, quality,
                fps_choice, bool(anonymized), report, is_cancelled=cancel_event.is_set,
                tracker=tracker, alarm_only=bool(alarm_only),
            )
            tracker.finish_all()
            finished = time_module.time()
            update_download_job(
                job_id,
                status="ready",
                stage="Gotowe do pobrania",
                progress=100,
                finished_at=finished,
                duration_seconds=finished - started,
                clip_duration_seconds=round(tracker.clip_duration_seconds, 2),
                download_seconds=round(tracker.download_seconds, 3),
                process_seconds=round(tracker.process_seconds, 3),
                downloaded_bytes=int(tracker.downloaded_bytes),
                result_path=str(result),
                result_name=result_name,
            )
        except ArchiveCancelled:
            if folder:
                shutil.rmtree(folder, ignore_errors=True)
            update_download_job(job_id, status="cancelled", stage="Anulowane przez użytkownika", progress=0,
                                finished_at=time_module.time(), duration_seconds=time_module.time() - started)
        except (ArchiveError, HTTPException, OSError, ValueError) as exc:
            if folder:
                shutil.rmtree(folder, ignore_errors=True)
            detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
            update_download_job(job_id, status="failed", stage="Nie udało się przygotować nagrania", progress=0,
                                finished_at=time_module.time(), duration_seconds=time_module.time() - started,
                                error=detail)
        except Exception as exc:
            if folder:
                shutil.rmtree(folder, ignore_errors=True)
            logging.getLogger(__name__).exception("Nieoczekiwany błąd zadania pobrania %s", job_id)
            update_download_job(job_id, status="failed", stage="Nie udało się przygotować nagrania", progress=0,
                                finished_at=time_module.time(), duration_seconds=time_module.time() - started,
                                error=f"Nieoczekiwany błąd przetwarzania: {type(exc).__name__}: {exc}")
        finally:
            with self.active_trackers_guard:
                self.active_trackers.pop(job_id, None)
            with self.active_cancels_guard:
                self.active_cancels.pop(job_id, None)
            if acquired:
                ARCHIVE_JOBS.release()
            recorder_lock.release()


download_jobs = DownloadJobs(ARCHIVE_JOB_LIMIT)


def prepare_recording(dvr_id, channel, date, filename, start_time, end_time, preview,
                      output_format="avi", quality="original", fps_choice="original", anonymize=False,
                      alarm_only=False):
    if output_format not in ("avi", "mp4") or quality not in ("original", "1080p", "720p", "480p"):
        raise HTTPException(status_code=422, detail="Nieprawidłowy format lub jakość nagrania.")
    if channel < 1:
        raise HTTPException(status_code=422, detail="Numer kanału musi być dodatni.")
    _, ip, port, user, password = get_recording_dvr(dvr_id)
    start_time, end_time = validate_recording_request(date, filename, start_time, end_time)
    if not ARCHIVE_JOBS.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Trwa przygotowywanie innych nagrań. Spróbuj ponownie za chwilę.")
    folder = None
    try:
        # Only device-returned filenames may identify a recording. In particular,
        # never substitute an invented RTSP URL or silently choose another file.
        available = get_recording_files(dvr_id, channel, date)["files"]
        if filename:
            matches = [item for item in available if item["filename"] == filename]
            if not matches:
                raise HTTPException(status_code=404, detail="Wybrany plik nie jest już dostępny w archiwum.")
            recording = Recording.parse(filename)
            if recording.channel != channel:
                raise HTTPException(status_code=422, detail="Plik nie należy do wybranej kamery.")
            selections = [(recording, recording.start, recording.end)]
        else:
            begin = datetime.fromisoformat(f"{date}T{start_time}")
            finish = datetime.fromisoformat(f"{date}T{end_time}")
            selections = []
            for item in available:
                recording = Recording.parse(item["filename"])
                if recording.channel != channel:
                    continue
                left, right = max(begin, recording.start), min(finish, recording.end)
                if left < right:
                    selections.append((recording, left, right))
            selections.sort(key=lambda selection: selection[1])
            # Search can return more than one stream for the same period. Pick
            # the first available stream and never duplicate an overlap.
            unique = []
            covered_until = begin
            for recording, left, right in selections:
                left = max(left, covered_until)
                if left < right:
                    unique.append((recording, left, right))
                    covered_until = right
            selections = unique
        if not selections:
            raise HTTPException(status_code=404, detail="Brak nagrań w wybranym zakresie.")
        if preview:
            limit = max(1, min(300, int(os.environ.get("ARCHIVE_PREVIEW_SECONDS", "60"))))
            recording, left, right = selections[0]
            selections = [(recording, left, min(right, left + timedelta(seconds=limit)))]
        scratch = Path("data/archive-tmp")
        scratch.mkdir(parents=True, exist_ok=True)
        folder = Path(tempfile.mkdtemp(prefix="recording-", dir=scratch))
        source = folder / "source.video"
        codec, fps, count = save_video(ip, port, user, password, selections, source)
        target_fps = float(fps_choice) if fps_choice in ("15", "10") else None
        eff_fps = target_fps if (target_fps and target_fps < fps) else fps
        suffix = "mp4" if preview else output_format
        result = folder / f"recording.{suffix}"
        current_input, current_codec, current_is_container = source, codec, False
        if alarm_only and not preview:
            alarm_input = folder / "alarm-input.mp4"
            convert_video(current_input, alarm_input, current_codec, fps, quality="original",
                          source_is_container=current_is_container)
            alarm_filtered = folder / "alarm-filtered.mp4"
            filter_motion_video(alarm_input, alarm_filtered)
            current_input, current_codec, current_is_container = alarm_filtered, "h264", True
        if anonymize:
            # Never downscale before detecting faces. The full recorder
            # archive (or motion-filtered segments) is wrapped first, then
            # masked, and only then converted to the quality requested for download.
            detector_input = folder / "detector-input.mp4"
            convert_video(current_input, detector_input, current_codec, fps, quality="original",
                          source_is_container=current_is_container,
                          target_fps=target_fps if (target_fps and target_fps < fps) else None)
            masked = folder / "masked.mp4"
            anonymize_faces(detector_input, masked)
            convert_video(masked, result, "h264", eff_fps, preview=preview, quality=quality, source_is_container=True)
        else:
            convert_video(current_input, result, current_codec, fps, preview=preview, quality=quality,
                          source_is_container=current_is_container,
                          target_fps=target_fps if (target_fps and target_fps < fps) else None)
        headers = {"Cache-Control": "no-store", "X-Archive-Audio": "none"}
        if preview:
            headers["X-Preview-Seconds"] = str(round(count / fps, 2))
        alarm_suffix = "-alarm" if (alarm_only and not preview) else ""
        return FileResponse(
            result, media_type="video/mp4" if suffix == "mp4" else "video/x-msvideo",
            filename=(f"nvr-{dvr_id}-ch-{channel}-"
                      f"{selections[0][1]:%Y-%m-%d_%H-%M-%S}_{selections[-1][2]:%H-%M-%S}{alarm_suffix}.{suffix}"),
            content_disposition_type="inline" if preview else "attachment",
            headers=headers,
            background=BackgroundTask(shutil.rmtree, folder, ignore_errors=True),
        )
    except HTTPException:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)
        raise
    except (ArchiveError, OSError, ValueError) as exc:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)
        if isinstance(exc, ArchiveError):
            detail = str(exc)
        elif isinstance(exc, TimeoutError):
            detail = "Przekroczono czas oczekiwania na rejestrator. Spróbuj ponownie."
        else:
            detail = "Błąd połączenia lub przetwarzania archiwum."
        logging.getLogger(__name__).warning("Archive operation failed: %s (errno=%s)",
                                           type(exc).__name__, getattr(exc, "errno", None),
                                           exc_info=not isinstance(exc, ArchiveError))
        raise HTTPException(status_code=502, detail=detail) from exc
    finally:
        ARCHIVE_JOBS.release()


def build_queued_recording(dvr_id, channel, date, filename, start_time, end_time,
                           output_format, quality, fps_choice, anonymize, report,
                           is_cancelled=None, tracker: DownloadProgressTracker | None = None,
                           alarm_only: bool = False):
    """Prepare one persisted queue item; the worker owns the temporary folder."""
    if output_format not in ("avi", "mp4") or quality not in ("original", "1080p", "720p", "480p"):
        raise HTTPException(status_code=422, detail="Nieprawidłowy format lub jakość nagrania.")
    _, ip, port, user, password = get_recording_dvr(dvr_id)
    start_time, end_time = validate_recording_request(date, filename, start_time, end_time)
    hikvision = is_hikvision_nvr(ip, user, password)
    available = []
    if hikvision:
        hikvision_selections = select_hikvision_recordings(ip, user, password, channel, date,
                                                            filename, start_time, end_time)
        selections = []
        selection = hikvision_selections[0]
        actual_clip_sec = max(1.0, (selection["end"] - selection["start"]).total_seconds())
        expected_bytes = hikvision_expected_bytes_from_uri(selection["playback_uri"])
    else:
        hikvision_selections = []
        available = get_recording_files(dvr_id, channel, date)["files"]
        if filename:
            matches = [item for item in available if item["filename"] == filename]
            if not matches:
                raise HTTPException(status_code=404, detail="Wybrany plik nie jest już dostępny w archiwum.")
            recording = Recording.parse(filename)
            if recording.channel != channel:
                raise HTTPException(status_code=422, detail="Plik nie należy do wybranej kamery.")
            selections = [(recording, recording.start, recording.end)]
        else:
            begin = datetime.fromisoformat(f"{date}T{start_time}")
            finish = datetime.fromisoformat(f"{date}T{end_time}")
            selections = []
            for item in available:
                recording = Recording.parse(item["filename"])
                if recording.channel != channel:
                    continue
                left, right = max(begin, recording.start), min(finish, recording.end)
                if left < right:
                    selections.append((recording, left, right))
            selections.sort(key=lambda selection: selection[1])
            unique, covered_until = [], begin
            for recording, left, right in selections:
                left = max(left, covered_until)
                if left < right:
                    unique.append((recording, left, right))
                    covered_until = right
            selections = unique
        if not selections:
            raise HTTPException(status_code=404, detail="Brak nagrań w wybranym zakresie.")
        actual_clip_sec = max(
            1.0,
            sum(max(0.0, (right - left).total_seconds()) for _, left, right in selections),
        )
        expected_bytes = estimate_quvii_selection_bytes(selections, available)

    if tracker is not None:
        tracker.configure_clip(actual_clip_sec, expected_bytes)

    scratch = Path("data/archive-jobs")
    scratch.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="download-", dir=scratch))
    if tracker is not None:
        tracker.work_dir = folder
    try:
        source = folder / ("source.mp4" if hikvision else "source.video")
        if tracker is not None:
            tracker.start_download()
        else:
            report("Pobieranie materiału z rejestratora", 0)
        if hikvision:
            selection = hikvision_selections[0]
            codec, fps, _ = hikvision_download_video(
                ip,
                user,
                password,
                selection["playback_uri"],
                source,
                is_cancelled=is_cancelled,
                progress_callback=(
                    (lambda got, exp: tracker.on_download_progress(None, got, exp))
                    if tracker is not None
                    else None
                ),
            )
            selection_start, selection_end = selection["start"], selection["end"]
        else:
            codec, fps, _ = save_video(
                ip,
                port,
                user,
                password,
                selections,
                source,
                is_cancelled=is_cancelled,
                progress_callback=(
                    (lambda frac, got, _done_s, _tot_s: tracker.on_download_progress(frac, got))
                    if tracker is not None
                    else None
                ),
            )
            selection_start, selection_end = selections[0][1], selections[-1][2]
        if tracker is not None:
            tracker.finish_download()
        if is_cancelled and is_cancelled():
            raise ArchiveCancelled("Pobieranie materiału zostało anulowane przez użytkownika.")
        target_fps = float(fps_choice) if fps_choice in ("15", "10") else None
        eff_fps = target_fps if (target_fps and target_fps < fps) else fps
        current_input, current_codec, current_is_container = source, codec, hikvision
        motion_sec = actual_clip_sec
        if alarm_only:
            if not current_is_container:
                alarm_input = folder / "alarm-input.mp4"
                report("Przygotowanie materiału do detekcji ruchu", 25)
                convert_video(
                    current_input,
                    alarm_input,
                    current_codec,
                    fps,
                    quality="original",
                    source_is_container=False,
                    expected_duration_sec=actual_clip_sec,
                    is_cancelled=is_cancelled,
                )
                if is_cancelled and is_cancelled():
                    raise ArchiveCancelled("Pobieranie materiału zostało anulowane przez użytkownika.")
            else:
                alarm_input = current_input
            alarm_filtered = folder / "alarm-filtered.mp4"
            if tracker is not None:
                tracker.start_motion()
            else:
                report("Wykrywanie ruchu (tylko alarm)", 28)
            motion_sec, _, _ = filter_motion_video(
                alarm_input,
                alarm_filtered,
                progress_callback=(
                    tracker.on_motion_progress
                    if tracker is not None
                    else (lambda fraction: report("Wykrywanie ruchu (tylko alarm)", 28 + (fraction or 0) * 12))
                ),
                is_cancelled=is_cancelled,
            )
            if is_cancelled and is_cancelled():
                raise ArchiveCancelled("Pobieranie materiału zostało anulowane przez użytkownika.")
            current_input, current_codec, current_is_container = alarm_filtered, codec, True
        detector_input = folder / "detector-input.mp4"
        if anonymize:
            if tracker is not None:
                tracker.start_prep()
            else:
                report("Przygotowanie materiału HQ do anonimizacji", 30)
            convert_video(
                current_input,
                detector_input,
                current_codec,
                fps,
                quality="original",
                source_is_container=current_is_container,
                target_fps=target_fps if (target_fps and target_fps < fps) else None,
                progress_callback=tracker.on_prep_progress if tracker is not None else None,
                expected_duration_sec=motion_sec,
                is_cancelled=is_cancelled,
            )
            if is_cancelled and is_cancelled():
                raise ArchiveCancelled("Pobieranie materiału zostało anulowane przez użytkownika.")
            masked = folder / "masked.mp4"
            if tracker is not None:
                tracker.start_anonymize()
            else:
                report("Wykrywanie i zasłanianie głów", 35)
            anonymize_faces(
                detector_input,
                masked,
                tracker.on_anonymize_progress
                if tracker is not None
                else (lambda fraction: report("Wykrywanie i zasłanianie głów", 35 + (fraction or 0) * 52)),
                is_cancelled=is_cancelled,
            )
            if is_cancelled and is_cancelled():
                raise ArchiveCancelled("Pobieranie materiału zostało anulowane przez użytkownika.")
            if tracker is not None:
                tracker.start_encode()
            else:
                report("Kodowanie pliku wynikowego", 88)
            input_file, input_codec, input_is_container = masked, "h264", True
        else:
            input_file, input_codec, input_is_container = current_input, current_codec, current_is_container
            if tracker is not None:
                tracker.start_encode()
            else:
                report("Kodowanie pliku wynikowego", 85)
        result = folder / f"recording.{output_format}"
        convert_video(
            input_file,
            result,
            input_codec,
            eff_fps,
            quality=quality,
            source_is_container=input_is_container,
            target_fps=target_fps if (not anonymize and target_fps and target_fps < fps) else None,
            progress_callback=tracker.on_encode_progress if tracker is not None else None,
            expected_duration_sec=motion_sec,
            is_cancelled=is_cancelled,
        )
        alarm_suffix = "-alarm" if alarm_only else ""
        result_name = (f"nvr-{dvr_id}-kamera-{channel}-{selection_start:%Y-%m-%d_%H-%M-%S}_"
                       f"{selection_end:%H-%M-%S}{alarm_suffix}.{output_format}")
        return folder, result, result_name
    except Exception:
        shutil.rmtree(folder, ignore_errors=True)
        raise


@app.get("/api/recordings/download")
def download_recording(
    dvr_id: int, channel: int, date: str, filename: str | None = None,
    start_time: str | None = None, end_time: str | None = None,
    format: Literal["avi", "mp4"] = "avi",
    quality: Literal["original", "1080p", "720p", "480p"] = "original",
    fps: Literal["original", "15", "10"] = "original",
    anonymize: bool = False,
    alarm_only: bool = False,
):
    return prepare_recording(dvr_id, channel, date, filename, start_time, end_time, False,
                             output_format=format, quality=quality, fps_choice=fps,
                             anonymize=anonymize, alarm_only=alarm_only)


@app.post("/api/download-jobs")
def create_download_job(payload: DownloadJobRequest, request: Request):
    owner_id = download_owner(request)
    if payload.channel < 1:
        raise HTTPException(status_code=422, detail="Numer kanału musi być dodatni.")
    start_time, end_time = validate_recording_request(payload.date, payload.filename,
                                                       payload.start_time, payload.end_time)
    clip_seconds = estimate_requested_clip_seconds(payload.filename, start_time, end_time)
    with connect_db() as conn:
        dvr = conn.execute("SELECT name FROM dvrs WHERE id = ?", (payload.dvr_id,)).fetchone()
        if not dvr:
            raise HTTPException(status_code=404, detail="Nie znaleziono rejestratora.")
        channel_row = conn.execute("SELECT name FROM channels WHERE dvr_id = ? AND channel_number = ?",
                                   (payload.dvr_id, payload.channel)).fetchone()
        camera_name = (channel_row[0] if channel_row and channel_row[0]
                       else f"Kamera {payload.channel}")
        job_id, created = uuid4().hex, time_module.time()
        conn.execute('''INSERT INTO download_jobs
                     (id, owner_id, created_at, dvr_id, dvr_name, channel, camera_name, recording_date,
                      start_time, end_time, filename, output_format, quality, fps, anonymized, alarm_only, status, stage,
                      progress, clip_duration_seconds)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 'Oczekuje w kolejce', 0, ?)''',
                     (job_id, owner_id, created, payload.dvr_id, dvr[0], payload.channel, camera_name,
                      payload.date, start_time, end_time, payload.filename, payload.format, payload.quality,
                      payload.fps, int(payload.anonymize), int(payload.alarm_only), round(clip_seconds, 2)))
    download_jobs.enqueue(job_id)
    return {"id": job_id, "status": "queued"}


def load_owned_job(job_id: str, owner_id: str):
    columns = ("id, created_at, started_at, finished_at, dvr_id, dvr_name, channel, camera_name, recording_date, "
               "start_time, end_time, filename, output_format, quality, fps, anonymized, alarm_only, status, stage, progress, "
               "result_name, error, duration_seconds, clip_duration_seconds, downloaded_bytes")
    with connect_db() as conn:
        row = conn.execute(f"SELECT {columns} FROM download_jobs WHERE id = ? AND owner_id = ?", (job_id, owner_id)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono zadania pobrania.")
    return row


@app.get("/api/download-jobs")
def list_download_jobs(request: Request):
    owner_id = download_owner(request)
    now = time_module.time()
    columns = ("id, created_at, started_at, finished_at, dvr_id, dvr_name, channel, camera_name, recording_date, "
               "start_time, end_time, filename, output_format, quality, fps, anonymized, alarm_only, status, stage, progress, "
               "result_name, error, duration_seconds, clip_duration_seconds, downloaded_bytes")
    with connect_db() as conn:
        rows = conn.execute(
            f"SELECT {columns} FROM download_jobs WHERE owner_id = ? ORDER BY created_at DESC LIMIT 100",
            (owner_id,),
        ).fetchall()
        pending_rows = conn.execute(
            """SELECT id, dvr_id, status, created_at, started_at, filename, start_time, end_time,
                      quality, fps, anonymized, clip_duration_seconds, progress
               FROM download_jobs
               WHERE status IN ('processing', 'queued')
               ORDER BY created_at ASC"""
        ).fetchall()
        rates_cache: dict[int | None, dict[str, float]] = {None: load_historical_job_rates(conn)}

        def rates_for_dvr(did: int) -> dict[str, float]:
            if did not in rates_cache:
                rates_cache[did] = load_historical_job_rates(conn, did)
            return rates_cache[did]

        active_info: dict[str, dict] = {}
        worker_slots: list[float] = []
        dvr_free_at: dict[int, float] = {}
        queued_rows = []

        for (jid, did, st, c_at, s_at, fname, st_time, et_time, qual, fps_c, anon, clip_s, prog) in pending_rows:
            if st == "processing":
                live = download_jobs.get_live_telemetry(jid, now=now)
                if live is not None:
                    rem_eta = float(live["eta_seconds"])
                    active_info[jid] = live
                else:
                    eff_clip = float(clip_s or 0.0) or estimate_requested_clip_seconds(fname, st_time, et_time)
                    ests = estimate_job_stage_durations(eff_clip, bool(anon), qual, fps_c, rates_for_dvr(did))
                    elapsed = max(0.0, now - float(s_at or c_at))
                    frac_done = min(0.99, max(0.0, float(prog or 0.0) / 100.0))
                    rem_from_prog = ests["total"] * (1.0 - frac_done) if frac_done > 0.02 else max(0.5, ests["total"] - elapsed)
                    rem_eta = max(0.0, rem_from_prog)
                    active_info[jid] = {
                        "phase": "processing",
                        "progress": round(float(prog or 0.0), 1),
                        "clip_duration_seconds": round(eff_clip, 1),
                        "download_eta_seconds": round(min(rem_eta, ests["download"] * (1.0 - frac_done)), 1),
                        "anonymize_eta_seconds": round(ests["anonymize"] * (1.0 - frac_done), 1) if bool(anon) else 0.0,
                        "encode_eta_seconds": round(ests["encode"] * (1.0 - frac_done), 1),
                        "eta_seconds": round(rem_eta),
                        "speed_bps": 0.0,
                        "updated_at": now,
                    }
                worker_slots.append(rem_eta)
                dvr_free_at[did] = max(dvr_free_at.get(did, 0.0), rem_eta)
            elif st == "queued":
                queued_rows.append((jid, did, fname, st_time, et_time, qual, fps_c, anon, clip_s))

        while len(worker_slots) < ARCHIVE_JOB_LIMIT:
            worker_slots.append(0.0)

        queued_info: dict[str, dict] = {}
        for pos, (jid, did, fname, st_time, et_time, qual, fps_c, anon, clip_s) in enumerate(queued_rows, start=1):
            eff_clip = float(clip_s or 0.0) or estimate_requested_clip_seconds(fname, st_time, et_time)
            ests = estimate_job_stage_durations(eff_clip, bool(anon), qual, fps_c, rates_for_dvr(did))
            worker_slots.sort()
            wait_sec = max(worker_slots[0], dvr_free_at.get(did, 0.0))
            finish_sec = wait_sec + ests["total"]
            worker_slots[0] = finish_sec
            dvr_free_at[did] = finish_sec
            queued_info[jid] = {
                "phase": "queued",
                "queue_position": pos,
                "queue_wait_seconds": max(0, round(wait_sec)),
                "clip_duration_seconds": round(eff_clip, 1),
                "download_eta_seconds": round(ests["download"], 1),
                "anonymize_eta_seconds": round(ests["anonymize"], 1) if bool(anon) else 0.0,
                "encode_eta_seconds": round(ests["prep"] + ests["encode"], 1),
                "eta_seconds": max(1, round(finish_sec)),
            }

    jobs = [job_row(row, now=now) for row in rows]
    for job in jobs:
        if job["status"] == "processing":
            live = active_info.get(job["id"]) or download_jobs.get_live_telemetry(job["id"], now=now)
            if live:
                for key in (
                    "phase", "stage", "progress", "downloaded_bytes", "expected_bytes",
                    "speed_bps", "clip_duration_seconds", "download_eta_seconds",
                    "anonymize_eta_seconds", "encode_eta_seconds", "eta_seconds", "updated_at",
                ):
                    if key in live and live[key] is not None:
                        job[key] = live[key]
            if not job["anonymized"]:
                job["anonymize_eta_seconds"] = 0.0
        elif job["status"] == "queued":
            qinfo = queued_info.get(job["id"])
            if qinfo:
                job.update(qinfo)
            else:
                job["queue_position"] = 1
                job["queue_wait_seconds"] = 0
                job["eta_seconds"] = 5
            if not job["anonymized"]:
                job["anonymize_eta_seconds"] = 0.0
    return {"jobs": jobs, "concurrency": ARCHIVE_JOB_LIMIT, "server_time": now}


@app.get("/api/download-jobs/{job_id}/file")
def download_job_file(job_id: str, request: Request):
    owner_id = download_owner(request)
    db_user = _current_db_user(request)
    cfg = security_store.get_raw_config()
    with connect_db() as conn:
        row = conn.execute(
            """SELECT status, result_path, result_name, dvr_id, dvr_name, channel,
                      camera_name, recording_date, start_time, end_time, anonymized
               FROM download_jobs WHERE id = ? AND owner_id = ?""",
            (job_id, owner_id),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono zadania pobrania.")
    (
        status,
        result_path,
        result_name,
        dvr_id,
        dvr_name,
        channel,
        camera_name,
        rec_date,
        start_time,
        end_time,
        anonymized,
    ) = row
    if status != "ready" or not result_path or not Path(result_path).is_file():
        raise HTTPException(status_code=409, detail="Plik nie jest jeszcze gotowy.")

    if cfg["enabled"] and db_user:
        if db_user["role"] in ANONYMIZED_ONLY_ROLES and not bool(anonymized):
            raise HTTPException(
                status_code=403,
                detail="Twoja rola pozwala wyłącznie na pobieranie zanonimizowanych nagrań.",
            )
        if db_user["role"] in {"guest", "user"}:
            allowed, err = security_store.consume_download_permission(user=db_user, job_id=job_id)
            if not allowed:
                raise HTTPException(status_code=403, detail=err)

    actor_label = db_user["email"] if db_user else (owner_id or "local")
    _audit_event(
        code="RECORDING_DOWNLOADED",
        title="Pobrano nagranie",
        message=(
            f"{actor_label} pobrał plik {result_name or job_id} "
            f"({dvr_name} / {camera_name}, {rec_date} {start_time}-{end_time}, "
            f"anonimizowane={'tak' if anonymized else 'nie'})."
        ),
        detail=f"job_id={job_id} ip={request.client.host if request.client else ''}",
        device_id=int(dvr_id),
        device_name=str(dvr_name),
        channel=int(channel),
    )
    return FileResponse(result_path, filename=result_name, media_type="application/octet-stream",
                        headers={"Cache-Control": "no-store"})


@app.post("/api/download-jobs/{job_id}/cancel")
def cancel_download_job(job_id: str, request: Request):
    owner_id = download_owner(request)
    with connect_db() as conn:
        row = conn.execute("SELECT owner_id, status FROM download_jobs WHERE id = ?", (job_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Nie znaleziono zadania pobrania.")
    if row[0] != owner_id and not is_admin(request):
        raise HTTPException(status_code=403, detail="Brak uprawnień do anulowania tego zadania.")
    if row[1] in ("ready", "failed", "cancelled"):
        return {"status": row[1], "message": "Zadanie już zakończone."}
    download_jobs.cancel(job_id)
    return {"status": "cancelling", "id": job_id}


def _normalize_thumb_time(value: str | None) -> str:
    raw = (value or "12:00:00").strip()
    if re.fullmatch(r"\d{2}:\d{2}", raw):
        raw = f"{raw}:00"
    try:
        parsed = datetime.strptime(raw, "%H:%M:%S")
        return parsed.strftime("%H:%M:%S")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Nieprawidłowy format godziny miniatury.") from exc


def _channel_thumbnail_identity(dvr_id: int, channel: int) -> str:
    channel_name = ""
    cam_ip = ""
    remote_id = ""
    try:
        with connect_db() as conn:
            ch_row = conn.execute(
                "SELECT name FROM channels WHERE dvr_id = ? AND channel_number = ?",
                (dvr_id, channel),
            ).fetchone()
            if ch_row and ch_row[0]:
                channel_name = str(ch_row[0])
            cam_row = conn.execute(
                "SELECT cam_ip, remoteid FROM nvr_channel_cameras WHERE dvr_id = ? AND channel_number = ?",
                (dvr_id, channel),
            ).fetchone()
            if cam_row:
                cam_ip = str(cam_row[0] or "")
                remote_id = str(cam_row[1] or "")
    except sqlite3.Error:
        pass
    token = f"{dvr_id}:{channel}:{channel_name}:{cam_ip}:{remote_id}"
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def _capture_live_channel_jpeg(dvr_id: int, channel: int) -> tuple[bytes, str]:
    resp = endpoint_nvr_channel_thumbnail(dvr_id, channel)
    return bytes(resp.body), datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _pick_closest_segment(segments: list[tuple[object, datetime, datetime]],
                          wanted_dt: datetime) -> tuple[object, datetime] | None:
    """Pick the recording segment covering wanted_dt (or closest to it on that day)."""
    best = None
    best_distance = float("inf")
    for payload_obj, seg_start, seg_end in segments:
        if seg_end <= seg_start:
            continue
        if seg_start <= wanted_dt <= seg_end:
            # Prefer at least 4s margin before segment end so a full GOP is available
            safe_dt = max(seg_start, min(wanted_dt, seg_end - timedelta(seconds=4)))
            # If wanted_dt sits at the very tail (<2s) of an hourly segment, check if a better segment starts right after
            tail_gap = (seg_end - wanted_dt).total_seconds()
            dist = 0.5 if tail_gap < 2.0 else 0.0
            if dist < best_distance:
                best_distance = dist
                best = (payload_obj, safe_dt)
        elif wanted_dt < seg_start:
            dist = (seg_start - wanted_dt).total_seconds()
            if dist < best_distance:
                best_distance = dist
                best = (payload_obj, seg_start)
        else:
            dist = (wanted_dt - seg_end).total_seconds()
            if dist < best_distance:
                best_distance = dist
                best = (payload_obj, max(seg_start, seg_end - timedelta(seconds=5)))
    return best


def _extract_hikvision_archive_jpeg(ip: str, user: str, password: str,
                                    segment: dict, target_dt: datetime) -> tuple[bytes, datetime]:
    binary = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")
    if not binary:
        raise ArchiveError("Brak FFmpeg na serwerze do wygenerowania miniatury.")
    snap_start = max(segment["start"], min(target_dt, segment["end"] - timedelta(seconds=4)))
    snap_end = min(segment["end"], snap_start + timedelta(seconds=8))
    if snap_end <= snap_start:
        snap_start, snap_end = segment["start"], segment["end"]
    constrained_uri = hikvision_playback_uri_for_span(segment["playback_uri"], snap_start, snap_end)

    url = f"http://{ip}/ISAPI/ContentMgmt/download"
    password_manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
    password_manager.add_password(None, url, user, password)
    opener = urllib.request.build_opener(
        urllib.request.HTTPDigestAuthHandler(password_manager),
        urllib.request.HTTPBasicAuthHandler(password_manager),
    )
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<downloadRequest version="1.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
        f"<playbackURI>{html.escape(constrained_uri)}</playbackURI>"
        "</downloadRequest>"
    ).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/xml; charset=utf-8"}, method="POST"
    )
    scratch = Path("data/archive-tmp")
    scratch.mkdir(parents=True, exist_ok=True)
    tmp_path = Path(tempfile.mktemp(prefix="thumb-hik-", suffix=".mp4", dir=scratch))
    try:
        total = 0
        with opener.open(req, timeout=12) as response, tmp_path.open("wb") as out:
            while total < 1536 * 1024:
                chunk = response.read(131072)
                if not chunk:
                    break
                out.write(chunk)
                total += len(chunk)
        if total == 0:
            raise ArchiveError("Hikvision nie zwrócił danych miniatury.")
        proc = subprocess.run(
            [
                binary, "-hide_banner", "-loglevel", "error", "-nostdin",
                "-i", str(tmp_path),
                "-frames:v", "1",
                "-vf", "scale='min(640,iw)':-2",
                "-q:v", "4",
                "-f", "image2", "-vcodec", "mjpeg", "pipe:1",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.startswith(b"\xff\xd8"):
            raise ArchiveError("Nie udało się zdekodować miniatury z Hikvision.")
        return proc.stdout, snap_start
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        raise ArchiveError("Nie udało się pobrać klatki z archiwum Hikvision.") from exc
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def _try_capture_archive_jpeg_for_date(dvr_id: int, ip: str, port: int, user: str, password: str,
                                       hikvision: bool, channel: int, date_str: str,
                                       target_time_str: str) -> tuple[bytes, str] | None:
    wanted_dt = datetime.fromisoformat(f"{date_str}T{target_time_str}")
    if hikvision:
        day_start = datetime.strptime(date_str, "%Y-%m-%d")
        raw_segments = hikvision_search_recordings(ip, user, password, channel, day_start, day_start + timedelta(days=1))
        candidates = [(seg, seg["start"], seg["end"]) for seg in raw_segments]
        picked = _pick_closest_segment(candidates, wanted_dt)
        if not picked:
            return None
        seg, snap_dt = picked
        jpeg, captured_dt = _extract_hikvision_archive_jpeg(ip, user, password, seg, snap_dt)
        return jpeg, captured_dt.strftime("%Y-%m-%d %H:%M:%S")

    files = get_recording_files(dvr_id, channel, date_str).get("files") or []
    candidates = []
    for item in files:
        try:
            rec = Recording.parse(item["filename"])
            if rec.channel == channel:
                candidates.append((rec, rec.start, rec.end))
        except ArchiveError:
            continue
    picked = _pick_closest_segment(candidates, wanted_dt)
    if not picked:
        return None
    rec, snap_dt = picked
    recorder_lock = download_jobs._dvr_lock(dvr_id)
    if not recorder_lock.acquire(blocking=False):
        # Recorder is currently busy streaming a full recording export; avoid competing binary sessions.
        return None
    try:
        jpeg, captured_dt = extract_archive_jpeg(ip, port, user, password, rec, snap_dt)
        return jpeg, captured_dt.strftime("%Y-%m-%d %H:%M:%S")
    finally:
        recorder_lock.release()


def _prune_old_orientation_thumbnails(max_age_seconds: int = 14 * 86400) -> None:
    if not CAMERA_THUMB_DIR.exists():
        return
    cutoff = time_module.time() - max_age_seconds
    for item in CAMERA_THUMB_DIR.iterdir():
        try:
            if item.is_file() and item.stat().st_mtime < cutoff:
                item.unlink()
        except OSError:
            pass


@app.get("/api/recordings/orientation-thumbnail")
def recording_orientation_thumbnail(
    dvr_id: int,
    channel: int,
    mode: Literal["auto_noon", "custom", "live"] = "auto_noon",
    date: str | None = None,
    time: str = "12:00",
    hint_date: str | None = None,
    force: bool = False,
):
    """Return a single static orientation JPEG identifying the camera's location (no video preview)."""
    if channel < 1:
        raise HTTPException(status_code=422, detail="Numer kanału musi być dodatni.")
    target_time_str = "12:00:00" if mode == "auto_noon" else _normalize_thumb_time(time)
    custom_date = (date or "").strip() or None
    if custom_date is not None:
        try:
            datetime.strptime(custom_date, "%Y-%m-%d")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Nieprawidłowy format daty miniatury.") from exc
    valid_hint_date = None
    if hint_date:
        try:
            datetime.strptime(hint_date.strip(), "%Y-%m-%d")
            valid_hint_date = hint_date.strip()
        except ValueError:
            valid_hint_date = None

    now_local = datetime.now()
    target_tod = datetime.strptime(target_time_str, "%H:%M:%S").time()
    passed_today = (now_local.time() >= (datetime.combine(now_local.date(), target_tod) + timedelta(minutes=2)).time())
    today_str = now_local.strftime("%Y-%m-%d")
    yesterday_str = (now_local - timedelta(days=1)).strftime("%Y-%m-%d")
    default_bucket = today_str if passed_today else yesterday_str

    identity = _channel_thumbnail_identity(dvr_id, channel)
    CAMERA_THUMB_DIR.mkdir(parents=True, exist_ok=True)
    if mode == "live":
        cache_stem = f"nvr_{dvr_id}_ch_{channel}_{identity}_live"
        max_cache_age = 15.0
    elif mode == "custom":
        day_token = custom_date or default_bucket
        time_token = target_time_str.replace(":", "")
        cache_stem = f"nvr_{dvr_id}_ch_{channel}_{identity}_custom_{day_token}_{time_token}"
        max_cache_age = 86400.0
    else:
        cache_stem = f"nvr_{dvr_id}_ch_{channel}_{identity}_noon_{default_bucket}"
        max_cache_age = 86400.0

    jpg_path = CAMERA_THUMB_DIR / f"{cache_stem}.jpg"
    meta_path = CAMERA_THUMB_DIR / f"{cache_stem}.json"

    if not force and jpg_path.is_file() and meta_path.is_file():
        try:
            age = time_module.time() - jpg_path.stat().st_mtime
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            effective_ttl = 300.0 if (mode != "live" and meta.get("source") == "live") else max_cache_age
            if age <= effective_ttl:
                jpeg_bytes = jpg_path.read_bytes()
                if jpeg_bytes.startswith(b"\xff\xd8"):
                    return Response(
                        content=jpeg_bytes,
                        media_type="image/jpeg",
                        headers={
                            "Cache-Control": "no-store",
                            "X-Thumb-Source": str(meta.get("source") or "archive"),
                            "X-Thumb-Timestamp": str(meta.get("captured_at") or ""),
                            "X-Thumb-Fallback": "1" if meta.get("fallback") else "0",
                        },
                    )
        except (OSError, ValueError):
            pass

    if mode == "live":
        try:
            jpeg_bytes, captured_str = _capture_live_channel_jpeg(dvr_id, channel)
            source_kind, used_fallback = "live", False
        except Exception:
            _, ip, port, user, password = get_recording_dvr(dvr_id)
            hik = is_hikvision_nvr(ip, user, password)
            arch = None
            for d_candidate in dict.fromkeys(filter(None, [today_str, yesterday_str, valid_hint_date])):
                try:
                    arch = _try_capture_archive_jpeg_for_date(
                        dvr_id, ip, port, user, password, hik, channel, d_candidate, "12:00:00"
                    )
                    if arch:
                        break
                except Exception:
                    continue
            if not arch:
                raise HTTPException(status_code=502, detail="Brak obrazu na żywo oraz brak nagrań dla tej kamery.")
            jpeg_bytes, captured_str = arch
            source_kind, used_fallback = "archive", True
    else:
        _, ip, port, user, password = get_recording_dvr(dvr_id)
        hik = is_hikvision_nvr(ip, user, password)
        if mode == "custom" and custom_date:
            date_candidates = [custom_date]
        else:
            ordered = [today_str, yesterday_str] if passed_today else [yesterday_str, today_str]
            if valid_hint_date:
                ordered.append(valid_hint_date)
            date_candidates = list(dict.fromkeys(ordered))

        arch = None
        for d_candidate in date_candidates:
            try:
                arch = _try_capture_archive_jpeg_for_date(
                    dvr_id, ip, port, user, password, hik, channel, d_candidate, target_time_str
                )
                if arch:
                    break
            except Exception:
                continue

        if arch:
            jpeg_bytes, captured_str = arch
            source_kind, used_fallback = "archive", False
        else:
            try:
                jpeg_bytes, captured_str = _capture_live_channel_jpeg(dvr_id, channel)
                source_kind = "live"
                used_fallback = bool(mode == "custom" and custom_date)
            except Exception as exc:
                raise HTTPException(
                    status_code=502,
                    detail="Nie udało się pobrać miniatury z godz. 12:00 ani obrazu na żywo z kamery.",
                ) from exc

    try:
        jpg_path.write_bytes(jpeg_bytes)
        meta_path.write_text(
            json.dumps({"source": source_kind, "captured_at": captured_str, "fallback": used_fallback}),
            encoding="utf-8",
        )
        _prune_old_orientation_thumbnails()
    except OSError:
        pass

    return Response(
        content=jpeg_bytes,
        media_type="image/jpeg",
        headers={
            "Cache-Control": "no-store",
            "X-Thumb-Source": source_kind,
            "X-Thumb-Timestamp": captured_str,
            "X-Thumb-Fallback": "1" if used_fallback else "0",
        },
    )


@app.get("/api/recordings/preview")
def preview_recording(
    dvr_id: int, channel: int, date: str, filename: str | None = None,
    start_time: str | None = None, end_time: str | None = None,
):
    raise HTTPException(
        status_code=403,
        detail="Podgląd wideo nagrań archiwalnych jest wyłączony.",
    )


@app.get("/api/status/events")
def get_status_events(
    severities: str = "",
    category: str = "",
    search: str = "",
    device_ip: str = "",
    limit: int = 100,
    offset: int = 0,
):
    sev_list = [s.strip() for s in severities.split(",") if s.strip()] if severities else None
    result = status_log.query(
        severities=sev_list,
        category=category,
        search=search,
        device_ip=device_ip,
        limit=limit,
        offset=offset,
    )
    result["categories"] = STATUS_CATEGORY_LABELS
    result["severities"] = STATUS_SEVERITY_LABELS
    return result


@app.get("/api/status/summary")
def get_status_summary():
    return status_log.summary()


@app.get("/api/status/settings")
def get_status_settings():
    return status_log.get_settings()


@app.put("/api/status/settings")
def update_status_settings(payload: StatusLogSettingsUpdate):
    updated = status_log.update_settings(
        payload.retention_days,
        payload.max_entries,
        min_severity=payload.min_severity,
        enabled_categories=payload.enabled_categories,
        diagnose_interval_seconds=payload.diagnose_interval_seconds,
        dedup_window_seconds=payload.dedup_window_seconds,
        status_poll_cache_seconds=payload.status_poll_cache_seconds,
    )
    status_log.log(
        severity="info",
        category="system",
        code="STATUS_RETENTION_UPDATED",
        title="Zmieniono ustawienia dziennika zdarzeń",
        message=(
            f"Retencja: {updated['retention_days']} dni, maks. {updated['max_entries']} wpisów, "
            f"min. ważność: {STATUS_SEVERITY_LABELS.get(updated['min_severity'], updated['min_severity'])}, "
            f"diagnostyka co {updated['diagnose_interval_seconds']} s, "
            f"cache statusu NVR: {updated['status_poll_cache_seconds']} s, "
            f"kategorie: {len(updated['enabled_categories'])}/{len(STATUS_CATEGORY_LABELS)}."
        ),
        dedup_window=0,
    )
    return updated


@app.delete("/api/status/events")
def clear_status_events():
    deleted = status_log.clear()
    status_log.log(
        severity="info",
        category="system",
        code="STATUS_LOG_CLEARED",
        title="Wyczyszczono dziennik zdarzeń",
        message=f"Usunięto {deleted} wpisów z zakładki Status.",
        dedup_window=0,
    )
    return {"status": "ok", "deleted": deleted}


@app.post("/api/status/events")
def report_client_status_event(payload: ClientStatusEvent):
    event_id = status_log.log(
        severity=payload.severity,
        category=payload.category,
        code=payload.code[:64],
        title=payload.title[:160],
        message=payload.message[:600],
        hint=payload.hint[:400],
        detail=payload.detail[:600],
        device_type=payload.device_type[:20],
        device_id=payload.device_id,
        device_name=payload.device_name[:120],
        device_ip=payload.device_ip[:64],
        channel=payload.channel,
        dedup_window=120.0,
    )
    return {"status": "ok", "id": event_id}


def _extract_ip_from_rtsp(url: str) -> str:
    try:
        parsed = urllib.parse.urlparse(url)
        return parsed.hostname or ""
    except Exception:
        return ""


def diagnose_go2rtc_streams() -> dict:
    """Read-only inspection of go2rtc streams; logs actionable server/codec warnings."""
    try:
        with urllib.request.urlopen(f"{GO2RTC_API}/api/streams", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        info = status_log.log_classified(
            exc,
            title="Brak połączenia z go2rtc",
            context="go2rtc",
            device_ip=urllib.parse.urlparse(GO2RTC_API).hostname or "go2rtc",
            port=urllib.parse.urlparse(GO2RTC_API).port or 1984,
            dedup_window=300.0,
        )
        return {"ok": False, "error": info["message"], "total_streams": 0, "active_streams": 0, "transcoding_streams": []}

    total_streams = len(data)
    active_streams = 0
    transcoding: list[dict] = []
    passthrough_count = 0

    for name, info in sorted(data.items()):
        producers = info.get("producers") or []
        consumers = info.get("consumers") or []
        if not consumers:
            continue
        active_streams += 1
        conn_info = STREAM_CONNECTION_INFO.get(name) or {}
        cam_ip = conn_info.get("camera_ip") or ""
        if not cam_ip and producers:
            cam_ip = _extract_ip_from_rtsp(str(producers[0].get("url") or ""))
        channel = conn_info.get("channel")
        dvr_id = conn_info.get("dvr_id")
        cam_id = conn_info.get("camera_id")
        stream_id = conn_info.get("stream")
        stream_label = "HQ" if stream_id == 1 else ("SD" if stream_id == 2 else "live")
        device_type = "camera" if cam_id else ("nvr" if dvr_id else "")

        p0_active = len(producers) >= 1 and (producers[0].get("bytes_recv") or 0) > 0
        p1_active = len(producers) >= 2 and (producers[1].get("bytes_recv") or 0) > 0

        if p1_active and not p0_active:
            mb = round((producers[1].get("bytes_recv") or 0) / (1024 * 1024), 1)
            transcoding.append({"stream_name": name, "camera_ip": cam_ip, "mb": mb})
            status_log.log(
                severity="high",
                category="bandwidth",
                code="STREAM_TRANSCODING_FFMPEG",
                title=f"Transkodowanie CPU ({cam_ip or name})",
                message=(
                    f"Strumień {stream_label} ({cam_ip or name}) korzysta z programowego transkodowania "
                    f"FFmpeg (libx264) zamiast czystego H.264 — mocno obciąża CPU serwera (przesłano {mb} MB)."
                ),
                hint=(
                    f"Zaloguj się do panelu kamery {cam_ip} i sprawdź kodek strumienia (często wystarczy "
                    f"przełączyć z H.265/HEVC na H.264). To zwykle zbija zużycie CPU w go2rtc niemal do zera."
                    if cam_ip
                    else "Sprawdź kodek strumienia w kamerze i ustaw natywne H.264."
                ),
                detail=f"stream={name}, producer[0]=nieaktywny, producer[1]=aktywny ({mb} MB)",
                device_type=device_type,
                device_id=cam_id or dvr_id,
                device_ip=cam_ip,
                channel=channel,
                dedup_window=600.0,
            )
        elif p0_active:
            passthrough_count += 1

    # Warn about registered NVR relay fallbacks (without flooding).
    nvr_relay_count = 0
    for name, conn_info in sorted(STREAM_CONNECTION_INFO.items()):
        if conn_info.get("mode") != "nvr_relay":
            continue
        nvr_relay_count += 1
        cam_ip = conn_info.get("camera_ip") or ""
        reason = conn_info.get("reason") or "połączenie bezpośrednie niedostępne"
        status_log.log(
            severity="low",
            category="bandwidth",
            code="STREAM_NVR_RELAY_FALLBACK",
            title=f"Przekaźnik NVR ({cam_ip or name})",
            message=f"Kanał {conn_info.get('channel') or '?'} ({cam_ip or name}) używa przekaźnika NVR zamiast połączenia bezpośredniego: {reason}.",
            hint="Tryb przez NVR zużywa pasmo i limit sesji rejestratora. Sprawdź dostępność kamery w sieci lub inne aktywne sesje RTSP.",
            detail=f"stream={name}",
            device_type="nvr",
            device_id=conn_info.get("dvr_id"),
            device_ip=cam_ip,
            channel=conn_info.get("channel"),
            dedup_window=1800.0,
        )

    if len(transcoding) >= 2:
        ips = ", ".join(item["camera_ip"] or item["stream_name"] for item in transcoding)
        status_log.log(
            severity="high",
            category="system",
            code="GO2RTC_HIGH_TRANSCODE_LOAD",
            title="Wysokie obciążenie CPU w go2rtc",
            message=f"W go2rtc jednocześnie transkodowanych jest {len(transcoding)} strumieni ({ips}) — może to powodować przycięcia lub zamrażanie podglądu.",
            hint="Przestaw kodek wskazanych kamer na H.264 lub ogranicz liczbę jednoczesnych transkodowań.",
            dedup_window=600.0,
        )

    if total_streams > 20:
        status_log.log(
            severity="low",
            category="system",
            code="GO2RTC_MANY_STREAMS",
            title="Dużo zarejestrowanych strumieni w go2rtc",
            message=f"W go2rtc jest zarejestrowanych {total_streams} strumieni (aktywnie oglądanych: {active_streams}, czyste H.264: {passthrough_count}, transkodowanych: {len(transcoding)}).",
            hint="To głównie informacja diagnostyczna — bezczynne strumienie zużywają niewiele RAM, ale utrudniają diagnozę.",
            dedup_window=3600.0,
        )

    return {
        "ok": True,
        "total_streams": total_streams,
        "active_streams": active_streams,
        "passthrough_count": passthrough_count,
        "transcoding_count": len(transcoding),
        "transcoding_streams": transcoding,
        "nvr_relay_count": nvr_relay_count,
    }


async def stream_health_monitor():
    """Periodically inspect go2rtc stream health and log actionable warnings."""
    await asyncio.sleep(5)
    while True:
        try:
            await asyncio.to_thread(diagnose_go2rtc_streams)
        except Exception:
            logging.exception("Błąd cyklicznej diagnostyki strumieni go2rtc")
        interval = status_log.get_settings().get("diagnose_interval_seconds", 60)
        await asyncio.sleep(max(15, int(interval)))


@app.post("/api/status/diagnose")
def run_status_diagnostics():
    return diagnose_go2rtc_streams()
