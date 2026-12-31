"""Security, OAuth configuration, RBAC, SSL self-signed certs, invitations,
download approvals, SMTP delivery, and owner-transfer workflow backed by SQLite.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import smtplib
import sqlite3
import subprocess
import time
from email.message import EmailMessage
from pathlib import Path
from threading import Lock
from typing import Any
from urllib.parse import urlparse

ROLES: tuple[str, ...] = (
    "pending",
    "guest",
    "user",
    "advanced_user",
    "admin",
    "super_admin",
)

ROLE_LABELS: dict[str, str] = {
    "pending": "Oczekujący",
    "guest": "Gość",
    "user": "Użytkownik",
    "advanced_user": "Zaawansowany użytkownik",
    "admin": "Administrator",
    "super_admin": "Super-administrator",
}

ROLE_RANK: dict[str, int] = {name: idx for idx, name in enumerate(ROLES)}

PRIVILEGED_ROLES: frozenset[str] = frozenset({"admin", "super_admin"})
ANONYMIZED_ONLY_ROLES: frozenset[str] = frozenset({"guest", "user", "advanced_user"})

DOWNLOAD_MODES: tuple[str, ...] = ("once", "until_expiry", "while_cached")
OWNER_TRANSFER_GRACE_SECONDS = 14 * 86400

_DEFAULT_LOCALHOST_URL = "http://localhost:8000"
_HOST_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def is_localhost_url(url: str) -> bool:
    parsed = urlparse((url or "").strip())
    host = (parsed.hostname or "").strip().lower()
    return host in {"localhost", "127.0.0.1", "::1"}


def normalize_origin_url(raw_url: str) -> str:
    """Normalize an allowed origin URL. `localhost` is always forced to HTTP."""
    value = (raw_url or "").strip().rstrip("/")
    if not value:
        return ""
    if "://" not in value:
        value = ("http://" if value.startswith(("localhost", "127.0.0.1")) else "https://") + value
    parsed = urlparse(value)
    if not parsed.hostname:
        raise ValueError(f"Nieprawidłowy adres URL: {raw_url}")
    scheme = (parsed.scheme or "http").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Nieobsługiwany protokół: {scheme}")
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        scheme = "http"
    port_part = f":{parsed.port}" if parsed.port else ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}{port_part}"


def mask_secret(value: str | None) -> str:
    if not value:
        return ""
    text = str(value)
    if len(text) <= 6:
        return "***"
    return f"{text[:3]}...{text[-3:]}"


def _sanitize_host_for_filename(host: str) -> str:
    cleaned = _HOST_SANITIZE_RE.sub("_", host.strip().lower()).strip("._-")
    return cleaned or "static-host"


def generate_self_signed_cert(
    origin_url: str,
    ssl_dir: Path,
    *,
    days: int = 825,
) -> dict[str, Any]:
    """Generate a self-signed X.509 certificate with SAN for a non-localhost static URL."""
    normalized = normalize_origin_url(origin_url)
    if not normalized:
        raise ValueError("Podaj poprawny adres URL.")
    if is_localhost_url(normalized):
        raise ValueError("Dla localhost nie generuje się certyfikatu SSL — localhost używa HTTP.")

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").strip().lower()
    ssl_dir.mkdir(parents=True, exist_ok=True)
    safe_name = _sanitize_host_for_filename(host)
    cert_path = ssl_dir / f"{safe_name}.crt"
    key_path = ssl_dir / f"{safe_name}.key"

    try:
        ipaddress.ip_address(host)
        san = f"IP:{host}"
    except ValueError:
        san = f"DNS:{host}"

    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-sha256",
        "-days",
        str(int(days)),
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-subj",
        f"/CN={host}",
        "-addext",
        f"subjectAltName={san}",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"Nie udało się wygenerować certyfikatu SSL: {result.stderr.strip()}")

    try:
        os.chmod(key_path, 0o600)
        os.chmod(cert_path, 0o644)
    except OSError:
        pass

    expires_at = time.time() + (days * 86400.0)
    return {
        "cert_path": str(cert_path),
        "key_path": str(key_path),
        "expires_at": expires_at,
        "san": san,
    }


def _chmod_secret(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class SecurityStore:
    """SQLite-backed manager for auth config, users, permissions, invitations,
    download approvals, SMTP settings, and owner-transfer requests.
    """

    def __init__(self, db_path: str | Path, ssl_dir: str | Path | None = None):
        self.db_path = Path(db_path)
        self.ssl_dir = Path(ssl_dir) if ssl_dir else (self.db_path.parent / "ssl")
        self._lock = Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS auth_config (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        enabled INTEGER NOT NULL DEFAULT 0,
                        setup_lock_ip TEXT NOT NULL DEFAULT '',
                        setup_lock_at REAL NOT NULL DEFAULT 0,
                        session_secret TEXT NOT NULL DEFAULT '',
                        google_client_id TEXT NOT NULL DEFAULT '',
                        google_client_secret TEXT NOT NULL DEFAULT '',
                        microsoft_client_id TEXT NOT NULL DEFAULT '',
                        microsoft_client_secret TEXT NOT NULL DEFAULT '',
                        allowed_origins TEXT NOT NULL DEFAULT '[]',
                        test_verified_at REAL NOT NULL DEFAULT 0,
                        test_verified_email TEXT NOT NULL DEFAULT '',
                        test_verified_provider TEXT NOT NULL DEFAULT '',
                        smtp_enabled INTEGER NOT NULL DEFAULT 0,
                        smtp_host TEXT NOT NULL DEFAULT '',
                        smtp_port INTEGER NOT NULL DEFAULT 587,
                        smtp_user TEXT NOT NULL DEFAULT '',
                        smtp_password TEXT NOT NULL DEFAULT '',
                        smtp_from TEXT NOT NULL DEFAULT '',
                        smtp_use_tls INTEGER NOT NULL DEFAULT 1,
                        updated_at REAL NOT NULL DEFAULT 0
                    )"""
                )
                default_origins = json.dumps(
                    [
                        {
                            "url": _DEFAULT_LOCALHOST_URL,
                            "kind": "localhost",
                            "ssl_enabled": False,
                            "cert_path": "",
                            "key_path": "",
                            "cert_expires_at": 0,
                        }
                    ]
                )
                conn.execute(
                    """INSERT OR IGNORE INTO auth_config (id, session_secret, allowed_origins, updated_at)
                       VALUES (1, ?, ?, ?)""",
                    (secrets.token_urlsafe(48), default_origins, time.time()),
                )

                conn.execute(
                    """CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL UNIQUE,
                        name TEXT NOT NULL DEFAULT '',
                        google_sub TEXT NOT NULL DEFAULT '',
                        microsoft_sub TEXT NOT NULL DEFAULT '',
                        role TEXT NOT NULL DEFAULT 'pending',
                        is_owner INTEGER NOT NULL DEFAULT 0,
                        active INTEGER NOT NULL DEFAULT 1,
                        expires_at REAL,
                        permissions_locked_by_superadmin INTEGER NOT NULL DEFAULT 0,
                        created_by_user_id INTEGER,
                        last_modified_by_user_id INTEGER,
                        last_modified_by_role TEXT NOT NULL DEFAULT '',
                        created_at REAL NOT NULL,
                        last_login_at REAL NOT NULL DEFAULT 0
                    )"""
                )

                conn.execute(
                    """CREATE TABLE IF NOT EXISTS user_camera_permissions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        scope_type TEXT NOT NULL,
                        scope_id TEXT NOT NULL,
                        can_live_view INTEGER NOT NULL DEFAULT 0,
                        can_request_download INTEGER NOT NULL DEFAULT 0,
                        can_direct_download_anonymized INTEGER NOT NULL DEFAULT 0,
                        granted_by_user_id INTEGER,
                        granted_at REAL NOT NULL,
                        UNIQUE(user_id, scope_type, scope_id)
                    )"""
                )

                conn.execute(
                    """CREATE TABLE IF NOT EXISTS invitations (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        email TEXT NOT NULL UNIQUE,
                        role TEXT NOT NULL DEFAULT 'user',
                        expires_at REAL,
                        token TEXT NOT NULL UNIQUE,
                        created_by_user_id INTEGER,
                        created_at REAL NOT NULL,
                        used_at REAL
                    )"""
                )

                conn.execute(
                    """CREATE TABLE IF NOT EXISTS download_permissions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        job_id TEXT NOT NULL DEFAULT '',
                        dvr_id INTEGER NOT NULL,
                        channel INTEGER NOT NULL,
                        recording_date TEXT NOT NULL DEFAULT '',
                        start_time TEXT NOT NULL DEFAULT '',
                        end_time TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'pending_approval',
                        mode TEXT NOT NULL DEFAULT 'once',
                        expires_at REAL,
                        download_count INTEGER NOT NULL DEFAULT 0,
                        approved_by_user_id INTEGER,
                        approved_at REAL,
                        created_at REAL NOT NULL
                    )"""
                )

                conn.execute(
                    """CREATE TABLE IF NOT EXISTS owner_transfer_requests (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        initiated_by_user_id INTEGER NOT NULL,
                        owner_user_id INTEGER NOT NULL,
                        target_new_owner_id INTEGER,
                        status TEXT NOT NULL DEFAULT 'pending',
                        confirm_token TEXT NOT NULL UNIQUE,
                        created_at REAL NOT NULL,
                        execute_after REAL NOT NULL,
                        resolved_at REAL
                    )"""
                )
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Configuration & setup lock
    # ------------------------------------------------------------------

    def _parse_origins(self, raw_json: str) -> list[dict[str, Any]]:
        try:
            data = json.loads(raw_json or "[]")
            if isinstance(data, list):
                return data
        except (TypeError, ValueError):
            pass
        return [
            {
                "url": _DEFAULT_LOCALHOST_URL,
                "kind": "localhost",
                "ssl_enabled": False,
                "cert_path": "",
                "key_path": "",
                "cert_expires_at": 0,
            }
        ]

    def get_raw_config(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM auth_config WHERE id = 1").fetchone()
            cfg = dict(row)
        finally:
            conn.close()
        cfg["enabled"] = bool(cfg.get("enabled"))
        cfg["smtp_enabled"] = bool(cfg.get("smtp_enabled"))
        cfg["smtp_use_tls"] = bool(cfg.get("smtp_use_tls"))
        cfg["allowed_origins"] = self._parse_origins(cfg.get("allowed_origins", "[]"))
        providers: list[str] = []
        if cfg.get("google_client_id") and cfg.get("google_client_secret"):
            providers.append("google")
        if cfg.get("microsoft_client_id") and cfg.get("microsoft_client_secret"):
            providers.append("microsoft")
        cfg["providers"] = tuple(providers)
        return cfg

    def get_public_config(self) -> dict[str, Any]:
        cfg = self.get_raw_config()
        safe_origins = []
        for item in cfg["allowed_origins"]:
            safe_origins.append(
                {
                    "url": item.get("url", ""),
                    "kind": item.get("kind", "localhost" if is_localhost_url(item.get("url", "")) else "static"),
                    "ssl_enabled": bool(item.get("ssl_enabled")),
                    "has_cert": bool(item.get("cert_path") and Path(item["cert_path"]).exists()),
                    "cert_expires_at": item.get("cert_expires_at", 0) or 0,
                }
            )
        return {
            "enabled": cfg["enabled"],
            "setup_lock_ip": cfg["setup_lock_ip"],
            "setup_lock_at": cfg["setup_lock_at"],
            "providers": list(cfg["providers"]),
            "has_google": "google" in cfg["providers"],
            "has_microsoft": "microsoft" in cfg["providers"],
            "google_client_id": cfg["google_client_id"],
            "google_client_secret_masked": mask_secret(cfg["google_client_secret"]),
            "has_google_secret": bool(cfg["google_client_secret"]),
            "microsoft_client_id": cfg["microsoft_client_id"],
            "microsoft_client_secret_masked": mask_secret(cfg["microsoft_client_secret"]),
            "has_microsoft_secret": bool(cfg["microsoft_client_secret"]),
            "allowed_origins": safe_origins,
            "test_verified_at": cfg["test_verified_at"],
            "test_verified_email": cfg["test_verified_email"],
            "test_verified_provider": cfg["test_verified_provider"],
            "smtp": {
                "enabled": cfg["smtp_enabled"],
                "host": cfg["smtp_host"],
                "port": cfg["smtp_port"],
                "user": cfg["smtp_user"],
                "has_password": bool(cfg["smtp_password"]),
                "password_masked": mask_secret(cfg["smtp_password"]),
                "from": cfg["smtp_from"],
                "use_tls": cfg["smtp_use_tls"],
            },
        }

    def check_or_claim_setup_lock(self, client_ip: str) -> tuple[bool, str]:
        """When auth is not yet enabled, only the first local IP may access setup."""
        ip = (client_ip or "").strip() or "unknown"
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT enabled, setup_lock_ip FROM auth_config WHERE id = 1"
                ).fetchone()
                if row and row["enabled"]:
                    return True, ""
                current_lock = (row["setup_lock_ip"] if row else "") or ""
                if not current_lock:
                    conn.execute(
                        "UPDATE auth_config SET setup_lock_ip = ?, setup_lock_at = ?, updated_at = ? WHERE id = 1",
                        (ip, time.time(), time.time()),
                    )
                    conn.commit()
                    return True, ip
                if current_lock == ip:
                    return True, ip
                return False, current_lock
            finally:
                conn.close()

    def reset_setup_lock(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE auth_config SET setup_lock_ip = '', setup_lock_at = 0, updated_at = ? WHERE id = 1",
                    (time.time(),),
                )
                conn.commit()
            finally:
                conn.close()

    def update_oauth_config(
        self,
        *,
        google_client_id: str | None = None,
        google_client_secret: str | None = None,
        microsoft_client_id: str | None = None,
        microsoft_client_secret: str | None = None,
        allowed_origins: list[str | dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Save OAuth credentials and allowed origins. Empty secret preserves existing value."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM auth_config WHERE id = 1").fetchone()
                cur = dict(row)
                g_id = cur["google_client_id"] if google_client_id is None else google_client_id.strip()
                g_sec = (
                    cur["google_client_secret"]
                    if not google_client_secret
                    else google_client_secret.strip()
                )
                m_id = (
                    cur["microsoft_client_id"]
                    if microsoft_client_id is None
                    else microsoft_client_id.strip()
                )
                m_sec = (
                    cur["microsoft_client_secret"]
                    if not microsoft_client_secret
                    else microsoft_client_secret.strip()
                )

                existing_origins = {
                    o.get("url"): o for o in self._parse_origins(cur.get("allowed_origins", "[]"))
                }
                if allowed_origins is not None:
                    normalized_list: list[dict[str, Any]] = []
                    seen: set[str] = set()
                    for entry in allowed_origins:
                        raw_url = entry if isinstance(entry, str) else str(entry.get("url", ""))
                        url = normalize_origin_url(raw_url)
                        if not url or url in seen:
                            continue
                        seen.add(url)
                        prev = existing_origins.get(url, {})
                        localhost = is_localhost_url(url)
                        normalized_list.append(
                            {
                                "url": url,
                                "kind": "localhost" if localhost else "static",
                                "ssl_enabled": False if localhost else bool(prev.get("ssl_enabled")),
                                "cert_path": "" if localhost else str(prev.get("cert_path", "")),
                                "key_path": "" if localhost else str(prev.get("key_path", "")),
                                "cert_expires_at": 0 if localhost else (prev.get("cert_expires_at", 0) or 0),
                            }
                        )
                    if not normalized_list:
                        raise ValueError("Wymagany jest co najmniej jeden poprawny adres poświadczeń.")
                    origins_json = json.dumps(normalized_list)
                else:
                    origins_json = cur["allowed_origins"]

                conn.execute(
                    """UPDATE auth_config
                       SET google_client_id = ?, google_client_secret = ?,
                           microsoft_client_id = ?, microsoft_client_secret = ?,
                           allowed_origins = ?, updated_at = ?
                       WHERE id = 1""",
                    (g_id, g_sec, m_id, m_sec, origins_json, time.time()),
                )
                conn.commit()
            finally:
                conn.close()
        return self.get_public_config()

    def generate_ssl_for_origin(self, origin_url: str, days: int = 825) -> dict[str, Any]:
        normalized = normalize_origin_url(origin_url)
        cert_info = generate_self_signed_cert(normalized, self.ssl_dir, days=days)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT allowed_origins FROM auth_config WHERE id = 1"
                ).fetchone()
                origins = self._parse_origins(row["allowed_origins"] if row else "[]")
                found = False
                for item in origins:
                    if normalize_origin_url(item.get("url", "")) == normalized:
                        item["url"] = normalized
                        item["kind"] = "static"
                        item["ssl_enabled"] = True
                        item["cert_path"] = cert_info["cert_path"]
                        item["key_path"] = cert_info["key_path"]
                        item["cert_expires_at"] = cert_info["expires_at"]
                        found = True
                        break
                if not found:
                    origins.append(
                        {
                            "url": normalized,
                            "kind": "static",
                            "ssl_enabled": True,
                            "cert_path": cert_info["cert_path"],
                            "key_path": cert_info["key_path"],
                            "cert_expires_at": cert_info["expires_at"],
                        }
                    )
                conn.execute(
                    "UPDATE auth_config SET allowed_origins = ?, updated_at = ? WHERE id = 1",
                    (json.dumps(origins), time.time()),
                )
                conn.commit()
            finally:
                conn.close()
        return {
            "url": normalized,
            "ssl_enabled": True,
            "expires_at": cert_info["expires_at"],
            "san": cert_info["san"],
        }

    def is_origin_allowed(self, candidate_origin: str) -> bool:
        try:
            normalized = normalize_origin_url(candidate_origin)
        except ValueError:
            return False
        cfg = self.get_raw_config()
        allowed = {normalize_origin_url(o.get("url", "")) for o in cfg["allowed_origins"]}
        return normalized in allowed

    def resolve_callback_url(self, request_base_url: str, provider: str) -> str:
        """Build OAuth redirect URI from the request host if whitelisted, else first allowed origin."""
        cfg = self.get_raw_config()
        allowed = [normalize_origin_url(o.get("url", "")) for o in cfg["allowed_origins"] if o.get("url")]
        try:
            candidate = normalize_origin_url(request_base_url)
        except ValueError:
            candidate = ""
        base = candidate if candidate in allowed else (allowed[0] if allowed else _DEFAULT_LOCALHOST_URL)
        return f"{base.rstrip('/')}/auth/{provider}/callback"

    def can_enable_auth(self) -> tuple[bool, str]:
        cfg = self.get_raw_config()
        if not cfg["providers"]:
            return False, "Dodaj klucze poświadczeń co najmniej dla Google lub Microsoft."
        if not cfg["allowed_origins"]:
            return False, "Dodaj co najmniej jeden adres poświadczeń."
        return True, ""

    def complete_initial_verification(self, *, provider: str, subject: str, email: str, name: str) -> dict[str, Any]:
        """Mark test login successful: user becomes Owner + Super-Admin, auth is enabled, lock cleared."""
        norm_email = normalize_email(email)
        if not norm_email or not subject:
            raise ValueError("Brak wymaganych danych konta od dostawcy.")
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                existing = conn.execute("SELECT * FROM users WHERE email = ?", (norm_email,)).fetchone()
                sub_col = "google_sub" if provider == "google" else "microsoft_sub"
                if existing:
                    conn.execute(
                        f"""UPDATE users
                            SET name = ?, {sub_col} = ?, role = 'super_admin', is_owner = 1,
                                active = 1, permissions_locked_by_superadmin = 1, last_login_at = ?
                            WHERE id = ?""",
                        (name or existing["name"] or norm_email, str(subject), now, existing["id"]),
                    )
                    user_id = int(existing["id"])
                else:
                    cur = conn.execute(
                        f"""INSERT INTO users
                            (email, name, {sub_col}, role, is_owner, active,
                             permissions_locked_by_superadmin, last_modified_by_role, created_at, last_login_at)
                            VALUES (?, ?, ?, 'super_admin', 1, 1, 1, 'super_admin', ?, ?)""",
                        (norm_email, name or norm_email, str(subject), now, now),
                    )
                    user_id = int(cur.lastrowid)
                conn.execute(
                    """UPDATE auth_config
                       SET enabled = 1, setup_lock_ip = '', setup_lock_at = 0,
                           test_verified_at = ?, test_verified_email = ?,
                           test_verified_provider = ?, updated_at = ?
                       WHERE id = 1""",
                    (now, norm_email, provider, now),
                )
                conn.commit()
            finally:
                conn.close()
        return self.get_user_by_id(user_id)

    def disable_auth(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE auth_config SET enabled = 0, updated_at = ? WHERE id = 1",
                    (time.time(),),
                )
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # SMTP configuration & sending
    # ------------------------------------------------------------------

    def update_smtp_config(
        self,
        *,
        enabled: bool,
        host: str = "",
        port: int = 587,
        user: str = "",
        password: str | None = None,
        sender: str = "",
        use_tls: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT smtp_password FROM auth_config WHERE id = 1").fetchone()
                new_pwd = row["smtp_password"] if not password else password
                conn.execute(
                    """UPDATE auth_config
                       SET smtp_enabled = ?, smtp_host = ?, smtp_port = ?, smtp_user = ?,
                           smtp_password = ?, smtp_from = ?, smtp_use_tls = ?, updated_at = ?
                       WHERE id = 1""",
                    (
                        1 if enabled else 0,
                        (host or "").strip(),
                        max(1, min(65535, int(port or 587))),
                        (user or "").strip(),
                        new_pwd,
                        (sender or "").strip(),
                        1 if use_tls else 0,
                        time.time(),
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        return self.get_public_config()["smtp"]

    def send_email(self, to_email: str, subject: str, body: str) -> tuple[bool, str]:
        cfg = self.get_raw_config()
        if not cfg["smtp_enabled"]:
            return False, "Wysyłka e-mail (SMTP) jest wyłączona."
        host = cfg["smtp_host"] or "smtp"
        port = int(cfg["smtp_port"] or 587)
        sender = cfg["smtp_from"] or f"nvr@{host}"
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = sender
        msg["To"] = to_email
        msg.set_content(body)
        try:
            with smtplib.SMTP(host, port, timeout=10) as server:
                if cfg["smtp_use_tls"]:
                    try:
                        server.starttls()
                    except smtplib.SMTPNotSupportedError:
                        pass
                if cfg["smtp_user"] and cfg["smtp_password"]:
                    server.login(cfg["smtp_user"], cfg["smtp_password"])
                server.send_message(msg)
            return True, ""
        except Exception as exc:
            return False, str(exc)

    # ------------------------------------------------------------------
    # Users & RBAC
    # ------------------------------------------------------------------

    def _row_to_user(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if not row:
            return None
        d = dict(row)
        d["is_owner"] = bool(d.get("is_owner"))
        d["active"] = bool(d.get("active"))
        d["permissions_locked_by_superadmin"] = bool(d.get("permissions_locked_by_superadmin"))
        d["role_label"] = ROLE_LABELS.get(d["role"], d["role"])
        d["is_expired"] = bool(d.get("expires_at") and float(d["expires_at"]) < time.time())
        return d

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
        finally:
            conn.close()
        return self._row_to_user(row)

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE email = ?", (normalize_email(email),)
            ).fetchone()
        finally:
            conn.close()
        return self._row_to_user(row)

    def record_login(self, *, provider: str, subject: str, email: str, name: str) -> dict[str, Any]:
        """Find or create a user on login. Links Google & Microsoft to the same normalized email."""
        norm_email = normalize_email(email)
        if not norm_email or not subject:
            raise ValueError("Dostawca nie przekazał wymaganych danych konta.")
        sub_col = "google_sub" if provider == "google" else "microsoft_sub"
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                existing = conn.execute(
                    "SELECT * FROM users WHERE email = ?", (norm_email,)
                ).fetchone()
                if existing:
                    conn.execute(
                        f"""UPDATE users
                            SET name = ?, {sub_col} = ?, last_login_at = ?
                            WHERE id = ?""",
                        (name or existing["name"] or norm_email, str(subject), now, existing["id"]),
                    )
                    user_id = int(existing["id"])
                else:
                    # Check for a pending invitation for this email.
                    invite = conn.execute(
                        "SELECT * FROM invitations WHERE email = ? AND used_at IS NULL",
                        (norm_email,),
                    ).fetchone()
                    if invite:
                        role = invite["role"] if invite["role"] in ROLES else "user"
                        expires_at = invite["expires_at"]
                        created_by = invite["created_by_user_id"]
                        conn.execute(
                            "UPDATE invitations SET used_at = ? WHERE id = ?",
                            (now, invite["id"]),
                        )
                    else:
                        role = "pending"
                        expires_at = None
                        created_by = None
                    cur = conn.execute(
                        f"""INSERT INTO users
                            (email, name, {sub_col}, role, is_owner, active, expires_at,
                             created_by_user_id, created_at, last_login_at)
                            VALUES (?, ?, ?, ?, 0, 1, ?, ?, ?, ?)""",
                        (norm_email, name or norm_email, str(subject), role, expires_at, created_by, now, now),
                    )
                    user_id = int(cur.lastrowid)
                conn.commit()
            finally:
                conn.close()
        return self.get_user_by_id(user_id)

    def list_users(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM users ORDER BY is_owner DESC, created_at ASC").fetchall()
        finally:
            conn.close()
        return [self._row_to_user(r) for r in rows]

    def update_user_role(
        self,
        *,
        actor: dict[str, Any],
        target_user_id: int,
        new_role: str,
        expires_at: float | None = None,
        active: bool | None = None,
    ) -> dict[str, Any]:
        if new_role not in ROLES:
            raise ValueError(f"Nieznana rola: {new_role}")
        actor_role = actor["role"]
        if actor_role not in PRIVILEGED_ROLES:
            raise PermissionError("Brak uprawnień do zmiany ról.")

        target = self.get_user_by_id(target_user_id)
        if not target:
            raise LookupError("Nie znaleziono użytkownika.")

        if target["is_owner"] and target["id"] != actor["id"]:
            raise PermissionError("Nie można zmieniać uprawnień właściciela bez jego zgody.")

        if actor_role == "admin":
            if target["permissions_locked_by_superadmin"]:
                raise PermissionError(
                    "Uprawnienia tego użytkownika zostały nadane lub zmienione przez super-administratora."
                )
            if new_role == "super_admin":
                raise PermissionError("Administrator nie może nadać roli super-administratora.")
            if target["role"] == "super_admin":
                raise PermissionError("Administrator nie może modyfikować super-administratora.")

        locked_by_sa = 1 if (actor_role == "super_admin" or target["permissions_locked_by_superadmin"]) else 0
        new_active = target["active"] if active is None else bool(active)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """UPDATE users
                       SET role = ?, expires_at = ?, active = ?,
                           permissions_locked_by_superadmin = ?,
                           last_modified_by_user_id = ?, last_modified_by_role = ?
                       WHERE id = ?""",
                    (
                        new_role,
                        expires_at,
                        1 if new_active else 0,
                        locked_by_sa,
                        actor["id"],
                        actor_role,
                        target_user_id,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        return self.get_user_by_id(target_user_id)

    def delete_user(self, *, actor: dict[str, Any], target_user_id: int) -> None:
        actor_role = actor["role"]
        if actor_role not in PRIVILEGED_ROLES:
            raise PermissionError("Brak uprawnień do usuwania użytkowników.")
        target = self.get_user_by_id(target_user_id)
        if not target:
            raise LookupError("Nie znaleziono użytkownika.")
        if target["is_owner"]:
            raise PermissionError("Właściciela można usunąć wyłącznie w procedurze 14-dniowej lub za jego zgodą.")
        if actor_role == "admin" and (
            target["permissions_locked_by_superadmin"] or target["role"] == "super_admin"
        ):
            raise PermissionError("Administrator nie może usunąć tego konta.")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM user_camera_permissions WHERE user_id = ?", (target_user_id,))
                conn.execute("DELETE FROM download_permissions WHERE user_id = ?", (target_user_id,))
                conn.execute("DELETE FROM users WHERE id = ?", (target_user_id,))
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Camera / View / Group permissions
    # ------------------------------------------------------------------

    def get_user_camera_permissions(self, user_id: int) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM user_camera_permissions WHERE user_id = ? ORDER BY scope_type, scope_id",
                (int(user_id),),
            ).fetchall()
        finally:
            conn.close()
        out = []
        for r in rows:
            d = dict(r)
            d["can_live_view"] = bool(d["can_live_view"])
            d["can_request_download"] = bool(d["can_request_download"])
            d["can_direct_download_anonymized"] = bool(d["can_direct_download_anonymized"])
            out.append(d)
        return out

    def set_user_camera_permissions(
        self,
        *,
        actor: dict[str, Any],
        target_user_id: int,
        permissions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        actor_role = actor["role"]
        if actor_role not in PRIVILEGED_ROLES:
            raise PermissionError("Brak uprawnień do przydzielania dostępu do kamer.")
        target = self.get_user_by_id(target_user_id)
        if not target:
            raise LookupError("Nie znaleziono użytkownika.")
        if target["is_owner"] and target["id"] != actor["id"]:
            raise PermissionError("Nie można zmieniać uprawnień właściciela.")
        if actor_role == "admin" and target["permissions_locked_by_superadmin"]:
            raise PermissionError(
                "Uprawnienia tego użytkownika zostały zablokowane przez super-administratora."
            )
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM user_camera_permissions WHERE user_id = ?", (target_user_id,))
                for item in permissions:
                    scope_type = str(item.get("scope_type", "")).strip()
                    scope_id = str(item.get("scope_id", "")).strip()
                    if scope_type not in {"camera", "view", "group"} or not scope_id:
                        continue
                    conn.execute(
                        """INSERT OR REPLACE INTO user_camera_permissions
                           (user_id, scope_type, scope_id, can_live_view,
                            can_request_download, can_direct_download_anonymized,
                            granted_by_user_id, granted_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            target_user_id,
                            scope_type,
                            scope_id,
                            1 if item.get("can_live_view") else 0,
                            1 if item.get("can_request_download") else 0,
                            1 if item.get("can_direct_download_anonymized") else 0,
                            actor["id"],
                            now,
                        ),
                    )
                if actor_role == "super_admin":
                    conn.execute(
                        """UPDATE users
                           SET permissions_locked_by_superadmin = 1,
                               last_modified_by_user_id = ?, last_modified_by_role = 'super_admin'
                           WHERE id = ?""",
                        (actor["id"], target_user_id),
                    )
                conn.commit()
            finally:
                conn.close()
        return self.get_user_camera_permissions(target_user_id)

    def can_user_access_camera(self, user: dict[str, Any], dvr_id: int, channel: int) -> bool:
        if user["role"] in PRIVILEGED_ROLES:
            return True
        if user["role"] == "pending" or not user["active"] or user.get("is_expired"):
            return False
        scope_key = f"{dvr_id}:{channel}"
        perms = self.get_user_camera_permissions(user["id"])
        for p in perms:
            if p["scope_type"] == "camera" and p["scope_id"] == scope_key and p["can_live_view"]:
                return True
        return False

    # ------------------------------------------------------------------
    # Invitations
    # ------------------------------------------------------------------

    def create_invitation(
        self,
        *,
        actor: dict[str, Any],
        email: str,
        role: str = "user",
        expires_at: float | None = None,
    ) -> dict[str, Any]:
        if actor["role"] not in PRIVILEGED_ROLES:
            raise PermissionError("Brak uprawnień do wysyłania zaproszeń.")
        if role not in ROLES or role == "pending":
            raise ValueError("Wybierz poprawną rolę docelową.")
        if actor["role"] == "admin" and role == "super_admin":
            raise PermissionError("Administrator nie może zaprosić jako super-administrator.")
        norm_email = normalize_email(email)
        if not norm_email or "@" not in norm_email:
            raise ValueError("Podaj poprawny adres e-mail.")
        token = secrets.token_urlsafe(24)
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO invitations
                       (email, role, expires_at, token, created_by_user_id, created_at, used_at)
                       VALUES (?, ?, ?, ?, ?, ?, NULL)""",
                    (norm_email, role, expires_at, token, actor["id"], now),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM invitations WHERE email = ?", (norm_email,)).fetchone()
            finally:
                conn.close()
        return dict(row)

    def list_invitations(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM invitations ORDER BY created_at DESC").fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def delete_invitation(self, invitation_id: int) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM invitations WHERE id = ?", (int(invitation_id),))
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Download approval requests (D.10)
    # ------------------------------------------------------------------

    def create_download_request(
        self,
        *,
        user_id: int,
        dvr_id: int,
        channel: int,
        recording_date: str = "",
        start_time: str = "",
        end_time: str = "",
        job_id: str = "",
        auto_approve_by: dict[str, Any] | None = None,
        mode: str = "once",
        expires_at: float | None = None,
    ) -> dict[str, Any]:
        if mode not in DOWNLOAD_MODES:
            mode = "once"
        now = time.time()
        status = "approved" if auto_approve_by else "pending_approval"
        approved_by = auto_approve_by["id"] if auto_approve_by else None
        approved_at = now if auto_approve_by else None
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """INSERT INTO download_permissions
                       (user_id, job_id, dvr_id, channel, recording_date, start_time, end_time,
                        status, mode, expires_at, download_count, approved_by_user_id, approved_at, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)""",
                    (
                        user_id,
                        job_id,
                        int(dvr_id),
                        int(channel),
                        recording_date,
                        start_time,
                        end_time,
                        status,
                        mode,
                        expires_at,
                        approved_by,
                        approved_at,
                        now,
                    ),
                )
                req_id = int(cur.lastrowid)
                conn.commit()
                row = conn.execute("SELECT * FROM download_permissions WHERE id = ?", (req_id,)).fetchone()
            finally:
                conn.close()
        return dict(row)

    def approve_download_request(
        self,
        *,
        actor: dict[str, Any],
        request_id: int,
        mode: str = "once",
        expires_at: float | None = None,
    ) -> dict[str, Any]:
        if actor["role"] not in PRIVILEGED_ROLES:
            raise PermissionError("Brak uprawnień do zatwierdzania pobrań.")
        if mode not in DOWNLOAD_MODES:
            raise ValueError(f"Nieprawidłowy tryb pobrania: {mode}")
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """UPDATE download_permissions
                       SET status = 'approved', mode = ?, expires_at = ?,
                           approved_by_user_id = ?, approved_at = ?
                       WHERE id = ?""",
                    (mode, expires_at, actor["id"], now, int(request_id)),
                )
                conn.commit()
                row = conn.execute(
                    "SELECT * FROM download_permissions WHERE id = ?", (int(request_id),)
                ).fetchone()
            finally:
                conn.close()
        if not row:
            raise LookupError("Nie znaleziono wniosku o pobranie.")
        return dict(row)

    def reject_download_request(self, *, actor: dict[str, Any], request_id: int) -> dict[str, Any]:
        if actor["role"] not in PRIVILEGED_ROLES:
            raise PermissionError("Brak uprawnień do odrzucania pobrań.")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE download_permissions SET status = 'rejected' WHERE id = ?",
                    (int(request_id),),
                )
                conn.commit()
                row = conn.execute(
                    "SELECT * FROM download_permissions WHERE id = ?", (int(request_id),)
                ).fetchone()
            finally:
                conn.close()
        if not row:
            raise LookupError("Nie znaleziono wniosku o pobranie.")
        return dict(row)

    def list_download_requests(self, user_id: int | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if user_id is not None:
                rows = conn.execute(
                    "SELECT * FROM download_permissions WHERE user_id = ? ORDER BY created_at DESC",
                    (int(user_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT dp.*, u.email AS user_email, u.name AS user_name
                       FROM download_permissions dp
                       LEFT JOIN users u ON u.id = dp.user_id
                       ORDER BY dp.created_at DESC"""
                ).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def consume_download_permission(self, *, user: dict[str, Any], job_id: str) -> tuple[bool, str]:
        """Check and consume a download permission for non-privileged users."""
        if user["role"] in PRIVILEGED_ROLES:
            return True, ""
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """SELECT * FROM download_permissions
                       WHERE user_id = ? AND job_id = ? AND status = 'approved'
                       ORDER BY approved_at DESC LIMIT 1""",
                    (user["id"], job_id),
                ).fetchone()
                if not row:
                    return False, "Brak zatwierdzonego pozwolenia na pobranie tego nagrania."
                if row["mode"] == "until_expiry" and row["expires_at"] and float(row["expires_at"]) < now:
                    conn.execute(
                        "UPDATE download_permissions SET status = 'expired' WHERE id = ?",
                        (row["id"],),
                    )
                    conn.commit()
                    return False, "Pozwolenie na pobranie tego nagrania wygasło."
                new_count = int(row["download_count"]) + 1
                new_status = "consumed" if row["mode"] == "once" else "approved"
                conn.execute(
                    "UPDATE download_permissions SET download_count = ?, status = ? WHERE id = ?",
                    (new_count, new_status, row["id"]),
                )
                conn.commit()
                return True, ""
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Owner transfer / 14-day deletion workflow (C.9)
    # ------------------------------------------------------------------

    def get_owner(self) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE is_owner = 1 LIMIT 1").fetchone()
        finally:
            conn.close()
        return self._row_to_user(row)

    def _find_next_owner_candidate(self, owner_id: int) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                """SELECT * FROM users
                   WHERE role = 'super_admin' AND active = 1 AND id != ?
                   ORDER BY created_at ASC, id ASC LIMIT 1""",
                (owner_id,),
            ).fetchone()
        finally:
            conn.close()
        return self._row_to_user(row)

    def initiate_owner_transfer(self, *, actor: dict[str, Any]) -> dict[str, Any]:
        if actor["role"] != "super_admin":
            raise PermissionError("Tylko super-administrator może zainicjować zmianę właściciela.")
        owner = self.get_owner()
        if not owner:
            raise LookupError("Brak przypisanego właściciela systemu.")
        candidate = self._find_next_owner_candidate(owner["id"])
        if not candidate:
            raise ValueError("Brak innego aktywnego super-administratora, który mógłby przejąć rolę właściciela.")
        now = time.time()
        token = secrets.token_urlsafe(32)
        execute_after = now + OWNER_TRANSFER_GRACE_SECONDS
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """INSERT INTO owner_transfer_requests
                       (initiated_by_user_id, owner_user_id, target_new_owner_id,
                        status, confirm_token, created_at, execute_after)
                       VALUES (?, ?, ?, 'pending', ?, ?, ?)""",
                    (actor["id"], owner["id"], candidate["id"], token, now, execute_after),
                )
                req_id = int(cur.lastrowid)
                conn.commit()
                row = conn.execute(
                    "SELECT * FROM owner_transfer_requests WHERE id = ?", (req_id,)
                ).fetchone()
            finally:
                conn.close()
        return dict(row)

    def list_pending_owner_transfers(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM owner_transfer_requests WHERE status = 'pending' ORDER BY created_at DESC"
            ).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def cancel_owner_transfer(
        self,
        *,
        owner: dict[str, Any],
        request_id: int,
        demote_initiator: bool = False,
    ) -> dict[str, Any]:
        if not owner.get("is_owner"):
            raise PermissionError("Tylko obecny właściciel może anulować zmianę właściciela.")
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM owner_transfer_requests WHERE id = ?", (int(request_id),)
                ).fetchone()
                if not row:
                    raise LookupError("Nie znaleziono wniosku.")
                conn.execute(
                    "UPDATE owner_transfer_requests SET status = 'cancelled', resolved_at = ? WHERE id = ?",
                    (now, int(request_id)),
                )
                if demote_initiator and int(row["initiated_by_user_id"]) != owner["id"]:
                    conn.execute(
                        "UPDATE users SET role = 'admin', last_modified_by_user_id = ?, last_modified_by_role = 'super_admin' WHERE id = ?",
                        (owner["id"], int(row["initiated_by_user_id"])),
                    )
                conn.commit()
                updated = conn.execute(
                    "SELECT * FROM owner_transfer_requests WHERE id = ?", (int(request_id),)
                ).fetchone()
            finally:
                conn.close()
        return dict(updated)

    def _complete_transfer(self, conn: sqlite3.Connection, req: sqlite3.Row, now: float) -> None:
        owner_id = int(req["owner_user_id"])
        target_id = req["target_new_owner_id"]
        if not target_id:
            cand = conn.execute(
                """SELECT id FROM users
                   WHERE role = 'super_admin' AND active = 1 AND id != ?
                   ORDER BY created_at ASC, id ASC LIMIT 1""",
                (owner_id,),
            ).fetchone()
            if not cand:
                return
            target_id = int(cand["id"])
        conn.execute("UPDATE users SET is_owner = 0, active = 0 WHERE id = ?", (owner_id,))
        conn.execute(
            "UPDATE users SET is_owner = 1, role = 'super_admin', active = 1 WHERE id = ?",
            (int(target_id),),
        )
        conn.execute(
            "UPDATE owner_transfer_requests SET status = 'completed', resolved_at = ? WHERE id = ?",
            (now, int(req["id"])),
        )

    def confirm_owner_transfer_by_token(self, token: str) -> bool:
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM owner_transfer_requests WHERE confirm_token = ? AND status = 'pending'",
                    (token,),
                ).fetchone()
                if not row:
                    return False
                self._complete_transfer(conn, row, now)
                conn.commit()
                return True
            finally:
                conn.close()

    def process_due_owner_transfers(self, now: float | None = None) -> int:
        ts = time.time() if now is None else float(now)
        completed = 0
        with self._lock:
            conn = self._connect()
            try:
                due = conn.execute(
                    "SELECT * FROM owner_transfer_requests WHERE status = 'pending' AND execute_after <= ?",
                    (ts,),
                ).fetchall()
                for req in due:
                    self._complete_transfer(conn, req, ts)
                    completed += 1
                if completed:
                    conn.commit()
            finally:
                conn.close()
        return completed


def _cli() -> None:
    import sys

    db_path = Path(os.environ.get("NVR_DB_PATH", "data/dvrs.db"))
    store = SecurityStore(db_path)
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "reset-setup-lock":
        store.reset_setup_lock()
        print("Blokada IP trybu konfiguracji została zresetowana.")
    elif cmd == "status":
        print(json.dumps(store.get_public_config(), indent=2, ensure_ascii=False))
    else:
        print("Użycie: python -m security_store [reset-setup-lock|status]")


if __name__ == "__main__":
    _cli()
