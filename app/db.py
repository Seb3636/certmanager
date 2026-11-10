# © Sebastian Hansen 2026
"""SQLite-Persistenz. Konfigurationen (inkl. Secrets) liegen Fernet-verschlüsselt in *_enc-Spalten."""
import json
import sqlite3
import threading
import time
from typing import Any

from config import DB_PATH
from secrets_store import decrypt_json, encrypt_json

_lock = threading.RLock()
_conn: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS dns_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    provider TEXT NOT NULL,
    config_enc TEXT NOT NULL,
    created REAL
);
CREATE TABLE IF NOT EXISTS systems (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    config_enc TEXT NOT NULL,
    created REAL
);
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    domains TEXT NOT NULL,
    dns_account_id INTEGER,
    key_type TEXT NOT NULL DEFAULT 'RSA2048',
    enabled INTEGER NOT NULL DEFAULT 1,
    issued_domains TEXT,
    serial TEXT,
    not_before REAL,
    not_after REAL,
    last_issue_ok REAL,
    last_issue_try REAL,
    last_error TEXT,
    status TEXT DEFAULT 'neu',
    created REAL
);
CREATE TABLE IF NOT EXISTS deployments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_id INTEGER NOT NULL,
    system_id INTEGER NOT NULL,
    options_enc TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    token TEXT,
    deployed_serial TEXT,
    last_try REAL,
    last_ok REAL,
    last_seen REAL,
    last_status TEXT DEFAULT 'offen',
    last_error TEXT,
    last_result TEXT,
    created REAL
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    ref_id INTEGER,
    title TEXT,
    status TEXT NOT NULL DEFAULT 'wartend',
    trigger TEXT,
    created REAL,
    started REAL,
    finished REAL,
    log TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created);
CREATE INDEX IF NOT EXISTS idx_deploy_cert ON deployments(cert_id);
"""


def conn() -> sqlite3.Connection:
    global _conn
    with _lock:
        if _conn is None:
            _conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, isolation_level=None)
            _conn.row_factory = sqlite3.Row
            _conn.execute("PRAGMA journal_mode=WAL")
            _conn.execute("PRAGMA foreign_keys=ON")
            _conn.executescript(SCHEMA)
        return _conn


def q(sql: str, params: tuple | list = ()) -> list[dict]:
    with _lock:
        cur = conn().execute(sql, params)
        return [dict(r) for r in cur.fetchall()]


def q1(sql: str, params: tuple | list = ()) -> dict | None:
    rows = q(sql, params)
    return rows[0] if rows else None


def ex(sql: str, params: tuple | list = ()) -> int:
    with _lock:
        cur = conn().execute(sql, params)
        return cur.lastrowid


# ---------------------------------------------------------------- settings

DEFAULT_SETTINGS: dict[str, Any] = {
    "acme_email": "",
    "acme_server": "production",      # production | staging | custom
    "acme_server_custom": "",
    "renew_days": 30,
    "check_interval_min": 60,
    "issue_retry_hours": 6,
    "deploy_retry_min": 60,
    "dns_resolvers": "1.1.1.1:53,9.9.9.9:53",
    "public_url": "",
    "agent_stale_days": 3,
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_security": "starttls",      # starttls | ssl | none
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "smtp_to": "",
    "notify_success": False,
    # Branding (öffentlich lesbar über /api/branding – keine Geheimnisse hier ablegen)
    "brand_title": "CertManager",
    "brand_name": "",
    "brand_color": "#0f766e",
    "brand_logo": "",          # data:-URL (PNG/JPEG/WebP/SVG), max. ~500 KB
    "brand_favicon": "",       # data:-URL (PNG/ICO/SVG/WebP), max. ~100 KB – leer = Logo bzw. Standard
    "brand_support": "",
}
BRANDING_KEYS = ("brand_title", "brand_name", "brand_color", "brand_logo", "brand_favicon", "brand_support")
SECRET_SETTINGS = {"smtp_password"}


def get_settings() -> dict:
    data = dict(DEFAULT_SETTINGS)
    for r in q("SELECT key, value FROM settings"):
        try:
            data[r["key"]] = json.loads(r["value"])
        except (TypeError, ValueError):
            data[r["key"]] = r["value"]
    if data.get("smtp_password"):
        try:
            data["smtp_password"] = decrypt_json(data["smtp_password"])
        except Exception:
            data["smtp_password"] = ""
    return data


def save_settings(values: dict) -> None:
    for k, v in values.items():
        if k not in DEFAULT_SETTINGS:
            continue
        if k in SECRET_SETTINGS:
            v = encrypt_json(v) if v else ""
        ex("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
           (k, json.dumps(v)))


# ---------------------------------------------------------------- helpers

def now() -> float:
    return time.time()


def load_cfg(row: dict, col: str = "config_enc") -> dict:
    try:
        return decrypt_json(row[col]) or {}
    except Exception:
        return {}
