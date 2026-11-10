# © Sebastian Hansen 2026
"""Zentrale Konfiguration aus Umgebungsvariablen."""
import os
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("CM_DATA_DIR", "/data"))
LEGO_BIN = os.environ.get("CM_LEGO_BIN", "/usr/local/bin/lego")
LEGO_DIR = DATA_DIR / "lego"
WORK_DIR = DATA_DIR / "work"
DB_PATH = DATA_DIR / "certmanager.db"
KEY_FILE = DATA_DIR / "secret.key"

ADMIN_USER = os.environ.get("CM_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("CM_ADMIN_PASSWORD", "")
SECRET_KEY_ENV = os.environ.get("CM_SECRET_KEY", "")
# Cookie nur über HTTPS senden (hinter Reverse-Proxy mit TLS auf true setzen)
COOKIE_SECURE = os.environ.get("CM_COOKIE_SECURE", "false").lower() in ("1", "true", "yes")

LE_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
LE_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"

for d in (DATA_DIR, LEGO_DIR, WORK_DIR):
    d.mkdir(parents=True, exist_ok=True)
