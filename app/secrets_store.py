# © Sebastian Hansen 2026
"""Fernet-Verschlüsselung für gespeicherte Zugangsdaten."""
import base64
import hashlib
import json
import os

from cryptography.fernet import Fernet

from config import KEY_FILE, SECRET_KEY_ENV


def _load_key() -> bytes:
    if SECRET_KEY_ENV:
        # Beliebiger String -> stabiler Fernet-Key
        return base64.urlsafe_b64encode(hashlib.sha256(SECRET_KEY_ENV.encode()).digest())
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes().strip()
    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)
    os.chmod(KEY_FILE, 0o600)
    return key


_fernet = Fernet(_load_key())


def encrypt_json(obj) -> str:
    return _fernet.encrypt(json.dumps(obj).encode()).decode()


def decrypt_json(token: str):
    if not token:
        return None
    return json.loads(_fernet.decrypt(token.encode()).decode())


def session_secret() -> str:
    """Ableitung des Session-Signaturschlüssels aus dem Master-Key."""
    return hashlib.sha256(b"session:" + _load_key()).hexdigest()
