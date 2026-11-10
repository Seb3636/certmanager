# © Sebastian Hansen 2026
"""Exportformate für Datei-Ziele: PEM-Varianten, PFX/PKCS#12 und Java KeyStore (JKS)."""
import hashlib
import os
import struct
import time

from cryptography.hazmat.primitives import serialization

import certs

# Code -> (Bezeichnung, Standard-Dateiname, enthält privaten Schlüssel)
FORMATS: dict[str, tuple[str, str, bool]] = {
    "pem_fullchain": ("PEM – Zertifikat + Kette (fullchain)", "fullchain.pem", False),
    "pem_cert": ("PEM – nur Zertifikat", "cert.pem", False),
    "pem_chain": ("PEM – nur Kette (Zwischenzertifikate)", "chain.pem", False),
    "pem_key": ("PEM – privater Schlüssel", "privkey.pem", True),
    "pem_combined": ("PEM – Schlüssel + Zertifikat + Kette", "combined.pem", True),
    "pfx": ("PFX / PKCS#12", "certificate.pfx", True),
    "jks": ("Java KeyStore (JKS)", "keystore.jks", True),
}


def options() -> list[list[str]]:
    return [[k, v[0]] for k, v in FORMATS.items()]


def default_name(fmt: str) -> str:
    return FORMATS.get(fmt, ("", "certificate.bin", True))[1]


def build(fmt: str, bundle: certs.Bundle, opts: dict, cert_name: str, alias: str = "") -> bytes:
    if fmt == "pem_fullchain":
        return bundle.fullchain_pem
    if fmt == "pem_cert":
        return bundle.cert_pem
    if fmt == "pem_chain":
        return bundle.chain_pem
    if fmt == "pem_key":
        return bundle.key_pem
    if fmt == "pem_combined":
        return bundle.key_pem + bundle.fullchain_pem
    if fmt == "pfx":
        return certs.make_pfx(bundle, opts.get("password") or "", cert_name, opts.get("pfx_encryption", "legacy"))
    if fmt == "jks":
        pw = opts.get("password") or ""
        if len(pw) < 6:
            raise RuntimeError("JKS: Keystore-Passwort muss mindestens 6 Zeichen haben (Java-Vorgabe)")
        return make_jks(bundle, alias or cert_name, pw, opts.get("key_password") or pw)
    raise RuntimeError(f"Unbekanntes Exportformat: {fmt}")


# ---------------------------------------------------------------- JKS
# Format: Sun JKS v2 (Magic 0xFEEDFEED). Privater Schlüssel geschützt mit dem Sun-"KeyProtector"
# (OID 1.3.6.1.4.1.42.2.17.1.1, SHA1-Keystream), Integrität per SHA1 über Passwort + "Mighty Aphrodite".

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _jks_utf(s: str) -> bytes:
    b = s.encode("utf-8")  # Java modified UTF-8 – für Aliase ohne Sonderfälle identisch
    return struct.pack(">H", len(b)) + b


def _key_protect(pkcs8: bytes, password: str) -> bytes:
    pw = password.encode("utf-16-be")
    salt = os.urandom(20)
    stream, digest = b"", salt
    while len(stream) < len(pkcs8):
        digest = hashlib.sha1(pw + digest).digest()
        stream += digest
    enc = bytes(a ^ b for a, b in zip(pkcs8, stream))
    check = hashlib.sha1(pw + pkcs8).digest()
    oid = bytes([0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x2A, 0x02, 0x11, 0x01, 0x01])  # 1.3.6.1.4.1.42.2.17.1.1
    algo = _der(0x30, oid + b"\x05\x00")
    return _der(0x30, algo + _der(0x04, salt + enc + check))  # EncryptedPrivateKeyInfo


def make_jks(bundle: certs.Bundle, alias: str, store_password: str, key_password: str) -> bytes:
    key = serialization.load_pem_private_key(bundle.key_pem, password=None)
    pkcs8 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
    chain = [bundle.leaf] + list(bundle.intermediates)
    body = struct.pack(">III", 0xFEEDFEED, 2, 1)
    body += struct.pack(">I", 1) + _jks_utf(alias.lower()) + struct.pack(">q", int(time.time() * 1000))
    protected = _key_protect(pkcs8, key_password)
    body += struct.pack(">I", len(protected)) + protected + struct.pack(">I", len(chain))
    for c in chain:
        der = c.public_bytes(serialization.Encoding.DER)
        body += _jks_utf("X.509") + struct.pack(">I", len(der)) + der
    mac = hashlib.sha1(store_password.encode("utf-16-be") + b"Mighty Aphrodite" + body).digest()
    return body + mac
