# © Sebastian Hansen 2026
"""Zertifikats-Hilfsfunktionen: Parsen, Kettenaufteilung, PFX-Erzeugung, Dateiablage."""
import json
import re
import secrets
import string
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID, NameOID

from config import DATA_DIR

CERT_STORE = DATA_DIR / "certs"
CERT_STORE.mkdir(parents=True, exist_ok=True)

_PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----\s*", re.S)


@dataclass
class Bundle:
    """Aktueller Stand eines ausgestellten Zertifikats."""
    cert_pem: bytes       # nur Leaf
    chain_pem: bytes      # nur Intermediates
    fullchain_pem: bytes  # Leaf + Intermediates
    key_pem: bytes        # PKCS#8, unverschlüsselt
    leaf: x509.Certificate
    intermediates: list

    @property
    def serial(self) -> str:
        return format(self.leaf.serial_number, "x")

    @property
    def thumbprint(self) -> str:
        return self.leaf.fingerprint(hashes.SHA1()).hex().upper()

    @property
    def not_after(self) -> float:
        return self.leaf.not_valid_after_utc.timestamp()

    @property
    def not_before(self) -> float:
        return self.leaf.not_valid_before_utc.timestamp()

    @property
    def dns_names(self) -> list[str]:
        return san_names(self.leaf)


def split_pem(data: bytes) -> list[bytes]:
    return [m.group(0).strip() + b"\n" for m in _PEM_RE.finditer(data)]


def san_names(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        return ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return []


def cn_of(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else ""


def org_of(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return attrs[0].value if attrs else ""


def build_bundle(fullchain: bytes, key_pem: bytes, issuer_pem: bytes = b"") -> Bundle:
    parts = split_pem(fullchain)
    if not parts:
        raise ValueError("Keine Zertifikate im PEM gefunden")
    leaf = x509.load_pem_x509_certificate(parts[0])
    inter_parts = parts[1:] or split_pem(issuer_pem)
    intermediates = [x509.load_pem_x509_certificate(p) for p in inter_parts]
    # Private Key normalisieren (PKCS#8 PEM)
    key = serialization.load_pem_private_key(key_pem, password=None)
    key_norm = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    return Bundle(
        cert_pem=parts[0],
        chain_pem=b"".join(inter_parts),
        fullchain_pem=parts[0] + b"".join(inter_parts),
        key_pem=key_norm,
        leaf=leaf,
        intermediates=intermediates,
    )


def store_path(cert_id: int) -> Path:
    p = CERT_STORE / f"cert-{cert_id}"
    p.mkdir(parents=True, exist_ok=True)
    return p


def save_bundle(cert_id: int, b: Bundle) -> None:
    p = store_path(cert_id)
    (p / "cert.pem").write_bytes(b.cert_pem)
    (p / "chain.pem").write_bytes(b.chain_pem)
    (p / "fullchain.pem").write_bytes(b.fullchain_pem)
    kp = p / "privkey.pem"
    kp.write_bytes(b.key_pem)
    kp.chmod(0o600)
    (p / "meta.json").write_text(json.dumps({
        "serial": b.serial, "thumbprint": b.thumbprint, "not_after": b.not_after, "dns_names": b.dns_names,
    }))


def load_bundle(cert_id: int) -> Bundle | None:
    p = CERT_STORE / f"cert-{cert_id}"
    if not (p / "fullchain.pem").exists() or not (p / "privkey.pem").exists():
        return None
    return build_bundle((p / "fullchain.pem").read_bytes(), (p / "privkey.pem").read_bytes(),
                        (p / "chain.pem").read_bytes() if (p / "chain.pem").exists() else b"")


def make_pfx(b: Bundle, password: str, friendly_name: str = "", encryption: str = "legacy") -> bytes:
    """PKCS#12 erzeugen.
    legacy = PBE-SHA1-3DES + SHA1-MAC (Windows Server 2012R2/2016 kompatibel)
    aes    = AES-256-CBC + SHA256-MAC (Windows Server 2019+)
    """
    key = serialization.load_pem_private_key(b.key_pem, password=None)
    pw = password.encode()
    if encryption == "aes":
        enc = serialization.BestAvailableEncryption(pw)
    else:
        enc = (serialization.PrivateFormat.PKCS12.encryption_builder()
               .kdf_rounds(2048)
               .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
               .hmac_hash(hashes.SHA1())
               .build(pw))
    return pkcs12.serialize_key_and_certificates(
        name=(friendly_name or (b.dns_names[0] if b.dns_names else "certificate")).encode()[:64],
        key=key, cert=b.leaf, cas=b.intermediates or None, encryption_algorithm=enc)


def random_password(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))
