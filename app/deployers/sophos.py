# © Sebastian Hansen 2026
"""Sophos Firewall (SFOS/XGS) – Zertifikat per XML-API hochladen bzw. unter gleichem Namen ersetzen."""
import io
import re
import tarfile
from typing import Callable
from xml.sax.saxutils import escape

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding

import certs

NAME_RE = re.compile(r"^[A-Za-z0-9_@.\-]{1,50}$")


class SophosError(RuntimeError):
    pass


class SophosApi:
    def __init__(self, cfg: dict, log: Callable[[str], None]):
        self.url = f"https://{cfg['host'].strip()}:{int(cfg.get('port') or 4444)}/webconsole/APIController"
        self.user = cfg["username"]
        self.password = cfg["password"]
        self.verify = bool(cfg.get("verify_tls", True))
        self.log = log
        if not self.verify:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _xml(self, inner: str) -> str:
        return (f"<Request><Login><Username>{escape(self.user)}</Username>"
                f"<Password>{escape(self.password)}</Password></Login>{inner}</Request>")

    def call(self, inner: str, files: list | None = None) -> requests.Response:
        # Immer multipart/form-data (wie curl -F "reqxml=..."), Dateien als weitere Teile
        parts = [("reqxml", (None, self._xml(inner)))] + (files or [])
        try:
            r = requests.post(self.url, files=parts, verify=self.verify, timeout=90)
        except requests.exceptions.SSLError as e:
            raise SophosError(f"TLS-Fehler zu {self.url} (ggf. 'TLS-Zertifikat prüfen' deaktivieren): {e}") from e
        except requests.exceptions.RequestException as e:
            raise SophosError(f"Keine Verbindung zu {self.url}: {e}") from e
        if r.status_code >= 400:
            raise SophosError(f"HTTP {r.status_code} von {self.url}: {r.text[:200]}")
        ctype = r.headers.get("Content-Type", "")
        if "xml" in ctype or r.content[:1] == b"<":
            txt = r.text
            m = re.search(r"<status>\s*Authentication\s+(\w+)\s*</status>", txt, re.I)
            if m and m.group(1).lower() != "successful":
                raise SophosError(f"Anmeldung an der API fehlgeschlagen ({m.group(1)}). Benutzer/Passwort und "
                                  f"erlaubte IP unter Sicherung & Firmware › API prüfen.")
            if re.search(r"API operations are not allowed from the requester IP", txt, re.I):
                raise SophosError("API-Zugriff von dieser IP nicht erlaubt (Sicherung & Firmware › API).")
        return r

    @staticmethod
    def status(resp: requests.Response, entity: str) -> tuple[int, str]:
        m = re.search(rf"<{entity}[^>]*>.*?<Status code=\"(\d+)\">(.*?)</Status>", resp.text, re.S)
        if not m:
            m = re.search(r"<Status code=\"(\d+)\">(.*?)</Status>", resp.text, re.S)
        if not m:
            m2 = re.search(r"<Status>(.*?)</Status>", resp.text, re.S)
            return -1, (m2.group(1) if m2 else resp.text[:300])
        return int(m.group(1)), m.group(2).strip()

    def exists(self, entity: str, name: str) -> tuple[bool, bytes]:
        inner = (f"<Get><{entity}><Filter><key name=\"Name\" criteria=\"=\">{escape(name)}</key></Filter>"
                 f"</{entity}></Get>")
        r = self.call(inner)
        ctype = r.headers.get("Content-Type", "")
        if "xml" in ctype or r.content[:1] == b"<":
            # XML-Antwort => keine Treffer ("No. of records Zero.") oder Objekt als XML
            return (f"<Name>{escape(name)}</Name>" in r.text), b""
        return True, r.content  # Treffer werden als tar-Archiv geliefert

    def test(self) -> str:
        r = self.call("<Get><AdminSettings></AdminSettings></Get>")
        return "Anmeldung erfolgreich" if r.ok else r.text[:200]


def _stored_serial(archive: bytes) -> str | None:
    """Liest das gespeicherte Zertifikat aus dem Get-Archiv und liefert dessen Seriennummer."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                data = tf.extractfile(m).read()
                for pem in certs.split_pem(data):
                    c = x509.load_pem_x509_certificate(pem)
                    try:
                        c.extensions.get_extension_for_class(x509.BasicConstraints)
                        if c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                            continue
                    except x509.ExtensionNotFound:
                        pass
                    return format(c.serial_number, "x")
    except Exception:  # noqa: BLE001
        return None
    return None


def upload_intermediates(api: SophosApi, bundle: certs.Bundle, log: Callable[[str], None]) -> list[str]:
    done = []
    for inter in bundle.intermediates:
        cn = certs.cn_of(inter.subject) or "Intermediate"
        name = re.sub(r"[^A-Za-z0-9_@.\-]", "_", f"LE_{cn}")[:50]
        found, _ = api.exists("CertificateAuthority", name)
        if found:
            log(f"Sophos: CA {name} bereits vorhanden")
            done.append(name)
            continue
        pem = inter.public_bytes(Encoding.PEM)
        fname = f"{name}.pem"
        inner = (f"<Set operation=\"add\"><CertificateAuthority><Name>{escape(name)}</Name><Format>PEM</Format>"
                 f"<CACertFile>{escape(fname)}</CACertFile></CertificateAuthority></Set>")
        r = api.call(inner, files=[("file", (fname, pem, "application/x-pem-file"))])
        code, text = api.status(r, "CertificateAuthority")
        if code == 200:
            log(f"Sophos: CA {name} hochgeladen")
            done.append(name)
        else:
            log(f"Sophos: CA {name} konnte nicht hochgeladen werden ({code} {text}) – wird ignoriert")
    return done


def deploy(system_row: dict, cfg: dict, opts: dict, bundle: certs.Bundle, cert_row: dict,
           log: Callable[[str], None]) -> dict:
    name = (opts.get("cert_name") or "").strip()
    if not NAME_RE.match(name):
        raise SophosError("Zertifikatsname ungültig (1–50 Zeichen, A-Z a-z 0-9 _ @ . -)")
    api = SophosApi(cfg, log)

    if opts.get("upload_ca", True):
        upload_intermediates(api, bundle, log)

    found, _ = api.exists("Certificate", name)
    op = "update" if found else "add"
    log(f"Sophos: Zertifikat '{name}' {'wird ersetzt' if found else 'wird neu angelegt'}")
    cert_file, key_file = f"{name}.pem", f"{name}.key"
    # Klassisches PEM-Format (BEGIN RSA/EC PRIVATE KEY) – von SFOS am zuverlässigsten akzeptiert
    key_trad = serialization.load_pem_private_key(bundle.key_pem, password=None).private_bytes(
        Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    inner = (f"<Set operation=\"{op}\"><Certificate><Name>{escape(name)}</Name>"
             f"<Action>UploadCertificate</Action><CertificateFormat>pem</CertificateFormat>"
             f"<CertificateFile>{escape(cert_file)}</CertificateFile>"
             f"<PrivateKeyFile>{escape(key_file)}</PrivateKeyFile></Certificate></Set>")
    # Feldname "file" wie im erprobten Upload (tiqi-group); die Zuordnung erfolgt über den Dateinamen
    files = [
        ("file", (cert_file, bundle.cert_pem, "application/x-pem-file")),
        ("file", (key_file, key_trad, "application/x-pem-file")),
    ]
    r = api.call(inner, files=files)
    code, text = api.status(r, "Certificate")
    if code != 200:
        raise SophosError(f"Upload fehlgeschlagen: Status {code} – {text}")
    log(f"Sophos: {text}")

    # Kontrolle: gespeichertes Zertifikat auslesen und Seriennummer vergleichen
    found, archive = api.exists("Certificate", name)
    if not found:
        raise SophosError("Kontrolle fehlgeschlagen: Zertifikat nach Upload nicht auffindbar")
    stored = _stored_serial(archive) if archive else None
    if stored and stored.lower() != bundle.serial.lower():
        raise SophosError(f"Kontrolle fehlgeschlagen: Firewall hat Serial {stored}, erwartet {bundle.serial}")
    log("Sophos: Kontrolle OK" + (f" (Serial {stored})" if stored else " (Serial nicht auslesbar)"))
    return {"name": name, "operation": op, "serial": bundle.serial}


def test(system_row: dict, cfg: dict, log: Callable[[str], None]) -> str:
    return SophosApi(cfg, log).test()
