# © Sebastian Hansen 2026
"""Sophos Firewall (SFOS/XGS) – Zertifikat per XML-API hochladen.

SFOS kann ein Zertifikat, das gerade verwendet wird (WAF-Regel, Admin-/User-Portal, SMTP-TLS, SSL-VPN …),
nicht ersetzen. Standard ist deshalb die Rotation: das neue Zertifikat wird unter
<Basisname>_<JJJJMMTT-HHMM> (Ausstellungszeitpunkt UTC) zusätzlich angelegt, alle Referenzen auf
Vorgänger werden umgestellt und die Vorgänger danach gelöscht. SFOS lehnt das Löschen eines noch
verwendeten Zertifikats ab – eine übersehene Stelle führt daher zu einem Fehler statt zu einem
später ablaufenden Zertifikat.
"""
import datetime as dt
import io
import re
import tarfile
import xml.etree.ElementTree as ET
from typing import Callable
from xml.sax.saxutils import escape

import requests
import urllib3
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding

import certs

NAME_RE = re.compile(r"^[A-Za-z0-9_@.\-]{1,50}$")
STAMP_FMT = "%Y%m%d-%H%M"
STAMP_LEN = 1 + 13  # "_" + JJJJMMTT-HHMM
BASE_MAX = 50 - STAMP_LEN
# Entitäten, die Zertifikate referenzieren (Feld des Zielsystems überschreibt diese Liste)
DEFAULT_REF_ENTITIES = ["FirewallRule", "AdminSettings", "EmailConfiguration", "SSLTunnelAccessSettings"]


class SophosError(RuntimeError):
    def __init__(self, msg: str, result: dict | None = None):
        super().__init__(msg)
        self.result = result  # Teilergebnis (z. B. Verwendungsübersicht), wird auch bei Fehler gespeichert


class SophosApi:
    def __init__(self, cfg: dict, log: Callable[[str], None]):
        self.url = f"https://{cfg['host'].strip()}:{int(cfg.get('port') or 4444)}/webconsole/APIController"
        self.user = cfg["username"]
        self.password = cfg["password"]
        self.verify = bool(cfg.get("verify_tls", True))
        self.log = log
        self.unreadable: set[str] = set()  # Entitäten, die diese Firewall nicht kennt (nur einmal melden)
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

    def get_all(self, entity: str) -> list[ET.Element]:
        """Alle Objekte einer Entität als XML-Elemente (leere Liste bei 'keine Einträge')."""
        r = self.call(f"<Get><{entity}></{entity}></Get>")
        try:
            root = ET.fromstring(r.content)
        except ET.ParseError as e:
            raise SophosError(f"{entity}: Antwort ist kein XML ({e})") from e
        out = []
        for el in root.findall(entity):
            if len(el) == 1 and el[0].tag == "Status":  # z. B. "No. of records Zero."
                continue
            out.append(el)
        st = root.find("Status")
        if not out and st is not None and "zero" not in (st.text or "").lower():
            raise SophosError(f"{entity}: {(st.text or '').strip()} (Code {st.get('code', '?')})")
        return out

    def set_update(self, el: ET.Element) -> tuple[int, str]:
        el = _strip_attrs(el)
        r = self.call(f"<Set operation=\"update\">{ET.tostring(el, encoding='unicode')}</Set>")
        return self.status(r, el.tag)

    def remove(self, entity: str, name: str) -> tuple[int, str]:
        r = self.call(f"<Remove><{entity}><Name>{escape(name)}</Name></{entity}></Remove>")
        return self.status(r, entity)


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


def _strip_attrs(el: ET.Element) -> ET.Element:
    """Kopie ohne transactionid & Co. (Get liefert sie mit, Set erwartet sie nicht)."""
    el = ET.fromstring(ET.tostring(el))
    for e in el.iter():
        e.attrib.pop("transactionid", None)
    return el


def rotated_name(base: str, bundle: certs.Bundle) -> str:
    stamp = dt.datetime.fromtimestamp(bundle.not_before, dt.timezone.utc).strftime(STAMP_FMT)
    return f"{base[:BASE_MAX]}_{stamp}"


def _is_cert_tag(tag: str) -> bool:
    return "cert" in tag.lower()


def replace_references(api: SophosApi, entities: list[str], is_old: Callable[[str], bool], new: str,
                       log: Callable[[str], None]) -> tuple[int, list[str], dict]:
    """Ersetzt in allen genannten Entitäten Zertifikatsreferenzen auf Vorgänger durch `new`.
    Liefert (Anzahl umgestellter Objekte, Fehler, {(Entität, Objekt): [alte Namen]})."""
    changed, errors, before = 0, [], {}
    updated_rules: set[str] = set()
    groups: list[ET.Element] = []
    for entity in entities:
        if entity in api.unreadable:
            continue
        try:
            objs = api.get_all(entity)
        except SophosError as e:
            api.unreadable.add(entity)
            log(f"Sophos: {entity} nicht lesbar – übersprungen ({e})")
            continue
        if entity == "FirewallRule" and objs:
            # Regel-Updates können eine Regel aus ihrer Gruppe lösen -> Gruppen vorher sichern
            try:
                groups = api.get_all("FirewallRuleGroup")
            except SophosError:
                groups = []
        for obj in objs:
            hits = [e for e in obj.iter() if e is not obj and _is_cert_tag(e.tag)
                    and (e.text or "").strip() and is_old(e.text.strip())]
            if not hits:
                continue
            label = (obj.findtext("Name") or entity).strip()
            olds = sorted({h.text.strip() for h in hits})
            before[(entity, label)] = olds
            for h in hits:
                h.text = new
            if obj.find("Name") is not None:
                payload = obj  # Listen-Objekte (z. B. Regeln) nur vollständig aktualisierbar
            else:
                # Einstellungs-Objekte: nur die betroffenen Abschnitte senden (z. B. WebAdminSettings)
                tops = {c for c in obj if any(h is c or h in c.iter() for h in hits)}
                if all(len(c) for c in tops):
                    payload = ET.Element(obj.tag)
                    payload.extend(c for c in obj if c in tops)
                else:
                    payload = obj
            code, text = api.set_update(payload)
            where = f"{entity} '{label}'" if label != entity else entity
            if code == 200:
                changed += 1
                log(f"Sophos: {where}: {', '.join(olds)} → {new}")
                if entity == "FirewallRule":
                    updated_rules.add(label)
            else:
                errors.append(f"{where}: {code} {text}")
                log(f"Sophos: {where} konnte nicht umgestellt werden ({code} {text})")
    for g in groups:
        members = {(p.text or "").strip() for p in g.iter("SecurityPolicy")}
        if members & updated_rules:
            code, text = api.set_update(g)
            gname = (g.findtext("Name") or "").strip()
            log(f"Sophos: Regelgruppe '{gname}' " + ("wiederhergestellt" if code == 200 else f"Fehler: {code} {text}"))
    return changed, errors, before


# ---------------------------------------------------------------- Verwendungsübersicht

def host_covered(host: str, names: list[str]) -> bool:
    """Deckt einer der SAN-Einträge den Hostnamen ab? Wildcard gilt für genau eine Ebene
    (*.example.de deckt www.example.de, aber weder example.de noch a.b.example.de)."""
    h = host.strip().lower().rstrip(".")
    for n in names:
        n = n.lower().rstrip(".")
        if n == h:
            return True
        if n.startswith("*.") and "." in h and h.split(".", 1)[1] == n[2:] and h.split(".", 1)[0] not in ("", "*"):
            return True
    return False


def scan_usages(api: SophosApi, entities: list[str], pattern: re.Pattern, current: str, dns_names: list[str],
                log: Callable[[str], None], before: dict | None = None) -> list[dict]:
    """Alle Stellen, die ein Zertifikat dieser Zuordnung (Basisname/Zeitstempel-Namen) verwenden,
    inkl. der WAF-Hostnamen und ob das Zertifikat sie abdeckt. Zusätzlich WAF-Regeln mit anderem
    Zertifikat, deren Hostnamen dieses Zertifikat vollständig abdecken würde (Status 'fremd')."""
    out = []
    before = before or {}
    for entity in entities:
        if entity in api.unreadable:
            continue
        try:
            objs = api.get_all(entity)
        except SophosError as e:
            api.unreadable.add(entity)
            log(f"Sophos: {entity} nicht lesbar – übersprungen ({e})")
            continue
        for obj in objs:
            label = (obj.findtext("Name") or entity).strip()
            hosts = [(d.text or "").strip() for d in obj.iter("Domain") if (d.text or "").strip()]
            host_info = [{"name": h, "ok": host_covered(h, dns_names)} for h in hosts]
            refs = [(e.tag, (e.text or "").strip()) for e in obj.iter()
                    if e is not obj and _is_cert_tag(e.tag) and (e.text or "").strip()]
            mine = [(t, v) for t, v in refs if pattern.match(v)]
            for tag, val in mine:
                if val != current:
                    status = "alt"
                elif host_info and not all(h["ok"] for h in host_info):
                    status = "hostname"
                else:
                    status = "ok"
                out.append({"entity": entity, "object": label, "field": tag, "cert": val,
                            "before": before.get((entity, label), []), "hostnames": host_info, "status": status})
            if not mine and entity == "FirewallRule" and host_info and all(h["ok"] for h in host_info):
                other = next((v for t, v in refs if t == "Certificate"), None)
                if other:
                    out.append({"entity": entity, "object": label, "field": "Certificate", "cert": other,
                                "before": [], "hostnames": host_info, "status": "fremd"})
    return out


def _log_usages(usages: list[dict], log: Callable[[str], None]) -> None:
    txt = {"ok": "OK", "alt": "ZEIGT NOCH AUF VORGÄNGER", "hostname": "HOSTNAME NICHT ABGEDECKT",
           "fremd": "nutzt anderes Zertifikat, Hostnamen wären abgedeckt"}
    if not usages:
        log("Sophos:   keine Verwendung gefunden")
    for u in usages:
        hosts = ", ".join(h["name"] + ("" if h["ok"] else " (!)") for h in u["hostnames"])
        log(f"Sophos:   {u['entity']} '{u['object']}' → {u['cert']}" + (f" [{hosts}]" if hosts else "")
            + f" – {txt.get(u['status'], u['status'])}")


def _uncovered(usages: list[dict]) -> list[str]:
    return sorted({h["name"] for u in usages if u["status"] != "fremd" for h in u["hostnames"] if not h["ok"]})


def _pattern(base: str) -> re.Pattern:
    return re.compile(rf"^{re.escape(base)}(_\d{{8}}-\d{{4}})?$")


def inspect(system_row: dict, cfg: dict, opts: dict, bundle: certs.Bundle | None,
            log: Callable[[str], None]) -> dict:
    """Nur lesen: aktuelle Verwendungen auf der Firewall (für die Übersicht in der UI)."""
    base = (opts.get("cert_name") or "").strip()
    fixed = opts.get("name_mode", "timestamp") == "fixed"
    if not fixed:
        base = base[:BASE_MAX]
    prev = opts.get("_last_result") or {}
    api = SophosApi(cfg, log)
    if fixed:
        current, pattern = base, re.compile(rf"^{re.escape(base)}$")
    else:
        pattern = _pattern(base)
        if bundle and api.exists("Certificate", rotated_name(base, bundle))[0]:
            current = rotated_name(base, bundle)
        else:
            current = prev.get("name") or base
    names = bundle.dns_names if bundle else []
    usages = scan_usages(api, _ref_entities(cfg), pattern, current, names, log)
    uncovered = _uncovered(usages)
    return {"current": current, "dns_names": names, "usages": usages, "uncovered": uncovered,
            "checked": dt.datetime.now(dt.timezone.utc).timestamp()}


def _upload(api: SophosApi, name: str, op: str, bundle: certs.Bundle, log: Callable[[str], None]) -> None:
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
        hint = ""
        if op == "update" and re.search(r"use|verwend|referen", text, re.I):
            hint = " – Zertifikat ist in Verwendung; 'Namensschema: mit Zeitstempel' verwenden"
        raise SophosError(f"Upload fehlgeschlagen: Status {code} – {text}{hint}")
    log(f"Sophos: {text}")


def _verify(api: SophosApi, name: str, bundle: certs.Bundle, log: Callable[[str], None]) -> bool:
    """True, wenn das Zertifikat existiert und (sofern auslesbar) die erwartete Seriennummer hat."""
    found, archive = api.exists("Certificate", name)
    if not found:
        return False
    stored = _stored_serial(archive) if archive else None
    if stored and stored.lower() != bundle.serial.lower():
        raise SophosError(f"Kontrolle fehlgeschlagen: '{name}' hat Serial {stored}, erwartet {bundle.serial}")
    log(f"Sophos: Kontrolle '{name}' OK" + (f" (Serial {stored})" if stored else " (Serial nicht auslesbar)"))
    return True


def _ref_entities(cfg: dict) -> list[str]:
    raw = (cfg.get("ref_entities") or "").strip()
    if not raw:
        return list(DEFAULT_REF_ENTITIES)
    return [x for x in re.split(r"[\s,;]+", raw) if re.match(r"^[A-Za-z][A-Za-z0-9]*$", x)]


def deploy(system_row: dict, cfg: dict, opts: dict, bundle: certs.Bundle, cert_row: dict,
           log: Callable[[str], None]) -> dict:
    base = (opts.get("cert_name") or "").strip()
    if not NAME_RE.match(base):
        raise SophosError("Zertifikatsname ungültig (1–50 Zeichen, A-Z a-z 0-9 _ @ . -)")
    api = SophosApi(cfg, log)

    if opts.get("upload_ca", True):
        upload_intermediates(api, bundle, log)

    if opts.get("name_mode", "timestamp") == "fixed":
        return _deploy_fixed(api, base, _ref_entities(cfg), bundle, log)
    return _deploy_rotate(api, base, cfg, opts, bundle, log)


def _deploy_fixed(api: SophosApi, name: str, entities: list[str], bundle: certs.Bundle,
                  log: Callable[[str], None]) -> dict:
    found, _ = api.exists("Certificate", name)
    op = "update" if found else "add"
    log(f"Sophos: Zertifikat '{name}' {'wird ersetzt' if found else 'wird neu angelegt'}")
    _upload(api, name, op, bundle, log)
    if not _verify(api, name, bundle, log):
        raise SophosError("Kontrolle fehlgeschlagen: Zertifikat nach Upload nicht auffindbar")
    usages = scan_usages(api, entities, re.compile(rf"^{re.escape(name)}$"), name, bundle.dns_names, log)
    _log_usages(usages, log)
    return {"name": name, "operation": op, "serial": bundle.serial, "usages": usages,
            "checked": dt.datetime.now(dt.timezone.utc).timestamp()}


def _deploy_rotate(api: SophosApi, base: str, cfg: dict, opts: dict, bundle: certs.Bundle,
                   log: Callable[[str], None]) -> dict:
    if len(base) > BASE_MAX:
        log(f"Sophos: Basisname auf {BASE_MAX} Zeichen gekürzt (Platz für Zeitstempel)")
    base = base[:BASE_MAX]
    new = rotated_name(base, bundle)
    prev = opts.get("_last_result") or {}

    # 1. Neues Zertifikat zusätzlich anlegen (bei Wiederholung bereits vorhanden -> nur prüfen)
    if _verify(api, new, bundle, log):
        log(f"Sophos: Zertifikat '{new}' bereits vorhanden – Upload übersprungen")
        op = "vorhanden"
    else:
        log(f"Sophos: Zertifikat '{new}' wird neu angelegt")
        _upload(api, new, "add", bundle, log)
        if not _verify(api, new, bundle, log):
            raise SophosError("Kontrolle fehlgeschlagen: Zertifikat nach Upload nicht auffindbar")
        op = "add"

    # 2. Alle Referenzen auf Vorgänger (fester Altname oder ältere Zeitstempel-Namen) umstellen
    pattern = _pattern(base)
    known_old = {n for n in [prev.get("name"), *(prev.get("pending_remove") or [])] if n}
    is_old = lambda n: n != new and (bool(pattern.match(n)) or n in known_old)  # noqa: E731
    entities = _ref_entities(cfg)
    log(f"Sophos: Suche Verwendungen in {', '.join(entities)}")
    changed, errors, before = replace_references(api, entities, is_old, new, log)
    if not changed and not errors:
        log("Sophos: keine Verwendung eines Vorgängers gefunden")

    # Kontrolle: neu auslesen – zeigt jede Stelle auf das neue Zertifikat, sind die Hostnamen abgedeckt?
    log("Sophos: Kontrolle der Zuordnung nach dem Tausch:")
    usages = scan_usages(api, entities, pattern, new, bundle.dns_names, log, before)
    _log_usages(usages, log)
    lost = [f"{e} '{o}'" for (e, o) in before if not any(u["entity"] == e and u["object"] == o
                                                         and u["cert"] == new for u in usages)]
    stale = [f"{u['entity']} '{u['object']}'" for u in usages if u["status"] == "alt"]
    if lost or stale:
        errors.append("nach dem Tausch nicht auf neuem Zertifikat: " + ", ".join(sorted(set(lost + stale))))
    uncovered = _uncovered(usages)
    if uncovered:
        log(f"Sophos: WARNUNG – vom Zertifikat nicht abgedeckte Hostnamen: {', '.join(uncovered)} "
            f"(Zertifikat: {', '.join(bundle.dns_names)})")

    # 3. Vorgänger löschen – SFOS verweigert das, solange noch etwas darauf zeigt
    seen_old = {n for olds in before.values() for n in olds}
    candidates = sorted(n for n in known_old | seen_old | {base} if n != new)
    pending, removed = [], []
    if opts.get("remove_old", True):
        for old in candidates:
            if not api.exists("Certificate", old)[0]:
                continue
            code, text = api.remove("Certificate", old)
            if code == 200:
                removed.append(old)
                log(f"Sophos: altes Zertifikat '{old}' gelöscht")
            else:
                pending.append(old)
                log(f"Sophos: altes Zertifikat '{old}' nicht löschbar ({code} {text})")
    else:
        pending = [n for n in candidates if api.exists("Certificate", n)[0]]
        if pending:
            log(f"Sophos: alte Zertifikate bleiben bestehen: {', '.join(pending)}")

    result = {"name": new, "base": base, "operation": op, "serial": bundle.serial,
              "references_updated": changed, "removed": removed, "pending_remove": pending,
              "usages": usages, "uncovered": uncovered, "checked": dt.datetime.now(dt.timezone.utc).timestamp()}
    if errors:
        raise SophosError("Neues Zertifikat angelegt, aber nicht alle Verwendungen umgestellt: " + "; ".join(errors),
                          result)
    if pending and opts.get("remove_old", True):
        raise SophosError(f"Neues Zertifikat '{new}' aktiv, aber Vorgänger {', '.join(pending)} sind noch in "
                          f"Verwendung (Stelle wurde nicht automatisch erkannt). Bitte auf der Firewall auf "
                          f"'{new}' umstellen bzw. die Entität unter 'Entitäten mit Zertifikatsbezug' ergänzen.",
                          result)
    return result


def test(system_row: dict, cfg: dict, log: Callable[[str], None]) -> str:
    return SophosApi(cfg, log).test()
