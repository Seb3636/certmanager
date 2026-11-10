# © Sebastian Hansen 2026
"""Windows-Freigabe (SMB): Zertifikat im gewählten Format als Datei ablegen (atomar, mit Kontrolle)."""
import hashlib
import secrets
from typing import Callable

import smbclient

import certs
import exports
from deployers.linux import _expand, _placeholders


def _kw(cfg: dict, cache: dict) -> dict:
    user = (cfg.get("username") or "").strip()
    domain = (cfg.get("domain") or "").strip()
    if domain and "\\" not in user and "@" not in user:
        user = f"{domain}\\{user}"
    return {"username": user, "password": cfg.get("password") or "", "port": int(cfg.get("port") or 445),
            "encrypt": bool(cfg.get("encrypt")), "connection_timeout": 30, "connection_cache": cache}


def _unc(cfg: dict, *parts: str) -> str:
    segs = [cfg["host"].strip().strip("\\/"), (cfg.get("share") or "").strip().strip("\\/")]
    for p in parts:
        segs += [s for s in p.replace("/", "\\").split("\\") if s and s != "."]
    if ".." in segs:
        raise RuntimeError("'..' ist im Pfad nicht erlaubt")
    return "\\\\" + "\\".join(segs)


def target(cfg: dict, opts: dict, cert_row: dict) -> tuple[str, str, str]:
    """(UNC-Ordner, UNC-Datei, Format) – gleiche Regeln wie die Vorschau in der UI."""
    ph = _placeholders(cert_row)
    fmt = opts.get("format") or "pem_fullchain"
    if fmt not in exports.FORMATS:
        raise RuntimeError(f"Unbekanntes Exportformat: {fmt}")
    name = _expand((opts.get("filename") or "").strip() or exports.default_name(fmt), ph)
    if any(c in name for c in '\\/:*?"<>|'):
        raise RuntimeError(f"Ungültiger Dateiname: {name}")
    folder = _expand((opts.get("remote_dir") or "").strip(), ph)
    return _unc(cfg, folder), _unc(cfg, folder, name), fmt


def deploy(system_row: dict, cfg: dict, opts: dict, bundle: certs.Bundle, cert_row: dict,
           log: Callable[[str], None]) -> dict:
    folder, path, fmt = target(cfg, opts, cert_row)
    alias = _expand((opts.get("alias") or "").strip() or "{domain}", _placeholders(cert_row))
    data = exports.build(fmt, bundle, opts, cert_row["name"], alias)
    cache: dict = {}
    kw = _kw(cfg, cache)
    tmp = f"{path}.cm{secrets.token_hex(3)}"
    try:
        log(f"SMB: verbinde {cfg['host']} als {kw['username']}")
        if folder.count("\\") > 3:  # Unterordner unterhalb der Freigabe
            smbclient.makedirs(folder, exist_ok=True, **kw)
        with smbclient.open_file(tmp, mode="wb", **kw) as f:
            f.write(data)
        smbclient.replace(tmp, path, **kw)
        with smbclient.open_file(path, mode="rb", **kw) as f:
            back = f.read()
        if hashlib.sha256(back).digest() != hashlib.sha256(data).digest():
            raise RuntimeError(f"Kontrolle fehlgeschlagen: {path} weicht vom geschriebenen Inhalt ab")
        log(f"SMB: {path} geschrieben ({exports.FORMATS[fmt][0]}, {len(data)} Bytes, Inhalt geprüft)")
        if fmt == "jks":
            log(f"SMB: JKS-Alias '{alias.lower()}'")
        return {"path": path, "format": fmt, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    except RuntimeError:
        raise
    except Exception as e:  # noqa: BLE001 – smbprotocol-Fehler verständlich weiterreichen
        try:
            smbclient.remove(tmp, **kw)
        except Exception:  # noqa: BLE001
            pass
        raise RuntimeError(f"SMB-Fehler bei {path}: {e}")
    finally:
        smbclient.reset_connection_cache(connection_cache=cache)


def test(system_row: dict, cfg: dict, log: Callable[[str], None]) -> str:
    cache: dict = {}
    kw = _kw(cfg, cache)
    root = _unc(cfg)
    try:
        entries = smbclient.listdir(root, **kw)
        return f"Freigabe {root} erreichbar ({len(entries)} Einträge) – Benutzer {kw['username']}"
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"SMB-Fehler bei {root}: {e}")
    finally:
        smbclient.reset_connection_cache(connection_cache=cache)
