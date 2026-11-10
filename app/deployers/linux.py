# © Sebastian Hansen 2026
"""Linux: Zertifikatsdateien per SFTP ablegen (atomar), optional Befehl ausführen."""
import json
import posixpath
import re
import shlex
from typing import Callable

import certs
from deployers import ssh_common


def _mode(v, default: int) -> int:
    try:
        return int(str(v).strip() or oct(default), 8)
    except ValueError:
        return default


def _mkdirs(sftp, path: str) -> None:
    parts = [p for p in path.split("/") if p]
    cur = "/" if path.startswith("/") else ""
    for p in parts:
        cur = posixpath.join(cur, p) if cur else p
        try:
            sftp.stat(cur)
        except IOError:
            sftp.mkdir(cur, 0o750)


def _placeholders(cert_row: dict) -> dict[str, str]:
    """{name} = Zertifikatsname (dateisystemtauglich), {domain} = erste Domain (* -> wildcard)."""
    domains = json.loads(cert_row.get("domains") or "[]")
    first = (domains[0] if domains else cert_row["name"]).replace("*", "wildcard")
    return {"{name}": re.sub(r"[^A-Za-z0-9._-]", "_", cert_row["name"]),
            "{domain}": re.sub(r"[^A-Za-z0-9._-]", "_", first)}


def _expand(value: str, ph: dict[str, str]) -> str:
    for k, v in ph.items():
        value = value.replace(k, v)
    return value


def deploy(system_row: dict, cfg: dict, opts: dict, bundle: certs.Bundle, cert_row: dict,
           log: Callable[[str], None]) -> dict:
    ph = _placeholders(cert_row)
    rdir = _expand((opts.get("remote_dir") or "").strip(), ph).rstrip("/")
    if not rdir:
        raise RuntimeError("Zielpfad fehlt")
    fmode = _mode(opts.get("file_mode"), 0o644)
    kmode = _mode(opts.get("key_mode"), 0o600)

    files: list[tuple[str, bytes, int]] = []
    mapping = [
        ("name_fullchain", "fullchain.pem", bundle.fullchain_pem, fmode),
        ("name_cert", "cert.pem", bundle.cert_pem, fmode),
        ("name_chain", "chain.pem", bundle.chain_pem, fmode),
        ("name_key", "privkey.pem", bundle.key_pem, kmode),
    ]
    for key, default, data, mode in mapping:
        name = opts.get(key, default)
        if name is None:
            name = default
        name = str(name).strip()
        if name:
            files.append((name, data, mode))
    combined = str(opts.get("name_combined") or "").strip()
    if combined:
        files.append((combined, bundle.key_pem + bundle.fullchain_pem, kmode))
    pfx_name = str(opts.get("name_pfx") or "").strip()
    if pfx_name:
        pw = opts.get("pfx_password") or ""
        files.append((pfx_name, certs.make_pfx(bundle, pw, cert_row["name"], opts.get("pfx_encryption", "aes")), kmode))
    if not files:
        raise RuntimeError("Keine Dateien ausgewählt")

    # Dateiname relativ zum Zielpfad oder absoluter Pfad (beginnt mit /)
    targets: list[tuple[str, bytes, int]] = []
    for name, data, mode in files:
        path = posixpath.normpath(posixpath.join(rdir, _expand(name, ph)))
        if path.endswith("/") or posixpath.basename(path) in ("", ".", ".."):
            raise RuntimeError(f"Ungültiger Dateiname: {name}")
        targets.append((path, data, mode))
    paths = [p for p, _, _ in targets]
    dupes = sorted({p for p in paths if paths.count(p) > 1})
    if dupes:
        raise RuntimeError(f"Mehrere Dateien zeigen auf denselben Pfad: {', '.join(dupes)}")

    client = ssh_common.connect(system_row, cfg, log)
    try:
        sftp = client.open_sftp()
        try:
            user = cfg.get("username", "")
            for d in sorted({posixpath.dirname(p) for p in paths}):
                try:
                    _mkdirs(sftp, d)
                except PermissionError:
                    raise RuntimeError(f"Keine Berechtigung: Benutzer '{user}' darf {d} nicht anlegen")
            for path, data, mode in targets:
                try:
                    ssh_common.sftp_put_atomic(sftp, path, data, mode)
                except PermissionError:
                    raise RuntimeError(f"Keine Berechtigung: Benutzer '{user}' darf in {posixpath.dirname(path)} "
                                       f"nicht schreiben ({posixpath.basename(path)}). Schreibrecht auf das "
                                       f"Verzeichnis nötig (temporäre Datei + Umbenennen).")
                st = sftp.stat(path)
                if st.st_size != len(data):
                    raise RuntimeError(f"Kontrolle fehlgeschlagen: {path} hat {st.st_size} statt {len(data)} Bytes")
                log(f"Linux: {path} ({oct(mode)}) geschrieben")
        finally:
            sftp.close()

        owner = str(opts.get("owner") or "").strip()
        if owner:
            quoted = " ".join(shlex.quote(p) for p in paths)
            rc, out = ssh_common.run(client, f"chown {shlex.quote(owner)} {quoted}", timeout=60)
            if rc != 0:
                raise RuntimeError(f"chown fehlgeschlagen: {out[-400:]}")
            log(f"Linux: Besitzer {owner} gesetzt")

        post = str(opts.get("post_command") or "").strip()
        out = ""
        if post:
            log(f"Linux: führe aus: {post}")
            rc, out = ssh_common.run(client, post, timeout=600)
            for line in out.splitlines()[-30:]:
                log("  " + line)
            if rc != 0:
                raise RuntimeError(f"Befehl beendet mit Code {rc}")
        return {"dir": rdir, "files": paths, "post_output": out[-2000:]}
    finally:
        client.close()


def test(system_row: dict, cfg: dict, log: Callable[[str], None]) -> str:
    client = ssh_common.connect(system_row, cfg, log)
    try:
        rc, out = ssh_common.run(client, "uname -a; id", timeout=30)
        sftp = client.open_sftp()
        sftp.close()
        return (out.splitlines() or ["verbunden"])[0] + " – SFTP OK"
    finally:
        client.close()
