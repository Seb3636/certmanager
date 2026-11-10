# © Sebastian Hansen 2026
"""Zertifikatsausstellung über die lego-CLI (DNS-01)."""
import json
import re
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable

import certs
import db
from config import LE_PRODUCTION, LE_STAGING, LEGO_BIN, LEGO_DIR, DATA_DIR, WORK_DIR
from dns_providers import build_env

MANUAL_DIR = WORK_DIR / "manual"
_MANUAL_RE = re.compile(r"CMMANUAL (present|cleanup) (\S+) (\S+)")

PASSTHROUGH_ENV = ("PATH", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY",
                   "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "PLAYWRIGHT_BROWSERS_PATH")


def acme_server(settings: dict) -> str:
    mode = settings.get("acme_server", "production")
    if mode == "staging":
        return LE_STAGING
    if mode == "custom" and settings.get("acme_server_custom"):
        return settings["acme_server_custom"].strip()
    return LE_PRODUCTION


def domains_of(cert_row: dict) -> list[str]:
    return [d for d in json.loads(cert_row["domains"] or "[]") if d]


def _redactor(secrets_: list[str]) -> Callable[[str], str]:
    vals = sorted({s for s in secrets_ if s and len(s) >= 6}, key=len, reverse=True)

    def red(line: str) -> str:
        for v in vals:
            line = line.replace(v, "***")
        return line
    return red


def manual_pending(cert_id: int) -> dict | None:
    """Offener manueller TXT-Eintrag ({fqdn, value, since, deadline}) oder None."""
    p = MANUAL_DIR / f"cert-{cert_id}.json"
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def _manual_set(cert_id: int, data: dict | None) -> None:
    MANUAL_DIR.mkdir(parents=True, exist_ok=True)
    p = MANUAL_DIR / f"cert-{cert_id}.json"
    if data is None:
        p.unlink(missing_ok=True)
    else:
        p.write_text(json.dumps(data))


def issue(cert_row: dict, log: Callable[[str], None],
          on_manual: Callable[[str, str, float], None] | None = None) -> certs.Bundle:
    settings = db.get_settings()
    email = (settings.get("acme_email") or "").strip()
    if not email:
        raise RuntimeError("ACME-E-Mail ist in den Einstellungen nicht gesetzt")
    domains = domains_of(cert_row)
    if not domains:
        raise RuntimeError("Keine Domains hinterlegt")
    acc = db.q1("SELECT * FROM dns_accounts WHERE id=?", (cert_row["dns_account_id"],))
    if not acc:
        raise RuntimeError("DNS-Konto nicht gefunden")
    acc_cfg = db.load_cfg(acc)
    code, provider_env, dns_flags = build_env(acc["provider"], acc_cfg, settings.get("dns_resolvers", ""))

    cid = cert_row["id"]
    cert_name = f"cert-{cid}"
    path = LEGO_DIR / cert_name
    path.mkdir(parents=True, exist_ok=True)
    shared_accounts = LEGO_DIR / "accounts"
    shared_accounts.mkdir(parents=True, exist_ok=True)
    link = path / "accounts"
    if not link.exists() and not link.is_symlink():
        link.symlink_to(shared_accounts, target_is_directory=True)

    # Domainliste geändert -> gespeicherte Ressource verwerfen, damit neu bestellt wird
    issued = json.loads(cert_row.get("issued_domains") or "[]")
    if issued and sorted(issued) != sorted(domains):
        log(f"Domainliste geändert ({', '.join(issued)} -> {', '.join(domains)}), neue Bestellung")
        shutil.rmtree(path / "certificates", ignore_errors=True)

    server = acme_server(settings)
    cmd = [LEGO_BIN, "run",
           "--accept-tos", "--email", email, "--server", server,
           "--path", str(path), "--cert.name", cert_name,
           "--key-type", cert_row["key_type"] or "RSA2048",
           "--dns", code, *dns_flags,
           "--renew-force", "--force-cert-domains", "--no-random-sleep", "--ari-disable"]
    for d in domains:
        cmd += ["-d", d]

    env = {k: os.environ[k] for k in PASSTHROUGH_ENV if k in os.environ}
    env["HOME"] = str(LEGO_DIR)
    env["CM_DATA_DIR"] = str(DATA_DIR)
    env.update(provider_env)

    secret_like = re.compile(r"PASS|TOKEN|SECRET|KEY|AUTH|CRED|PRIVATE", re.I)
    red = _redactor([v for k, v in provider_env.items()
                     if secret_like.search(k) or (acc["provider"] == "lego" and not k.endswith(("_TIMEOUT", "_INTERVAL")))])
    log(f"lego: Server {server}, DNS {code}, Domains {', '.join(domains)}, Key {cert_row['key_type']}")
    manual_timeout = float(provider_env.get("EXEC_PROPAGATION_TIMEOUT") or 0) if acc["provider"] == "manual" else 0
    manual_step = 0  # je Domain eine Autorisierung -> ein Eintrag (nacheinander)
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            bufsize=1, cwd=str(path))
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            log(red(line.rstrip()))
            m = _MANUAL_RE.search(line) if manual_timeout else None
            if m and m.group(1) == "present":
                now = time.time()
                manual_step += 1
                _manual_set(cid, {"fqdn": m.group(2), "value": m.group(3), "since": now,
                                  "deadline": now + manual_timeout, "step": manual_step, "total": len(domains)})
                log(f"MANUELL: TXT-Record {m.group(2)} = \"{m.group(3)}\" beim DNS-Anbieter setzen "
                    f"(Prüfung minütlich, max. {manual_timeout / 3600:.0f} h)")
                if on_manual:
                    on_manual(m.group(2), m.group(3), now + manual_timeout)
            elif m:
                _manual_set(cid, None)
                log(f"MANUELL: Prüfung für {m.group(2)} abgeschlossen – Eintrag wird nicht mehr benötigt")
        rc = proc.wait(timeout=3600)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise RuntimeError("lego: Zeitüberschreitung (60 min)")
    finally:
        if manual_timeout:
            _manual_set(cid, None)
    if rc != 0:
        raise RuntimeError(f"lego beendet mit Code {rc}")

    cdir = path / "certificates"
    crt = cdir / f"{cert_name}.crt"
    key = cdir / f"{cert_name}.key"
    issuer = cdir / f"{cert_name}.issuer.crt"
    if not crt.exists() or not key.exists():
        raise RuntimeError(f"lego erfolgreich, aber {crt.name}/{key.name} fehlen")
    bundle = certs.build_bundle(crt.read_bytes(), key.read_bytes(), issuer.read_bytes() if issuer.exists() else b"")
    certs.save_bundle(cid, bundle)
    log(f"Zertifikat ausgestellt: Serial {bundle.serial}, gültig bis {_fmt(bundle.not_after)}, "
        f"SAN {', '.join(bundle.dns_names)}")
    return bundle


def _fmt(ts: float) -> str:
    import datetime as dt
    return dt.datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M")


def lego_version() -> str:
    try:
        out = subprocess.run([LEGO_BIN, "--version"], capture_output=True, text=True, timeout=10)
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except Exception:  # noqa: BLE001
        return "nicht gefunden"


def remove_state(cert_id: int) -> None:
    shutil.rmtree(LEGO_DIR / f"cert-{cert_id}", ignore_errors=True)
    shutil.rmtree(certs.CERT_STORE / f"cert-{cert_id}", ignore_errors=True)



