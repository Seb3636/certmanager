# © Sebastian Hansen 2026
"""DNS-Provider-Definitionen (UI-Schema) und Übersetzung in lego-Umgebungsvariablen."""
import json
import sys

from config import APP_DIR

LEGO_CATALOG: list[dict] = json.loads((APP_DIR / "lego_providers.json").read_text(encoding="utf-8"))
LEGO_CODES = {p["code"] for p in LEGO_CATALOG}

COMMON_FIELDS = [
    {"key": "propagation_timeout", "label": "Propagation-Timeout (Sek.)", "type": "number", "default": 300,
     "help": "Maximale Wartezeit, bis der TXT-Record auf den autoritativen Nameservern sichtbar ist."},
    {"key": "polling_interval", "label": "Prüfintervall (Sek.)", "type": "number", "default": 10},
    {"key": "propagation_wait", "label": "Feste Wartezeit statt Prüfung (Sek.)", "type": "number", "default": 0,
     "help": "0 = Propagation aktiv prüfen (empfohlen). >0 = Prüfungen abschalten und nur warten."},
    {"key": "disable_ans", "label": "Prüfung autoritativer NS abschalten", "type": "bool", "default": False,
     "help": "Nur aktivieren, wenn die autoritativen Nameserver von hier nicht erreichbar sind."},
    {"key": "resolvers", "label": "DNS-Resolver (überschreibt global)", "type": "text", "default": "",
     "help": "z. B. 1.1.1.1:53,9.9.9.9:53 – leer = globale Einstellung."},
]

PROVIDERS: dict[str, dict] = {
    "cloudflare": {
        "label": "Cloudflare",
        "hint": "API-Token mit Zone:Read + DNS:Edit. Ziel auch für CNAME-Delegation (_acme-challenge) anderer Provider.",
        "fields": [
            {"key": "api_token", "label": "API-Token (DNS:Edit)", "type": "password", "secret": True, "required": True},
            {"key": "zone_token", "label": "Zone-Token (Zone:Read, optional)", "type": "password", "secret": True},
        ],
        "defaults": {"propagation_timeout": 180, "polling_interval": 5},
    },
    "strato": {
        "label": "Strato (Kundenlogin)",
        "hint": "Keine offizielle API – Login ins Kunden-Frontend (strato-certbot). Achtung: das Speichern der "
                "TXT-Records über das Strato-Formular setzt die SPF-Einstellung der Domain auf 'NONE'. "
                "Robuster: _acme-challenge per CNAME auf eine Cloudflare-Zone delegieren.",
        "fields": [
            {"key": "username", "label": "Kundennummer / Benutzer", "type": "text", "required": True},
            {"key": "password", "label": "Passwort", "type": "password", "secret": True, "required": True},
            {"key": "totp_secret", "label": "2FA TOTP-Secret (optional)", "type": "password", "secret": True},
            {"key": "totp_devicename", "label": "2FA Gerätename (optional)", "type": "text"},
            {"key": "api_url", "label": "Kundenservice-URL", "type": "text",
             "default": "https://www.strato.de/apps/CustomerService"},
            {"key": "waiting_time", "label": "Wartezeit nach Setzen (Sek.)", "type": "number", "default": 10},
        ],
        "defaults": {"propagation_timeout": 1200, "polling_interval": 20},
    },
    "hosteurope": {
        "label": "Host Europe (KIS)",
        "hint": "Keine offizielle API – Browser-Automatisierung des KIS (Headless Chromium). Pro Name muss ein "
                "TXT-Record _acme-challenge.<name> im KIS bereits existieren (Wert beliebig). SMS-2FA ist nicht "
                "automatisierbar. Robuster: _acme-challenge per CNAME auf eine Cloudflare-Zone delegieren.",
        "fields": [
            {"key": "username", "label": "KIS-Benutzer (E-Mail/Kundennr.)", "type": "text", "required": True},
            {"key": "password", "label": "Passwort", "type": "password", "secret": True, "required": True},
            {"key": "totp_secret", "label": "2FA TOTP-Secret (optional)", "type": "password", "secret": True},
            {"key": "dns_url", "label": "URL DNS-Bearbeitung ({domain} = Zone)", "type": "text", "required": True,
             "default": "https://kis.hosteurope.de/administration/domainservices/index.php?menu=2&mode=autodns&submode=edit&domain={domain}",
             "help": "Im KIS unter Domainservices › Namensserver-/DNS-Einträge die URL einer Zone kopieren und "
                     "den Domainnamen durch {domain} ersetzen."},
            {"key": "zones", "label": "Zonen (optional, je Zeile)", "type": "textarea",
             "help": "Nur nötig bei Mehrteil-TLDs (z. B. example.co.uk). Standard: letzte zwei Labels."},
        ],
        "defaults": {"propagation_timeout": 1200, "polling_interval": 20},
    },
    "lego": {
        "label": "Anderer Provider (lego, ~220 Anbieter)",
        "hint": "Provider-Code wählen; die Zugangsdaten werden als Umgebungsvariablen an lego übergeben.",
        "fields": [
            {"key": "provider_code", "label": "Provider", "type": "lego_provider", "required": True},
            {"key": "env", "label": "Umgebungsvariablen", "type": "env", "secret": True},
        ],
        "defaults": {"propagation_timeout": 300, "polling_interval": 10},
    },
    "manual": {
        "label": "Manuell (TXT-Record per Hand)",
        "hint": "Für DNS-Anbieter ohne API (z. B. Host Europe). Bei jeder Ausstellung/Erneuerung zeigt CertManager "
                "je Name einen TXT-Wert an (Zertifikat öffnen) und schickt ihn per Mail. Den Wert beim DNS-Anbieter "
                "eintragen – CertManager prüft minütlich und macht automatisch weiter. Mehrere Namen werden "
                "nacheinander abgefragt. SMTP in den Einstellungen einrichten, damit die Mails ankommen.",
        "fields": [
            {"key": "wait_hours", "label": "Max. Wartezeit auf den Eintrag (Stunden)", "type": "number",
             "default": 72, "help": "Danach bricht die Ausstellung ab und wird später neu versucht (max. 160)."},
        ],
        "common": ["disable_ans", "resolvers"],
        "defaults": {},
    },
}


def schema() -> dict:
    out = {}
    for code, p in PROVIDERS.items():
        common = []
        for f in COMMON_FIELDS:
            if "common" in p and f["key"] not in p["common"]:
                continue
            f2 = dict(f)
            if f["key"] in p.get("defaults", {}):
                f2["default"] = p["defaults"][f["key"]]
            common.append(f2)
        out[code] = {"label": p["label"], "hint": p["hint"], "fields": p["fields"] + common}
    return out


def secret_keys(provider: str) -> set[str]:
    return {f["key"] for f in PROVIDERS.get(provider, {}).get("fields", []) if f.get("secret")}


def build_env(provider: str, cfg: dict, global_resolvers: str) -> tuple[str, dict, list[str]]:
    """Liefert (lego --dns code, env, zusätzliche lego-Flags)."""
    env: dict[str, str] = {}
    defaults = PROVIDERS.get(provider, {}).get("defaults", {})
    timeout = int(cfg.get("propagation_timeout") or defaults.get("propagation_timeout") or 300)
    interval = int(cfg.get("polling_interval") or defaults.get("polling_interval") or 10)

    if provider == "cloudflare":
        code = "cloudflare"
        env["CF_DNS_API_TOKEN"] = cfg.get("api_token", "")
        if cfg.get("zone_token"):
            env["CF_ZONE_API_TOKEN"] = cfg["zone_token"]
        env["CLOUDFLARE_PROPAGATION_TIMEOUT"] = str(timeout)
        env["CLOUDFLARE_POLLING_INTERVAL"] = str(interval)
    elif provider in ("strato", "hosteurope"):
        code = "exec"
        hook = APP_DIR / "hooks" / f"{provider}_hook.py"
        env["EXEC_PATH"] = str(hook)
        env["EXEC_PROPAGATION_TIMEOUT"] = str(timeout)
        env["EXEC_POLLING_INTERVAL"] = str(interval)
        # Sequenziell: jeder Name wird einzeln gesetzt, validiert und entfernt
        # (wichtig für *.example.com + example.com auf demselben TXT-Namen)
        env["EXEC_SEQUENCE_INTERVAL"] = "5"
        env["CMHOOK_PYTHON"] = sys.executable
        for k, v in cfg.items():
            if k in {f["key"] for f in PROVIDERS[provider]["fields"]}:
                env[f"CMHOOK_{k.upper()}"] = "" if v is None else str(v)
    elif provider == "lego":
        code = (cfg.get("provider_code") or "").strip()
        if code not in LEGO_CODES:
            raise ValueError(f"Unbekannter lego-Provider: {code!r}")
        for k, v in (cfg.get("env") or {}).items():
            if k and v not in (None, ""):
                env[str(k).strip()] = str(v)
        prefix = code.upper().replace("-", "_")
        env.setdefault(f"{prefix}_PROPAGATION_TIMEOUT", str(timeout))
        env.setdefault(f"{prefix}_POLLING_INTERVAL", str(interval))
    elif provider == "manual":
        # Hook meldet nur den Wert; lego wartet per Propagationsprüfung, bis der Eintrag sichtbar ist
        code = "exec"
        hours = min(max(float(cfg.get("wait_hours") or 72), 1), 160)  # ACME-Autorisierungen gelten 7 Tage
        env["EXEC_PATH"] = str(APP_DIR / "hooks" / "manual_hook.py")
        env["EXEC_PROPAGATION_TIMEOUT"] = str(int(hours * 3600))
        env["EXEC_POLLING_INTERVAL"] = "60"
        env["EXEC_SEQUENCE_INTERVAL"] = "5"
    else:
        raise ValueError(f"Unbekannter DNS-Typ: {provider}")

    flags: list[str] = []
    resolvers = (cfg.get("resolvers") or global_resolvers or "").strip()
    if resolvers:
        flags += ["--dns.resolvers", resolvers]
    wait = int(cfg.get("propagation_wait") or 0)
    if wait > 0:
        flags += ["--dns.propagation.wait", f"{wait}s"]
    elif cfg.get("disable_ans"):
        flags += ["--dns.propagation.disable-ans"]
    return code, env, flags
