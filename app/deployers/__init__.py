# © Sebastian Hansen 2026
"""Zielsystem-Typen: Verbindungsschema (System) und Optionsschema (Zuordnung Zertifikat -> System)."""
import exports

SSH_FIELDS = [
    {"key": "host", "label": "Host / IP", "type": "text", "required": True},
    {"key": "port", "label": "SSH-Port", "type": "number", "default": 22},
    {"key": "username", "label": "Benutzer", "type": "text", "required": True},
    {"key": "auth", "label": "Anmeldung", "type": "select", "default": "password",
     "options": [["password", "Passwort"], ["key", "Privater Schlüssel"]]},
    {"key": "password", "label": "Passwort", "type": "password", "secret": True, "show_if": {"auth": "password"}},
    {"key": "private_key", "label": "Privater Schlüssel (OpenSSH/PEM)", "type": "textarea", "secret": True,
     "show_if": {"auth": "key"}},
    {"key": "key_passphrase", "label": "Schlüssel-Passphrase", "type": "password", "secret": True,
     "show_if": {"auth": "key"}},
    {"key": "host_key", "label": "Gepinnter Hostkey", "type": "text",
     "help": "Wird beim ersten Verbinden automatisch gesetzt. Leeren, um einen neuen Hostkey zu akzeptieren."},
]

WIN_DEPLOY_FIELDS = [
    {"key": "bind_mode", "label": "IIS-Bindings", "type": "select", "default": "auto",
     "options": [["auto", "Automatisch (Hostname passt / Vorgänger-Zertifikat)"],
                 ["explicit", "Explizit (Liste unten)"],
                 ["none", "Nur importieren"]]},
    {"key": "bindings", "label": "Bindings (Site|Hostname|Port|IP)", "type": "textarea",
     "show_if": {"bind_mode": "explicit"},
     "help": "Eine Zeile je Binding, z. B.  Default Web Site|www.example.de|443  – fehlende Bindings werden "
             "mit SNI angelegt. Leerer Hostname = IP-Binding (ohne SNI)."},
    {"key": "remove_old", "label": "Alte Zertifikate entfernen (wenn ungenutzt)", "type": "bool", "default": True},
    {"key": "exportable", "label": "Privaten Schlüssel exportierbar", "type": "bool", "default": False},
    {"key": "friendly_name", "label": "Anzeigename ({date} = Datum)", "type": "text", "default": ""},
    {"key": "pfx_encryption", "label": "PFX-Verschlüsselung", "type": "select", "default": "legacy",
     "options": [["legacy", "3DES/SHA1 (ab Server 2012 R2)"], ["aes", "AES-256 (ab Server 2019)"]]},
    {"key": "post_ps", "label": "Zusätzliches PowerShell danach (optional)", "type": "textarea",
     "help": "Variablen: $Thumbprint, $OldThumbprints. Beispiel RDP: "
             "Set-WmiInstance -Path (Get-WmiObject -Class Win32_TSGeneralSetting -Namespace root\\cimv2\\terminalservices "
             "-Filter \"TerminalName='RDP-tcp'\").__path -Arguments @{SSLCertificateSHA1Hash=$Thumbprint}"},
]

TYPES: dict[str, dict] = {
    "sophos": {
        "label": "Sophos Firewall (XML-API)",
        "hint": "API unter Sicherung & Firmware › API aktivieren und die IP dieses Containers erlauben. "
                "Der API-Admin braucht Schreibrecht auf Zertifikate, Regeln, Administration, E-Mail und VPN. "
                "SFOS kann verwendete Zertifikate nicht ersetzen: jede Erneuerung wird daher als "
                "<Basisname>_<Zeitstempel> angelegt, alle Verwendungen (WAF-Regeln, Admin-/User-Portal, "
                "SMTP-TLS, SSL-VPN) werden umgestellt und der Vorgänger gelöscht.",
        "fields": [
            {"key": "host", "label": "Host / IP", "type": "text", "required": True},
            {"key": "port", "label": "Admin-Port", "type": "number", "default": 4444},
            {"key": "username", "label": "API-Benutzer", "type": "text", "required": True},
            {"key": "password", "label": "Passwort", "type": "password", "secret": True, "required": True},
            {"key": "verify_tls", "label": "TLS-Zertifikat der Firewall prüfen", "type": "bool", "default": False},
            {"key": "ref_entities", "label": "Entitäten mit Zertifikatsbezug", "type": "text",
             "default": "FirewallRule AdminSettings EmailConfiguration SSLTunnelAccessSettings",
             "help": "API-Entitäten, in denen Verweise auf das alte Zertifikat gesucht und ersetzt werden "
                     "(alle Felder, deren Name 'Cert' enthält). FirewallRule = WAF, AdminSettings = Admin-/"
                     "User-Portal, EmailConfiguration = SMTP-TLS, SSLTunnelAccessSettings = SSL-VPN."},
        ],
        "deploy_fields": [
            {"key": "cert_name", "label": "Basisname auf der Firewall", "type": "text", "required": True,
             "help": "A-Z a-z 0-9 _ @ . -  (z. B. LE_www_example_de). Mit Zeitstempel max. 36 Zeichen, "
                     "angelegt wird z. B. LE_www_example_de_20261211-0930 (Ausstellung, UTC)."},
            {"key": "name_mode", "label": "Namensschema", "type": "select", "default": "timestamp",
             "options": [["timestamp", "Mit Zeitstempel, Verwendungen umstellen (empfohlen)"],
                         ["fixed", "Fester Name, ersetzen (nur wenn nirgends verwendet)"]],
             "help": "Ein bisher fest benanntes Zertifikat wird beim ersten Lauf automatisch abgelöst."},
            {"key": "remove_old", "label": "Vorgänger löschen", "type": "bool", "default": True,
             "show_if": {"name_mode": "timestamp"},
             "help": "Schlägt fehl, wenn der Vorgänger noch irgendwo verwendet wird – der Deploy meldet dann "
                     "einen Fehler, damit keine Stelle mit dem alten Zertifikat übersehen wird."},
            {"key": "upload_ca", "label": "Zwischenzertifikat als CA hochladen", "type": "bool", "default": True,
             "help": "Nötig, damit die WAF die vollständige Kette ausliefert."},
        ],
        "module": "sophos",
        "push": True,
    },
    "windows_ssh": {
        "label": "Windows / IIS (Push per OpenSSH)",
        "hint": "OpenSSH-Server auf Windows aktivieren, Benutzer muss lokaler Administrator sein. "
                "Import, Bindings und Kontrolle laufen per PowerShell; Fehler werden automatisch wiederholt.",
        "fields": SSH_FIELDS + [
            {"key": "remote_dir", "label": "Arbeitsverzeichnis", "type": "text",
             "default": r"C:\ProgramData\CertManager"},
        ],
        "deploy_fields": WIN_DEPLOY_FIELDS,
        "module": "windows",
        "push": True,
    },
    "windows_pull": {
        "label": "Windows / IIS (Pull-Agent)",
        "hint": "Für Server ohne eingehende Verbindung: ein PowerShell-Agent holt das Zertifikat per HTTPS ab "
                "(geplante Aufgabe, alle 6 h). Erfordert 'Öffentliche URL' in den Einstellungen.",
        "fields": [
            {"key": "host", "label": "Hostname (nur Anzeige)", "type": "text"},
            {"key": "skip_tls", "label": "Agent: TLS-Prüfung der CertManager-URL abschalten", "type": "bool",
             "default": False},
        ],
        "deploy_fields": WIN_DEPLOY_FIELDS,
        "module": "windows",
        "push": False,
    },
    "linux_sftp": {
        "label": "Linux (SFTP)",
        "hint": "Dateien werden atomar ersetzt (temporäre Datei + Rename). Optional wird danach ein Befehl ausgeführt.",
        "fields": SSH_FIELDS,
        "deploy_fields": [
            {"key": "remote_dir", "label": "Zielpfad", "type": "text", "required": True,
             "default": "/etc/ssl/certmanager",
             "help": "Basisverzeichnis für alle Dateinamen ohne führenden /. Platzhalter: {name} = Zertifikatsname, "
                     "{domain} = erste Domain (* wird zu wildcard), z. B. /etc/ssl/{domain}"},
            {"key": "name_fullchain", "label": "Datei Fullchain", "type": "text", "default": "fullchain.pem",
             "help": "Je Datei: Name (landet im Zielpfad) oder absoluter Pfad, z. B. /etc/nginx/ssl/{domain}.crt. "
                     "Leer = Datei wird nicht geschrieben. Vorschau unten."},
            {"key": "name_key", "label": "Datei Private Key", "type": "text", "default": "privkey.pem",
             "help": "z. B. /etc/ssl/private/{domain}.key"},
            {"key": "name_cert", "label": "Datei Zertifikat (nur Leaf)", "type": "text", "default": "cert.pem"},
            {"key": "name_chain", "label": "Datei Kette (Zwischenzertifikate)", "type": "text", "default": "chain.pem"},
            {"key": "name_combined", "label": "Datei Key+Fullchain (z. B. HAProxy)", "type": "text", "default": ""},
            {"key": "name_pfx", "label": "Datei PFX (optional)", "type": "text", "default": ""},
            {"key": "pfx_password", "label": "PFX-Passwort", "type": "password", "secret": True},
            {"key": "file_mode", "label": "Rechte Zertifikate", "type": "text", "default": "0644"},
            {"key": "key_mode", "label": "Rechte Key/PFX", "type": "text", "default": "0600"},
            {"key": "owner", "label": "Besitzer (chown, optional)", "type": "text", "default": "",
             "help": "z. B. root:ssl-cert – erfordert passende Rechte des SSH-Benutzers."},
            {"key": "post_command", "label": "Befehl danach (optional)", "type": "text", "default": "",
             "help": "z. B. sudo systemctl reload nginx  |  docker restart mailcowdockerized-postfix-mailcow-1"},
        ],
        "module": "linux",
        "push": True,
    },
    "windows_smb": {
        "label": "Windows-Freigabe (SMB)",
        "hint": "Legt das Zertifikat im gewählten Format als Datei auf einer Windows-/SMB-Freigabe ab (SMB 2/3, "
                "atomar ersetzt, Inhalt wird nach dem Schreiben geprüft). Je Zuordnung eine Datei – für mehrere "
                "Formate mehrere Ziele anlegen. Befehle können über SMB nicht ausgeführt werden.",
        "fields": [
            {"key": "host", "label": "Server (Name oder IP)", "type": "text", "required": True},
            {"key": "share", "label": "Freigabe", "type": "text", "required": True,
             "help": "Nur der Freigabename, z. B. Zertifikate oder D$ (ohne \\\\server\\)."},
            {"key": "username", "label": "Benutzer", "type": "text", "required": True,
             "help": "z. B. svc-certmanager, DOMAIN\\benutzer oder benutzer@domain.local"},
            {"key": "password", "label": "Passwort", "type": "password", "secret": True, "required": True},
            {"key": "domain", "label": "Domäne (optional)", "type": "text", "default": "",
             "help": "Wird vorangestellt, wenn der Benutzer ohne Domäne angegeben ist."},
            {"key": "port", "label": "Port", "type": "number", "default": 445},
            {"key": "encrypt", "label": "SMB-Verschlüsselung erzwingen (SMB 3)", "type": "bool", "default": False},
        ],
        "deploy_fields": [
            {"key": "remote_dir", "label": "Ordner in der Freigabe", "type": "text", "default": "",
             "help": "Leer = Wurzel der Freigabe. Z. B. Relution\\certs. Platzhalter: {name}, {domain}. "
                     "Fehlende Ordner werden angelegt."},
            {"key": "format", "label": "Exportformat", "type": "select", "default": "pem_fullchain",
             "options": exports.options()},
            {"key": "filename", "label": "Dateiname", "type": "text", "default": "",
             "help": "Frei wählbar, z. B. {domain}.jks. Leer = Standardname des Formats. Vorschau unten."},
            {"key": "password", "label": "Passwort (Keystore/PFX)", "type": "password", "secret": True,
             "show_if": {"format": ["pfx", "jks"]},
             "help": "JKS: Pflicht, mind. 6 Zeichen. PFX: optional."},
            {"key": "key_password", "label": "Schlüssel-Passwort (JKS, optional)", "type": "password", "secret": True,
             "show_if": {"format": "jks"},
             "help": "Leer = gleich dem Keystore-Passwort (erwarten die meisten Java-Anwendungen)."},
            {"key": "alias", "label": "Alias (JKS)", "type": "text", "default": "{domain}",
             "show_if": {"format": "jks"},
             "help": "Name des Eintrags im Keystore (wird kleingeschrieben). Manche Anwendungen erwarten einen "
                     "festen Alias, z. B. tomcat – siehe Doku der Anwendung."},
            {"key": "pfx_encryption", "label": "PFX-Verschlüsselung", "type": "select", "default": "legacy",
             "show_if": {"format": "pfx"},
             "options": [["legacy", "3DES/SHA1 (ab Server 2012 R2)"], ["aes", "AES-256 (ab Server 2019)"]]},
        ],
        "module": "smb",
        "push": True,
    },
}


def secret_keys(type_: str, deploy: bool = False) -> set[str]:
    t = TYPES.get(type_, {})
    fields = t.get("deploy_fields" if deploy else "fields", [])
    return {f["key"] for f in fields if f.get("secret")}


def module_for(type_: str):
    import importlib
    return importlib.import_module(f"deployers.{TYPES[type_]['module']}")


def schema() -> dict:
    return {k: {kk: vv for kk, vv in v.items() if kk != "module"} for k, v in TYPES.items()}
