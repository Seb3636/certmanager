# CertManager

© Sebastian Hansen 2026

Docker-Container, der Let's-Encrypt-Zertifikate per **DNS-01-Challenge** ausstellt, automatisch erneuert und in Zielsysteme verteilt. Bedienung komplett über eine Web-UI (Mobile-First).

| Bereich | Umsetzung |
|---|---|
| ACME | [lego](https://github.com/go-acme/lego) v5.5.2 (im Image fest gepinnt) |
| DNS | Cloudflare (API-Token), Strato (Kundenlogin via strato-certbot), Host Europe (KIS per Headless-Chromium), ~220 weitere Provider über lego |
| Ziele | Sophos Firewall (XML-API, Zertifikatstausch inkl. WAF-Regeln), Windows/IIS (Push per OpenSSH **oder** Pull-Agent), Linux (SFTP), Windows-Freigabe (SMB) |
| Betrieb | Warteschlange mit Wiederholung, Kontrolle nach jedem Deploy, E-Mail bei Fehlern/Ablauf |

---

## Ablage

```
~/cert-manager/
├── docker-compose.yml
├── .env                      ← aus .env.example
├── Dockerfile
├── cm.sh                     Update, Backup, Wiederherstellung (Konsole + Updater)
├── updater/Dockerfile        Updater-Container für die Web-Oberfläche
├── backups/                  Backups (von cm.sh angelegt, nicht versioniert)
└── app/
    ├── main.py               Web-API + UI-Auslieferung
    ├── config.py / db.py / secrets_store.py
    ├── acme.py               lego-Aufruf
    ├── certs.py              PEM/PFX-Verarbeitung
    ├── jobs.py               Warteschlange, Zeitplaner, Mail
    ├── dns_providers.py      DNS-Schemata → lego-Umgebung
    ├── lego_providers.json   Provider-Katalog (aus lego v5.5.2 generiert)
    ├── hooks/                strato_hook.py, hosteurope_hook.py (lego exec)
    ├── deployers/            sophos.py, windows.py, linux.py, smb.py, ssh_common.py
    ├── ps/                   windows_core.ps1, deploy_push.ps1, agent.ps1
    ├── static/               index.html, app.js, app.css, help.js (Inhalte der In-App-Hilfe)
    └── requirements.txt
```

## Installation

```bash
git clone <Repository-URL> ~/cert-manager   # als git-Klon, damit Updates funktionieren
cd ~/cert-manager
cp .env.example .env        # CM_ADMIN_PASSWORD und CM_SECRET_KEY setzen (openssl rand -hex 32)
docker compose up -d --build
```

UI: `http://<host>:8090` (Host-Port 8090, da 8080 auf diesem Host belegt ist; im Container weiterhin 8080). Für den Produktivbetrieb hinter einen Reverse-Proxy mit TLS stellen (Nginx Proxy Manager / Sophos WAF), dann `CM_COOKIE_SECURE=true` und Port nur an `127.0.0.1` binden.

**Hilfe in der App:** Menüpunkt *Hilfe* (Handy: *Mehr › Hilfe*) mit allen Funktionen, Schritt-für-Schritt-Anleitungen je Zielsystem und DNS-Anbieter, Statusbedeutungen und Fehlersuche. Volltextsuche, Deep-Links (`#help/sophos/uebersicht`) und kontextbezogene **?**-Verweise in Seiten und Dialogen. Inhalte liegen in `app/static/help.js` und sind bei neuen Funktionen mitzupflegen.

**Genau ein Worker:** Warteschlange und Zeitplaner laufen im Prozess – den Container nicht skalieren.

## Ersteinrichtung (Reihenfolge)

1. **Einstellungen** (Zahnrad): ACME-E-Mail, CA zunächst **Staging**, SMTP für Fehlermails, bei Pull-Agent die öffentliche URL.
2. **DNS** → Konto anlegen.
3. **Systeme** → Zielsystem anlegen, *Speichern & testen*.
4. **Zertifikate** → anlegen, *Speichern & ausstellen*, Log unter **Jobs**.
5. Im Zertifikat **+ Ziel** → System zuordnen.
6. Läuft alles: CA auf **Produktion** umstellen und *Jetzt erneuern*.

Der Zeitplaner prüft stündlich: Erneuerung bei < 30 Tagen Restlaufzeit oder geänderter Domainliste; jedes Ziel, das nicht die aktuelle Seriennummer hat, wird erneut deployt (Fehler: Neuversuch nach 60 min, Ausstellung nach 6 h – einstellbar).

---

## DNS-Provider

### Cloudflare
API-Token mit **Zone:Read + DNS:Edit** für die betroffenen Zonen.

### CNAME-Delegation (empfohlen für Strato / Host Europe)
Die robusteste Variante für Provider ohne API: einmalig beim Provider

```
_acme-challenge.example.de.   CNAME   _acme-challenge.example.de.acme.it-hilfe-hansen.de.
```

anlegen und im Zertifikat das **Cloudflare-Konto** wählen. lego folgt dem CNAME automatisch und schreibt den TXT-Record in die Cloudflare-Zone. Kein Scraping, kein Login, keine 2FA-Probleme.

### Strato
Nutzt die Formularlogik von [strato-certbot](https://github.com/Buxdehuda/strato-certbot) (Commit gepinnt). 2FA per TOTP-Secret + Gerätename möglich.
**Achtung:** Beim Speichern setzt das Strato-Formular die SPF-Einstellung der Domain auf `NONE` (Verhalten von strato-certbot). Wer SPF über die Strato-Oberfläche pflegt, sollte die CNAME-Delegation nutzen.

### Host Europe
Automatisiert das KIS per Headless-Chromium (Vorgehen wie [hosteurope-letsencrypt](https://github.com/steinsag/hosteurope-letsencrypt)):
- Pro Name muss der TXT-Record `_acme-challenge.<name>` im KIS **bereits existieren** (Wert beliebig) – der Hook ersetzt nur den Wert.
- SMS-2FA ist nicht automatisierbar (TOTP wird versucht, falls hinterlegt).
- „URL DNS-Bearbeitung": im KIS unter *Domainservices › Namensserver-/DNS-Einträge* die URL einer Zone kopieren und den Domainnamen durch `{domain}` ersetzen.
- Bei Fehlern liegen Screenshots unter `/data/work/hosteurope-*.png`.
- **Stand 10/2026: Das KIS-Login ist per reCAPTCHA geschützt und blockiert den Headless-Browser – der Hook funktioniert derzeit nicht.** Stattdessen *Manuell* verwenden.

### Manuell (TXT-Record per Hand)
Für Anbieter ohne API (z. B. Host Europe). Bei jeder Ausstellung/Erneuerung:
1. CertManager zeigt je Name den TXT-Wert im Zertifikat an (Hinweis „TXT-Record setzen" in der Übersicht) und schickt ihn per Mail (SMTP einrichten).
2. Wert beim DNS-Anbieter unter `_acme-challenge.<name>` eintragen (vorhandenen Wert überschreiben, TTL niedrig).
3. CertManager prüft minütlich und macht automatisch weiter; bei mehreren Namen folgt danach der nächste Wert.

Wildcard und Basisdomain teilen sich `_acme-challenge.<domain>` und werden nacheinander abgefragt. Wartezeit je Name einstellbar (Standard 72 h, max. 160 h). Manuelle Ausstellungen laufen in einem eigenen Worker und blockieren keine anderen Jobs. Beim Anlegen eines Zertifikats mit manuellem DNS-Konto zeigt die UI die benötigten TXT-Namen als Anleitung an.

Strato und Host Europe laufen **sequenziell** (je Name: setzen → validieren → entfernen), damit `example.de` und `*.example.de` sich den TXT-Namen nicht gegenseitig überschreiben.

### Andere Provider (lego)
Provider-Code wählen (z. B. `hetzner`, `inwx`, `ionos`, `netcup`, `dnsupdate` für RFC2136), die angezeigten Variablen ausfüllen. Doku-Link erscheint im Formular.

---

## Sophos Firewall (XGS/SFOS)

### Einrichtung

1. *Sicherung & Firmware › API*: API-Konfiguration aktivieren, IP des Docker-Hosts als erlaubte Adresse eintragen.
2. Eigenen Admin für die API anlegen. Das Profil braucht Lese- und Schreibrecht auf:
   - *Objekte › Zertifikate* (Upload, Löschen)
   - *Regeln und Richtlinien* (WAF-Regeln, Regelgruppen)
   - *Administration* (Zertifikat von Admin-/User-Portal)
   - *E-Mail* (SMTP-TLS-Zertifikat) und *VPN* (SSL-VPN-Serverzertifikat), sofern dort Zertifikate dieser Zuordnung verwendet werden
3. Im CertManager ein System vom Typ *Sophos Firewall* anlegen (Port 4444) und *Speichern & testen*.
4. Am Zertifikat **+ Ziel** → Sophos wählen, **Basisname** vergeben (max. 36 Zeichen, z. B. `LE_wildcard_example_de`).
5. **Vor dem ersten Deploy:** *Firewall prüfen* klicken und die Übersicht kontrollieren (siehe unten). Ein Backup der Firewall-Konfiguration ist vor dem ersten Lauf empfehlenswert.

### Warum Zeitstempel im Namen

SFOS kann ein Zertifikat, das gerade verwendet wird (WAF-Regel, Admin-/User-Portal, SMTP-TLS, SSL-VPN), **nicht ersetzen**. Deshalb gilt standardmäßig *Namensschema: mit Zeitstempel*.

### Ablauf pro Deploy

1. Zwischenzertifikat als CA hochladen (falls fehlend).
2. Neues Zertifikat **zusätzlich** anlegen als `<Basisname>_<JJJJMMTT-HHMM>` und Seriennummer kontrollieren. Der Zeitstempel ist der Ausstellungszeitpunkt (UTC), z. B. `LE_www_example_de_20261211-0930`. Der Name ist pro Zertifikat fest, ein wiederholter Deploy legt nichts doppelt an.
3. In den *Entitäten mit Zertifikatsbezug* jedes Feld umstellen, dessen Name „Cert“ enthält und das auf `<Basisname>` oder `<Basisname>_<Zeitstempel>` zeigt. Betroffene Firewall-Regelgruppen werden danach wiederhergestellt, weil SFOS eine geänderte Regel sonst aus ihrer Gruppe lösen kann.
4. **Kontrolle:** Die Firewall wird erneut ausgelesen. Jede vorher gefundene Stelle muss jetzt auf das neue Zertifikat zeigen, sonst endet der Deploy mit Fehler.
5. Vorgänger löschen. SFOS verweigert das, solange ein Vorgänger noch verwendet wird. Der Deploy endet dann **mit Fehler** (inkl. Mail), statt dass irgendwo das alte Zertifikat unbemerkt abläuft.

Bestehende Zuordnungen mit festem Namen werden beim nächsten Deploy automatisch abgelöst, Verwendungen des alten Namens werden mit umgestellt. *Fester Name* (alter Ablauf mit `update`) bleibt wählbar für Zertifikate, die nirgends verwendet werden. *Vorgänger löschen* lässt sich abschalten, dann bleiben die alten Zertifikate liegen und werden in der Übersicht angezeigt.

### Entitäten mit Zertifikatsbezug (Feld am Zielsystem)

| Entität | Bedeutung |
|---|---|
| `FirewallRule` | WAF-Regeln (`HTTPBasedPolicy/Certificate`, Hostnamen aus `Domains/Domain`) |
| `AdminSettings` | Zertifikat für Admin-Konsole / User-Portal / Captive Portal |
| `EmailConfiguration` | SMTP-TLS-Zertifikat (MTA) |
| `SSLTunnelAccessSettings` | Serverzertifikat SSL-VPN |

Weitere Namen der XML-API lassen sich ergänzen, durch Leerzeichen oder Komma getrennt. Entitäten, die die Firewall nicht kennt, werden mit Hinweis im Log übersprungen.
Listen-Objekte wie Regeln werden vollständig zurückgeschrieben. Bei Einstellungs-Objekten wie `AdminSettings` wird nur der betroffene Abschnitt geschrieben, z. B. `WebAdminSettings`.

### Übersicht in der UI

Am Zertifikat zeigt jedes Sophos-Ziel eine Tabelle aller Verwendungen, gespeichert beim letzten Deploy (auch bei Fehler):

| Spalte | Inhalt |
|---|---|
| Status | **korrekt** · **nicht abgedeckt** (Hostname passt nicht zum Zertifikat) · **altes Zertifikat** (zeigt noch auf Vorgänger) |
| Verwendet in | Name der WAF-Regel bzw. Admin-/User-Portal, Mail (SMTP-TLS), SSL-VPN |
| Hostnamen | in der WAF-Regel eingetragene Domains; rot = vom Zertifikat nicht abgedeckt |
| Zertifikat | vorher → nachher |

- **Wildcards** decken genau eine Ebene ab: `*.example.de` deckt `www.example.de`, aber **nicht** `example.de` und nicht `a.b.example.de`. Solche Hostnamen erzeugen am Ziel den Status *Hostname prüfen* (Warnung, kein Fehler). Abhilfe: Domain zusätzlich ins Zertifikat aufnehmen, z. B. `example.de` neben `*.example.de`.
- Aufklappbar: WAF-Regeln mit **anderem** Zertifikat, deren Hostnamen dieses Zertifikat vollständig abdecken würde. Das hilft beim Umstieg auf Wildcard-Zertifikate.
- **Firewall prüfen** liest den aktuellen Stand live (`POST /api/deployments/{id}/inspect`) und ändert nichts.
- Das Job-Log enthält dieselbe Übersicht als Text.

### Fehlerbilder

| Meldung | Ursache / Abhilfe |
|---|---|
| *Vorgänger … sind noch in Verwendung* | Das alte Zertifikat wird an einer Stelle genutzt, die nicht durchsucht wurde. Stelle auf der Firewall umstellen oder Entität am Zielsystem ergänzen, danach erneut deployen. |
| *nicht alle Verwendungen umgestellt* / *nach dem Tausch nicht auf neuem Zertifikat* | SFOS hat das Zurückschreiben abgelehnt oder nicht übernommen. Details im Job-Log, betroffene Regel in der Übersicht rot. Ggf. Rechte des API-Admins prüfen. |
| *Upload fehlgeschlagen … in Verwendung* | Nur bei *Fester Name*: auf *Mit Zeitstempel* umstellen. |
| *Hostname prüfen* | Hostname der WAF-Regel ist nicht im Zertifikat enthalten (siehe Wildcards). |

> Getestet gegen eine simulierte XML-API. Das Zurückschreiben von `AdminSettings` und `EmailConfiguration` ist auf echter Hardware noch nicht verifiziert. Den ersten Lauf deshalb beobachten.

## Windows / IIS – Push per OpenSSH

Einmalig auf dem Server (PowerShell als Administrator):

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Set-Service sshd -StartupType Automatic; Start-Service sshd
New-NetFirewallRule -Name sshd-certmanager -DisplayName 'OpenSSH (CertManager)' -Protocol TCP -LocalPort 22 -RemoteAddress <IP-Docker-Host> -Action Allow
```

Schlüssel-Login (empfohlen) für Administratoren: öffentlichen Schlüssel in `C:\ProgramData\ssh\administrators_authorized_keys` eintragen, dann

```powershell
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant "*S-1-5-32-544:F" /grant "SYSTEM:F"
```

Ablauf pro Deploy: Arbeitsverzeichnis `C:\ProgramData\CertManager` (nur SYSTEM/Administratoren) → PFX + Skript per SFTP → Import nach `LocalMachine\My` (Zwischenzertifikate nach `CA`) → Bindings → **Kontrolle**, dass jedes Binding den neuen Thumbprint trägt → PFX wird gelöscht.

**Binding-Modi**
- *Automatisch*: alle HTTPS-Bindings, deren Hostname zu den Zertifikatsnamen passt (inkl. Wildcard), plus alle Bindings, die ein Vorgänger-Zertifikat nutzen.
- *Explizit*: Zeilen `Site|Hostname|Port|IP`, fehlende Bindings werden (mit SNI) angelegt.
- *Nur importieren*: z. B. für Exchange/RDP – dafür „Zusätzliches PowerShell" nutzen (`$Thumbprint`, `$OldThumbprints`).

PFX-Verschlüsselung *3DES/SHA1* ist Standard, weil Server 2016 AES-PFX nicht lesen kann.

## Windows / IIS – Pull-Agent

Für Server ohne eingehende Verbindung (DMZ, Kundennetz). Voraussetzung: CertManager ist per HTTPS erreichbar und die URL steht in den Einstellungen.

1. System vom Typ *Windows / IIS (Pull-Agent)* anlegen, im Zertifikat zuordnen.
2. *Agent-Skript* herunterladen, auf den Server kopieren und als Administrator ausführen:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\certmanager-agent-<Name>.ps1 -Install
   ```
3. Der Agent läuft als geplante Aufgabe (SYSTEM) alle 6 h und beim Start, prüft Thumbprint und Bindings, holt bei Bedarf das PFX und meldet das Ergebnis zurück. Log: `C:\ProgramData\CertManager\agent-*.log`. Entfernen: `-Uninstall`.

Das Token steckt im Skript; *Token neu* macht ein installiertes Skript ungültig.

## Linux (SFTP)

Dateien werden atomar ersetzt (`.cmtmp` + Rename), Rechte vor dem Schreiben gesetzt, Größe nach dem Schreiben geprüft. Optional `chown` und ein Befehl danach. Für `systemctl reload` ohne Root-Login z. B.:

```
# /etc/sudoers.d/certmanager
certdeploy ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx
```

Hostkeys werden beim ersten Verbinden gepinnt (Trust on first use); bei Änderung bricht der Deploy mit Hinweis ab.

Dateinamen können relativ zum Zielpfad oder als absoluter Pfad angegeben werden, Platzhalter `{name}` (Zertifikatsname) und `{domain}` (erste Domain, `*` → `wildcard`). Leeres Feld = Datei wird nicht geschrieben. Das Formular zeigt eine Vorschau aller Zielpfade.

## Windows-Freigabe (SMB)

Legt das Zertifikat als **eine Datei im gewählten Exportformat** auf einer SMB-Freigabe ab (SMB 2/3 über `smbprotocol`, NTLM). Für mehrere Formate je Format ein eigenes Ziel anlegen.

| Format | Inhalt |
|---|---|
| PEM fullchain / nur Zertifikat / nur Kette | Zertifikat bzw. Zwischenzertifikate |
| PEM privater Schlüssel, PEM Schlüssel+Kette | inkl. privatem Schlüssel |
| PFX / PKCS#12 | Passwort optional, 3DES/SHA1 oder AES-256 |
| Java KeyStore (JKS) | Keystore-Passwort (mind. 6 Zeichen), optional eigenes Schlüssel-Passwort, frei wählbarer Alias |

- Ordner in der Freigabe und Dateiname frei wählbar (Platzhalter `{name}`, `{domain}`), fehlende Ordner werden angelegt.
- Schreiben als temporäre Datei + Umbenennen, danach wird die Datei **zurückgelesen und per SHA-256 verglichen**.
- Benutzer: eigenes Dienstkonto mit Schreibrecht nur auf den Zielordner; Dateien mit privatem Schlüssel per NTFS-Rechten schützen.
- Über SMB können keine Befehle ausgeführt werden – Neustart/Reload der Anwendung muss anderweitig erfolgen.
- JKS wird ohne Java erzeugt (Sun-JKS v2) und ist mit `keytool -storetype JKS` geprüft.

---

## Update, Backup & Wiederherstellung

Seite **System & Updates** in der Oberfläche oder `./cm.sh` auf dem Docker-Host. Ausgeführt wird alles von `cm.sh`; die Oberfläche beauftragt dafür den Dienst `updater` (eigener Container mit Docker-Socket, startet mit `docker compose up -d --build`). Der CertManager-Container selbst hat keinen Docker-Zugriff – er legt nur einen Auftrag in `/data/updater` ab und liest Status, Protokoll und Backup-Liste von dort.

```bash
./cm.sh status                 # Code-Stand, Container, Backups, verfügbare Updates
./cm.sh check                  # nach Updates suchen (git fetch)
./cm.sh update [--force]       # Backup → git pull → Build → Neustart → Kontrolle
./cm.sh backup "Notiz"         # komplettes Backup
./cm.sh list                   # Backups anzeigen
./cm.sh restore cm-…           # Backup einspielen (vorher automatisches Sicherheits-Backup)
./cm.sh delete cm-…            # Backup löschen
./cm.sh setup-key              # Deploy Key für private Repositorys erzeugen
```

**Voraussetzungen:** Projektordner ist ein `git clone` mit Upstream-Branch; `docker compose` wird **im Projektordner** aufgerufen (der Updater bindet ihn unter demselben Pfad ein, damit Compose dasselbe Projekt sieht). Für private Repositorys `./cm.sh setup-key` ausführen, den ausgegebenen öffentlichen Schlüssel als Deploy Key (nur Lesen) hinterlegen und das Remote auf SSH umstellen. Schlüssel liegt in `.updater/ssh/` (nicht versioniert).

**Update:** `git fetch` → Abbruch bei lokalen Änderungen oder lokalen Commits → komplettes Backup → `git merge --ff-only` → `docker compose build` (alter Container läuft weiter; Build-Fehler setzt den Code zurück) → Neustart → bis zu 3 Minuten auf `/healthz` warten. Startet die neue Version nicht, wird das Backup automatisch eingespielt. Wurde `updater/` geändert, baut sich der Updater danach selbst neu. Nach Updates wird alle 6 Stunden gesucht.

**Backup** (`backups/cm-JJJJMMTT-HHMMSS-<commit>.tar`, Modus 600): Daten-Volume (Container dafür einige Sekunden angehalten), `.env`, `docker-compose.yml`, Docker-Image, Commit und Notiz in `manifest.json`. Aufbewahrt werden die letzten `CM_BACKUP_KEEP` (Standard 5); `CM_BACKUP_IMAGE=false` lässt das Image weg (Wiederherstellung baut dann neu), `CM_BACKUP_DIR` ändert die Ablage (außerhalb des Projektordners zusätzlich unter demselben Pfad in den Dienst `updater` einbinden). Mindestens 500 MB frei.

**Wiederherstellung:** Sicherheits-Backup des aktuellen Stands → Code per `git reset --hard` auf den Commit des Backups (nur ohne lokale Änderungen) → Image laden → Volume leeren und einspielen → `.env` ersetzen (alte bleibt als `.env.vor-wiederherstellung-*`) → Start und Kontrolle. Ein späteres Update holt die neueren Änderungen wieder.

**Sicherheit:** Der Docker-Socket gibt dem Updater faktisch Root-Rechte auf dem Host. Er führt nur die festen Aktionen von `cm.sh` aus, Backup-Namen werden geprüft, Notizen bereinigt. Wer das nicht möchte, entfernt den Dienst `updater` aus der Compose-Datei und nutzt nur `./cm.sh`. Backups enthalten private Schlüssel und Zugangsdaten – extern nur verschlüsselt ablegen.

## Sicherheit & Datensicherung

- Alle Zugangsdaten liegen Fernet-verschlüsselt in `/data/certmanager.db`. Schlüssel: `CM_SECRET_KEY` oder `/data/secret.key`. **Volume `/data` sichern** (inkl. Schlüssel, sonst sind die Zugangsdaten nicht mehr lesbar) – am einfachsten mit `./cm.sh backup` bzw. *System & Updates › Backup erstellen*, Dateien aus `backups/` zusätzlich extern ablegen.
- Container läuft als UID 10001, Login mit Sperre nach 10 Fehlversuchen / 15 min.
- Private Keys werden nie in Logs ausgegeben; Secrets werden in der UI maskiert.

## Hinweise

- lego v5 setzt im Zertifikat standardmäßig **keinen Common Name** mehr (nur SAN) – IIS, Sophos und aktuelle Clients arbeiten damit.
- Schlüsseltyp **RSA2048** ist Standard (höchste Kompatibilität mit Sophos und älteren Windows-Servern).
- Zum Testen immer zuerst **Staging** verwenden (Rate-Limits der Produktion).
