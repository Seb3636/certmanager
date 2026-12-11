# © Sebastian Hansen 2026
"""Job-Warteschlange (SQLite), Worker, Zeitplaner und Benachrichtigungen."""
import datetime as dt
import json
import smtplib
import ssl
import threading
import time
import traceback
from email.message import EmailMessage

import acme
import certs
import db
import deployers

_wake = threading.Event()
_wake_manual = threading.Event()
_notify_last: dict[str, float] = {}
_started = False


# ---------------------------------------------------------------- Queue

def enqueue(kind: str, ref_id: int | None, title: str, trigger: str = "manuell") -> int:
    existing = db.q1("SELECT id FROM jobs WHERE kind=? AND ref_id IS ? AND status IN ('wartend','läuft')",
                     (kind, ref_id))
    if existing:
        return existing["id"]
    jid = db.ex("INSERT INTO jobs(kind, ref_id, title, status, trigger, created) VALUES(?,?,?,?,?,?)",
                (kind, ref_id, title, "wartend", trigger, db.now()))
    _wake.set()
    _wake_manual.set()
    return jid


class JobLog:
    def __init__(self, job_id: int):
        self.job_id = job_id
        self.lines: list[str] = []

    def __call__(self, msg: str) -> None:
        stamp = dt.datetime.now().strftime("%H:%M:%S")
        for part in str(msg).splitlines() or [""]:
            self.lines.append(f"[{stamp}] {part}")
        db.ex("UPDATE jobs SET log=? WHERE id=?", ("\n".join(self.lines[-3000:]), self.job_id))


# Ausstellungen mit manuellem DNS warten u. U. stundenlang auf den Eintrag -> eigener Worker,
# damit Deploys und andere Ausstellungen nicht blockiert werden
_MANUAL_JOB = ("(kind='issue' AND ref_id IN (SELECT c.id FROM certificates c "
               "JOIN dns_accounts a ON a.id=c.dns_account_id WHERE a.provider='manual'))")


def _worker(manual: bool = False) -> None:
    wake = _wake_manual if manual else _wake
    cond = _MANUAL_JOB if manual else f"NOT {_MANUAL_JOB}"
    while True:
        job = db.q1(f"SELECT * FROM jobs WHERE status='wartend' AND {cond} ORDER BY id LIMIT 1")
        if not job:
            wake.wait(30)
            wake.clear()
            continue
        db.ex("UPDATE jobs SET status='läuft', started=? WHERE id=?", (db.now(), job["id"]))
        log = JobLog(job["id"])
        ok = False
        try:
            if job["kind"] == "issue":
                _run_issue(job["ref_id"], log)
            elif job["kind"] == "deploy":
                _run_deploy(job["ref_id"], log)
            else:
                raise RuntimeError(f"Unbekannter Job-Typ {job['kind']}")
            ok = True
        except Exception as e:  # noqa: BLE001
            log(f"FEHLER: {e}")
            if not isinstance(e, RuntimeError):
                log(f"({type(e).__name__})")
                traceback.print_exc()  # vollständiger Stacktrace ins Container-Log
            _notify_failure(job, str(e), log.lines)
        db.ex("UPDATE jobs SET status=?, finished=? WHERE id=?", ("ok" if ok else "fehler", db.now(), job["id"]))
        if ok and job["kind"] == "issue" and db.get_settings().get("notify_success"):
            try:
                _send_mail(f"[CertManager] Zertifikat erneuert: {job['title']}", "\n".join(log.lines[-60:]))
            except Exception:  # noqa: BLE001 – Mailfehler darf den Worker nicht beenden
                traceback.print_exc()


# ---------------------------------------------------------------- Ausstellung

def _run_issue(cert_id: int, log: JobLog) -> None:
    row = db.q1("SELECT * FROM certificates WHERE id=?", (cert_id,))
    if not row:
        raise RuntimeError("Zertifikat existiert nicht mehr")
    db.ex("UPDATE certificates SET status='läuft', last_issue_try=? WHERE id=?", (db.now(), cert_id))
    try:
        bundle = acme.issue(row, log, lambda fqdn, value, deadline: _notify_manual(row, fqdn, value, deadline, log))
    except Exception as e:
        db.ex("UPDATE certificates SET status='fehler', last_error=? WHERE id=?", (str(e)[:2000], cert_id))
        raise
    db.ex("""UPDATE certificates SET status='ok', last_error=NULL, serial=?, not_before=?, not_after=?,
             issued_domains=?, last_issue_ok=? WHERE id=?""",
          (bundle.serial, bundle.not_before, bundle.not_after, row["domains"], db.now(), cert_id))
    for dep in db.q("SELECT d.id, s.type, s.name FROM deployments d JOIN systems s ON s.id=d.system_id "
                    "WHERE d.cert_id=? AND d.enabled=1", (cert_id,)):
        if deployers.TYPES[dep["type"]]["push"]:
            enqueue("deploy", dep["id"], f"{row['name']} → {dep['name']}", "nach Ausstellung")
            log(f"Deploy eingeplant: {dep['name']}")
        else:
            log(f"Pull-Agent {dep['name']} holt das Zertifikat beim nächsten Lauf")


# ---------------------------------------------------------------- Deploy

def _run_deploy(dep_id: int, log: JobLog) -> None:
    dep = db.q1("SELECT * FROM deployments WHERE id=?", (dep_id,))
    if not dep:
        raise RuntimeError("Zuordnung existiert nicht mehr")
    system = db.q1("SELECT * FROM systems WHERE id=?", (dep["system_id"],))
    cert_row = db.q1("SELECT * FROM certificates WHERE id=?", (dep["cert_id"],))
    if not system or not cert_row:
        raise RuntimeError("System oder Zertifikat fehlt")
    t = deployers.TYPES[system["type"]]
    if not t["push"]:
        raise RuntimeError("Pull-Ziele werden vom Agent bedient")
    bundle = certs.load_bundle(cert_row["id"])
    if not bundle:
        raise RuntimeError("Noch kein Zertifikat ausgestellt")
    db.ex("UPDATE deployments SET last_try=?, last_status='läuft' WHERE id=?", (db.now(), dep_id))
    log(f"Deploy {cert_row['name']} (Serial {bundle.serial}) → {system['name']} [{t['label']}]")
    try:
        mod = deployers.module_for(system["type"])
        opts = db.load_cfg(dep, "options_enc")
        try:  # Ergebnis des letzten erfolgreichen Deploys (z. B. Name des Vorgängers auf der Sophos)
            opts["_last_result"] = json.loads(dep["last_result"] or "null") or {}
        except ValueError:
            opts["_last_result"] = {}
        result = mod.deploy(system, db.load_cfg(system), opts, bundle, cert_row, log)
    except Exception as e:
        partial = getattr(e, "result", None)  # z. B. Sophos: Verwendungsübersicht auch im Fehlerfall zeigen
        if partial:
            db.ex("UPDATE deployments SET last_status='fehler', last_error=?, last_result=? WHERE id=?",
                  (str(e)[:2000], json.dumps(partial)[:200000], dep_id))
        else:
            db.ex("UPDATE deployments SET last_status='fehler', last_error=? WHERE id=?", (str(e)[:2000], dep_id))
        raise
    db.ex("""UPDATE deployments SET last_status='ok', last_error=NULL, deployed_serial=?, last_ok=?, last_result=?
             WHERE id=?""", (bundle.serial, db.now(), json.dumps(result)[:200000], dep_id))
    log("Deploy erfolgreich")


# ---------------------------------------------------------------- Zeitplaner

def check_due(trigger: str = "Zeitplan") -> dict:
    s = db.get_settings()
    now = db.now()
    renew_days = int(s.get("renew_days") or 30)
    issue_retry = float(s.get("issue_retry_hours") or 6) * 3600
    deploy_retry = float(s.get("deploy_retry_min") or 60) * 60
    planned = {"issue": 0, "deploy": 0}

    for c in db.q("SELECT * FROM certificates WHERE enabled=1"):
        domains = json.loads(c["domains"] or "[]")
        issued = json.loads(c["issued_domains"] or "[]")
        due = (not c["not_after"]) or (c["not_after"] - now < renew_days * 86400) or \
              (sorted(domains) != sorted(issued))
        if not due:
            continue
        if c["status"] == "fehler" and c["last_issue_try"] and now - c["last_issue_try"] < issue_retry:
            continue
        enqueue("issue", c["id"], c["name"], trigger)
        planned["issue"] += 1

    rows = db.q("""SELECT d.*, s.type AS stype, s.name AS sname, c.name AS cname, c.serial AS cserial
                   FROM deployments d JOIN systems s ON s.id=d.system_id JOIN certificates c ON c.id=d.cert_id
                   WHERE d.enabled=1 AND c.enabled=1 AND c.serial IS NOT NULL""")
    for d in rows:
        if d["deployed_serial"] == d["cserial"]:
            continue
        if not deployers.TYPES[d["stype"]]["push"]:
            continue
        if d["last_status"] == "fehler" and d["last_try"] and now - d["last_try"] < deploy_retry:
            continue
        enqueue("deploy", d["id"], f"{d['cname']} → {d['sname']}", trigger)
        planned["deploy"] += 1
    return planned


def _health_warnings() -> None:
    s = db.get_settings()
    now = db.now()
    for c in db.q("SELECT * FROM certificates WHERE enabled=1 AND not_after IS NOT NULL"):
        days = (c["not_after"] - now) / 86400
        if days < 14:
            _notify(f"expiry:{c['id']}", f"[CertManager] {c['name']} läuft in {days:.0f} Tagen ab",
                    f"Zertifikat {c['name']} ({c['domains']}) läuft am "
                    f"{dt.datetime.fromtimestamp(c['not_after']):%d.%m.%Y} ab. Letzter Fehler: {c['last_error'] or '-'}",
                    every=86400)
    stale = float(s.get("agent_stale_days") or 3) * 86400
    for d in db.q("""SELECT d.*, s.name AS sname, c.name AS cname FROM deployments d
                     JOIN systems s ON s.id=d.system_id JOIN certificates c ON c.id=d.cert_id
                     WHERE s.type='windows_pull' AND d.enabled=1"""):
        if d["last_seen"] and now - d["last_seen"] > stale:
            _notify(f"agent:{d['id']}", f"[CertManager] Agent {d['sname']} meldet sich nicht",
                    f"Der Pull-Agent für {d['cname']} auf {d['sname']} hat sich seit "
                    f"{dt.datetime.fromtimestamp(d['last_seen']):%d.%m.%Y %H:%M} nicht gemeldet.", every=86400)


def _scheduler() -> None:
    last = 0.0
    last_health = 0.0
    time.sleep(10)
    while True:
        try:
            interval = max(5, int(db.get_settings().get("check_interval_min") or 60)) * 60
            if time.time() - last >= interval:
                last = time.time()
                check_due()
            if time.time() - last_health >= 3600:
                last_health = time.time()
                _health_warnings()
            # Alte Jobs aufräumen (90 Tage)
            db.ex("DELETE FROM jobs WHERE finished IS NOT NULL AND finished < ?", (time.time() - 90 * 86400,))
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        time.sleep(30)


def start() -> None:
    global _started
    if _started:
        return
    _started = True
    db.ex("UPDATE jobs SET status='abgebrochen', finished=? WHERE status='läuft'", (db.now(),))
    db.ex("UPDATE certificates SET status='fehler', last_error='Abgebrochen (Neustart)' WHERE status='läuft'")
    db.ex("UPDATE deployments SET last_status='fehler', last_error='Abgebrochen (Neustart)' WHERE last_status='läuft'")
    for p in acme.MANUAL_DIR.glob("cert-*.json"):  # offene manuelle Einträge aus abgebrochenen Läufen
        p.unlink(missing_ok=True)
    threading.Thread(target=_worker, name="cm-worker", daemon=True).start()
    threading.Thread(target=_worker, args=(True,), name="cm-worker-manual", daemon=True).start()
    threading.Thread(target=_scheduler, name="cm-scheduler", daemon=True).start()


# ---------------------------------------------------------------- Mail

def _send_mail(subject: str, body: str) -> None:
    s = db.get_settings()
    if not s.get("smtp_host") or not s.get("smtp_to"):
        return
    title = s.get("brand_title") or "CertManager"
    sig = " · ".join(x for x in (title, s.get("brand_name"), s.get("brand_support")) if x)
    msg = EmailMessage()
    msg["Subject"] = subject.replace("[CertManager]", f"[{title}]")
    msg["From"] = s.get("smtp_from") or s.get("smtp_user")
    msg["To"] = s["smtp_to"]
    msg.set_content(f"{body}\n\n-- \n{sig}\n")
    port = int(s.get("smtp_port") or 587)
    sec = s.get("smtp_security", "starttls")
    ctx = ssl.create_default_context()
    if sec == "ssl":
        srv = smtplib.SMTP_SSL(s["smtp_host"], port, timeout=30, context=ctx)
    else:
        srv = smtplib.SMTP(s["smtp_host"], port, timeout=30)
        if sec == "starttls":
            srv.starttls(context=ctx)
    try:
        if s.get("smtp_user"):
            srv.login(s["smtp_user"], s.get("smtp_password", ""))
        srv.send_message(msg)
    finally:
        srv.quit()


def send_test_mail() -> None:
    _send_mail("[CertManager] Testnachricht", "Die Benachrichtigung funktioniert.")


def _notify(key: str, subject: str, body: str, every: float = 12 * 3600) -> None:
    if time.time() - _notify_last.get(key, 0) < every:
        return
    try:
        _send_mail(subject, body)
        _notify_last[key] = time.time()
    except Exception:  # noqa: BLE001
        traceback.print_exc()


def _notify_manual(cert_row: dict, fqdn: str, value: str, deadline: float, log: JobLog) -> None:
    """Mail mit dem manuell zu setzenden TXT-Record (je Name eine Mail)."""
    s = db.get_settings()
    if not s.get("smtp_host") or not s.get("smtp_to"):
        log("MANUELL: keine Mail verschickt (SMTP nicht eingerichtet) – Wert steht im Zertifikat in der UI")
        return
    labels = fqdn.split(".")
    zone = ".".join(labels[-2:])
    host = fqdn[: -len(zone) - 1] if fqdn.endswith("." + zone) else fqdn
    url = (s.get("public_url") or "").strip()
    body = (f"Für das Zertifikat \"{cert_row['name']}\" muss jetzt ein TXT-Record gesetzt werden.\n\n"
            f"  Zone:  {zone}\n"
            f"  Name:  {host}      (vollständig: {fqdn})\n"
            f"  Typ:   TXT\n"
            f"  Wert:  {value}\n"
            f"  TTL:   so niedrig wie möglich (z. B. 300)\n\n"
            f"Einen vorhandenen TXT-Record mit diesem Namen einfach überschreiben.\n"
            f"CertManager prüft minütlich und macht danach automatisch weiter.\n"
            f"Spätestens bis: {dt.datetime.fromtimestamp(deadline):%d.%m.%Y %H:%M}\n"
            + (f"\nCertManager: {url}\n" if url else ""))
    try:
        _send_mail(f"[CertManager] TXT-Record setzen: {fqdn}", body)
        log(f"MANUELL: Mail an {s['smtp_to']} verschickt")
    except Exception as e:  # noqa: BLE001
        log(f"MANUELL: Mailversand fehlgeschlagen: {e} – Wert steht im Zertifikat in der UI")


def _notify_failure(job: dict, error: str, lines: list[str]) -> None:
    _notify(f"{job['kind']}:{job['ref_id']}", f"[CertManager] Fehler: {job['title']}",
            f"Job #{job['id']} ({job['kind']}) ist fehlgeschlagen:\n\n{error}\n\n--- Log ---\n" + "\n".join(lines[-80:]))
