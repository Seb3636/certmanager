# © Sebastian Hansen 2026
"""CertManager – Web-API und UI-Auslieferung."""
import asyncio
import hmac
import io
import json
import os
import re
import secrets
import threading
import time
import zipfile
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

import acme
import certs
import db
import deployers
import dns_providers
import jobs
from config import ADMIN_PASSWORD, ADMIN_USER, APP_DIR, COOKIE_SECURE, DATA_DIR
from deployers import sophos
from deployers import windows as win
from secrets_store import encrypt_json, session_secret

VERSION = "1.0.0"
MASK = "********"
KEY_TYPES = ["RSA2048", "RSA3072", "RSA4096", "EC256", "EC384"]
DOMAIN_RE = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")

@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.conn()
    jobs.start()
    yield


app = FastAPI(title="CertManager", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None,
              lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=session_secret(), session_cookie="cm_session",
                   max_age=12 * 3600, same_site="strict", https_only=COOKIE_SECURE)
app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")

_fail_lock = threading.Lock()
_fails: dict[str, list[float]] = {}


@app.middleware("http")
async def _headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api") or request.url.path.startswith("/agent"):
        resp.headers["Cache-Control"] = "no-store"
    elif request.url.path.startswith("/static"):
        resp.headers["Cache-Control"] = "no-cache"  # nach Updates immer neu prüfen (ETag), keine veraltete UI
    return resp


# ================================================================ Auth

def require_login(request: Request) -> str:
    user = request.session.get("user")
    if not user:
        raise HTTPException(401, "Nicht angemeldet")
    return user


@app.post("/api/login")
async def login(request: Request):
    data = await request.json()
    ip = request.client.host if request.client else "?"
    now = time.time()
    with _fail_lock:
        recent = [t for t in _fails.get(ip, []) if now - t < 900]
        _fails[ip] = recent
        if len(recent) >= 10:
            raise HTTPException(429, "Zu viele Fehlversuche – bitte 15 Minuten warten")
    if not ADMIN_PASSWORD:
        raise HTTPException(503, "CM_ADMIN_PASSWORD ist nicht gesetzt")
    ok = hmac.compare_digest(str(data.get("username", "")), ADMIN_USER) and \
        hmac.compare_digest(str(data.get("password", "")), ADMIN_PASSWORD)
    if not ok:
        with _fail_lock:
            _fails.setdefault(ip, []).append(now)
        await asyncio.sleep(1)
        raise HTTPException(401, "Benutzer oder Passwort falsch")
    request.session["user"] = ADMIN_USER
    return {"ok": True, "user": ADMIN_USER}


@app.post("/api/logout")
def logout(request: Request):
    request.session.clear()
    return {"ok": True}


@app.get("/api/session")
def session(request: Request):
    return {"user": request.session.get("user")}


# ================================================================ Helpers

def mask(cfg: dict, secret: set[str]) -> dict:
    out = dict(cfg)
    for k in secret:
        v = out.get(k)
        if isinstance(v, dict):
            out[k] = {ek: (MASK if ev else "") for ek, ev in v.items()}
        elif v:
            out[k] = MASK
    return out


def merge(new: dict, old: dict, secret: set[str]) -> dict:
    out = dict(new)
    for k in secret:
        nv, ov = new.get(k), old.get(k)
        if isinstance(nv, dict):
            ov = ov if isinstance(ov, dict) else {}
            out[k] = {ek: (ov.get(ek, "") if ev == MASK else ev) for ek, ev in nv.items() if ek}
        elif nv == MASK:
            out[k] = ov
    return out


def required(fields: list[dict], cfg: dict) -> None:
    for f in fields:
        show = f.get("show_if")
        if show and any(cfg.get(k, next((x.get("default") for x in fields if x["key"] == k), None))
                        not in (v if isinstance(v, list) else [v])  # Liste = einer der Werte
                        for k, v in show.items()):
            continue
        if f.get("required") and cfg.get(f["key"]) in (None, "", {}):
            raise HTTPException(400, f"Pflichtfeld fehlt: {f['label']}")


def row_or_404(table: str, id_: int) -> dict:
    row = db.q1(f"SELECT * FROM {table} WHERE id=?", (id_,))
    if not row:
        raise HTTPException(404, "Nicht gefunden")
    return row


# ================================================================ Meta / Settings

@app.get("/api/meta")
def meta(_: str = Depends(require_login)):
    return {
        "version": VERSION,
        "commit": GIT_COMMIT,
        "lego": acme.lego_version(),
        "dns_types": dns_providers.schema(),
        "system_types": deployers.schema(),
        "lego_providers": [{"code": p["code"], "name": p["name"]} for p in dns_providers.LEGO_CATALOG],
        "key_types": KEY_TYPES,
    }


@app.get("/api/lego/{code}")
def lego_provider(code: str, _: str = Depends(require_login)):
    p = next((p for p in dns_providers.LEGO_CATALOG if p["code"] == code), None)
    if not p:
        raise HTTPException(404, "Unbekannter Provider")
    return p


@app.get("/api/settings")
def get_settings(_: str = Depends(require_login)):
    s = db.get_settings()
    return mask(s, db.SECRET_SETTINGS)


@app.put("/api/settings")
async def put_settings(request: Request, _: str = Depends(require_login)):
    data = await request.json()
    old = db.get_settings()
    data = merge(data, old, db.SECRET_SETTINGS)
    for k in ("renew_days", "check_interval_min", "issue_retry_hours", "deploy_retry_min", "smtp_port",
              "agent_stale_days"):
        if k in data:
            try:
                data[k] = int(data[k])
            except (TypeError, ValueError):
                raise HTTPException(400, f"Ungültige Zahl: {k}")
    if int(data.get("renew_days", 30)) < 1 or int(data.get("renew_days", 30)) > 60:
        raise HTTPException(400, "Erneuern-Tage: 1–60")
    _check_branding(data)
    db.save_settings(data)
    return mask(db.get_settings(), db.SECRET_SETTINGS)


LOGO_RE = re.compile(r"^data:image/(png|jpeg|webp|svg\+xml);base64,[A-Za-z0-9+/=]+$")
FAVICON_RE = re.compile(r"^data:image/(png|webp|svg\+xml|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/=]+$")


def _check_branding(data: dict) -> None:
    if "brand_color" in data and not re.match(r"^#[0-9a-fA-F]{6}$", str(data["brand_color"] or "")):
        raise HTTPException(400, "Akzentfarbe: Format #RRGGBB")
    logo = data.get("brand_logo") or ""
    if logo and (not LOGO_RE.match(logo) or len(logo) > 700_000):
        raise HTTPException(400, "Logo: PNG, JPEG, WebP oder SVG bis ca. 500 KB")
    fav = data.get("brand_favicon") or ""
    if fav and (not FAVICON_RE.match(fav) or len(fav) > 140_000):
        raise HTTPException(400, "Favicon: PNG, ICO, SVG oder WebP bis ca. 100 KB")
    for k, n in (("brand_title", 40), ("brand_name", 80), ("brand_support", 160)):
        if k in data:
            data[k] = str(data[k] or "").strip()[:n]
    if "brand_title" in data and not data["brand_title"]:
        data["brand_title"] = "CertManager"


@app.get("/api/branding")
def branding():
    """Öffentlich (Login-Seite): nur Darstellungsdaten."""
    s = db.get_settings()
    return {k.removeprefix("brand_"): s.get(k) for k in db.BRANDING_KEYS}


@app.post("/api/settings/testmail")
def testmail(_: str = Depends(require_login)):
    s = db.get_settings()
    if not s.get("smtp_host") or not s.get("smtp_to"):
        raise HTTPException(400, "SMTP-Server oder Empfänger fehlt")
    try:
        jobs.send_test_mail()
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"Mailversand fehlgeschlagen: {e}")
    return {"ok": True}


# ================================================================ DNS-Konten

def _dns_out(r: dict) -> dict:
    cfg = db.load_cfg(r)
    used = db.q1("SELECT COUNT(*) AS n FROM certificates WHERE dns_account_id=?", (r["id"],))["n"]
    return {"id": r["id"], "name": r["name"], "provider": r["provider"],
            "config": mask(cfg, dns_providers.secret_keys(r["provider"])), "used": used}


@app.get("/api/dns")
def dns_list(_: str = Depends(require_login)):
    return [_dns_out(r) for r in db.q("SELECT * FROM dns_accounts ORDER BY name")]


async def _dns_save(request: Request, id_: int | None):
    data = await request.json()
    provider = data.get("provider")
    if provider not in dns_providers.PROVIDERS:
        raise HTTPException(400, "Unbekannter DNS-Typ")
    name = (data.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "Name fehlt")
    cfg = data.get("config") or {}
    old = {}
    if id_:
        row = row_or_404("dns_accounts", id_)
        old = db.load_cfg(row) if row["provider"] == provider else {}
    cfg = merge(cfg, old, dns_providers.secret_keys(provider))
    required(dns_providers.schema()[provider]["fields"], cfg)
    if provider == "lego" and cfg.get("provider_code") not in dns_providers.LEGO_CODES:
        raise HTTPException(400, "Bitte einen gültigen lego-Provider wählen")
    if id_:
        db.ex("UPDATE dns_accounts SET name=?, provider=?, config_enc=? WHERE id=?",
              (name, provider, encrypt_json(cfg), id_))
    else:
        id_ = db.ex("INSERT INTO dns_accounts(name, provider, config_enc, created) VALUES(?,?,?,?)",
                    (name, provider, encrypt_json(cfg), db.now()))
    return _dns_out(row_or_404("dns_accounts", id_))


@app.post("/api/dns")
async def dns_create(request: Request, _: str = Depends(require_login)):
    return await _dns_save(request, None)


@app.put("/api/dns/{id_}")
async def dns_update(id_: int, request: Request, _: str = Depends(require_login)):
    return await _dns_save(request, id_)


@app.delete("/api/dns/{id_}")
def dns_delete(id_: int, _: str = Depends(require_login)):
    row_or_404("dns_accounts", id_)
    if db.q1("SELECT id FROM certificates WHERE dns_account_id=?", (id_,)):
        raise HTTPException(409, "DNS-Konto wird noch von Zertifikaten verwendet")
    db.ex("DELETE FROM dns_accounts WHERE id=?", (id_,))
    return {"ok": True}


# ================================================================ Systeme

def _sys_out(r: dict) -> dict:
    cfg = db.load_cfg(r)
    used = db.q1("SELECT COUNT(*) AS n FROM deployments WHERE system_id=?", (r["id"],))["n"]
    return {"id": r["id"], "name": r["name"], "type": r["type"],
            "config": mask(cfg, deployers.secret_keys(r["type"])), "used": used}


@app.get("/api/systems")
def sys_list(_: str = Depends(require_login)):
    return [_sys_out(r) for r in db.q("SELECT * FROM systems ORDER BY name")]


async def _sys_save(request: Request, id_: int | None):
    data = await request.json()
    type_ = data.get("type")
    if type_ not in deployers.TYPES:
        raise HTTPException(400, "Unbekannter Systemtyp")
    name = (data.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "Name fehlt")
    cfg = data.get("config") or {}
    old = {}
    if id_:
        row = row_or_404("systems", id_)
        if row["type"] != type_ and db.q1("SELECT id FROM deployments WHERE system_id=?", (id_,)):
            raise HTTPException(409, "Typ kann nicht geändert werden, solange Zuordnungen bestehen")
        old = db.load_cfg(row) if row["type"] == type_ else {}
    cfg = merge(cfg, old, deployers.secret_keys(type_))
    required(deployers.TYPES[type_]["fields"], cfg)
    # Host geändert -> gepinnten Hostkey verwerfen
    if old and (old.get("host") != cfg.get("host") or str(old.get("port")) != str(cfg.get("port"))):
        cfg["host_key"] = ""
    if id_:
        db.ex("UPDATE systems SET name=?, type=?, config_enc=? WHERE id=?", (name, type_, encrypt_json(cfg), id_))
    else:
        id_ = db.ex("INSERT INTO systems(name, type, config_enc, created) VALUES(?,?,?,?)",
                    (name, type_, encrypt_json(cfg), db.now()))
    return _sys_out(row_or_404("systems", id_))


@app.post("/api/systems")
async def sys_create(request: Request, _: str = Depends(require_login)):
    return await _sys_save(request, None)


@app.put("/api/systems/{id_}")
async def sys_update(id_: int, request: Request, _: str = Depends(require_login)):
    return await _sys_save(request, id_)


@app.delete("/api/systems/{id_}")
def sys_delete(id_: int, _: str = Depends(require_login)):
    row_or_404("systems", id_)
    if db.q1("SELECT id FROM deployments WHERE system_id=?", (id_,)):
        raise HTTPException(409, "System hat noch Zertifikats-Zuordnungen")
    db.ex("DELETE FROM systems WHERE id=?", (id_,))
    return {"ok": True}


@app.post("/api/systems/{id_}/test")
def sys_test(id_: int, _: str = Depends(require_login)):
    row = row_or_404("systems", id_)
    lines: list[str] = []
    try:
        if row["type"] == "windows_pull":
            msg = win.pull_test(row, db.load_cfg(row), lines.append)
        else:
            msg = deployers.module_for(row["type"]).test(row, db.load_cfg(row), lines.append)
        return {"ok": True, "message": msg, "log": lines}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "message": str(e), "log": lines}


# ================================================================ Zertifikate

def _dep_out(d: dict, cert_serial: str | None = None) -> dict:
    sysrow = db.q1("SELECT * FROM systems WHERE id=?", (d["system_id"],)) or {}
    stype = sysrow.get("type", "")
    opts = db.load_cfg(d, "options_enc")
    opts.pop("agent_pfx_password", None)
    return {
        "id": d["id"], "cert_id": d["cert_id"], "system_id": d["system_id"],
        "system_name": sysrow.get("name", "?"), "system_type": stype,
        "enabled": bool(d["enabled"]),
        "options": mask(opts, deployers.secret_keys(stype, deploy=True)) if stype else {},
        "deployed_serial": d["deployed_serial"], "current": bool(cert_serial and d["deployed_serial"] == cert_serial),
        "last_status": d["last_status"], "last_error": d["last_error"], "last_ok": d["last_ok"],
        "last_try": d["last_try"], "last_seen": d["last_seen"],
        "pull": stype == "windows_pull",
        "usage": _usage_out(d) if stype == "sophos" else None,
    }


def _usage_out(d: dict) -> dict | None:
    """Sophos: Verwendungen (WAF-Regeln, Portale …) aus dem letzten Deploy."""
    try:
        r = json.loads(d["last_result"] or "null") or {}
    except ValueError:
        return None
    if "usages" not in r:
        return None
    return {"current": r.get("name"), "usages": r["usages"], "checked": r.get("checked"),
            "uncovered": r.get("uncovered") or [], "pending_remove": r.get("pending_remove") or []}


def _cert_out(c: dict) -> dict:
    deps = db.q("SELECT * FROM deployments WHERE cert_id=? ORDER BY id", (c["id"],))
    days = round((c["not_after"] - time.time()) / 86400, 1) if c["not_after"] else None
    acc = db.q1("SELECT provider FROM dns_accounts WHERE id=?", (c["dns_account_id"],))
    renew_days = int(db.get_settings().get("renew_days") or 30)
    return {
        "id": c["id"], "name": c["name"], "domains": json.loads(c["domains"] or "[]"),
        "dns_account_id": c["dns_account_id"], "key_type": c["key_type"], "enabled": bool(c["enabled"]),
        "serial": c["serial"], "not_before": c["not_before"], "not_after": c["not_after"], "days_left": days,
        "status": c["status"], "last_error": c["last_error"], "last_issue_ok": c["last_issue_ok"],
        "last_issue_try": c["last_issue_try"],
        "manual_txt": acme.manual_pending(c["id"]) if c["status"] == "läuft" else None,
        "manual": bool(acc and acc["provider"] == "manual"),
        "renew_at": c["not_after"] - renew_days * 86400 if c["not_after"] else None,
        "deployments": [_dep_out(d, c["serial"]) for d in deps],
    }


@app.get("/api/certs")
def cert_list(_: str = Depends(require_login)):
    return [_cert_out(c) for c in db.q("SELECT * FROM certificates ORDER BY name")]


@app.get("/api/certs/{id_}")
def cert_get(id_: int, _: str = Depends(require_login)):
    return _cert_out(row_or_404("certificates", id_))


async def _cert_save(request: Request, id_: int | None):
    data = await request.json()
    name = (data.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "Name fehlt")
    raw = data.get("domains") or []
    if isinstance(raw, str):
        raw = re.split(r"[\s,;]+", raw)
    domains: list[str] = []
    for d in raw:
        d = d.strip().lower().rstrip(".")
        if not d:
            continue
        try:
            d = d.encode("idna").decode() if not d.startswith("*.") else "*." + d[2:].encode("idna").decode()
        except UnicodeError:
            raise HTTPException(400, f"Ungültige Domain: {d}")
        if not DOMAIN_RE.match(d):
            raise HTTPException(400, f"Ungültige Domain: {d}")
        if d not in domains:
            domains.append(d)
    if not domains:
        raise HTTPException(400, "Mindestens eine Domain angeben")
    if len(domains) > 100:
        raise HTTPException(400, "Maximal 100 Domains je Zertifikat")
    key_type = data.get("key_type") or "RSA2048"
    if key_type not in KEY_TYPES:
        raise HTTPException(400, "Ungültiger Schlüsseltyp")
    dns_id = data.get("dns_account_id")
    if not dns_id or not db.q1("SELECT id FROM dns_accounts WHERE id=?", (dns_id,)):
        raise HTTPException(400, "DNS-Konto wählen")
    enabled = 1 if data.get("enabled", True) else 0
    if id_:
        old = row_or_404("certificates", id_)
        db.ex("UPDATE certificates SET name=?, domains=?, dns_account_id=?, key_type=?, enabled=? WHERE id=?",
              (name, json.dumps(domains), dns_id, key_type, enabled, id_))
        if old["key_type"] != key_type and old["serial"]:
            # Schlüsseltyp geändert -> beim nächsten Lauf neu ausstellen
            db.ex("UPDATE certificates SET issued_domains=NULL WHERE id=?", (id_,))
    else:
        id_ = db.ex("""INSERT INTO certificates(name, domains, dns_account_id, key_type, enabled, status, created)
                       VALUES(?,?,?,?,?,?,?)""", (name, json.dumps(domains), dns_id, key_type, enabled, "neu", db.now()))
    return _cert_out(row_or_404("certificates", id_))


@app.post("/api/certs")
async def cert_create(request: Request, _: str = Depends(require_login)):
    return await _cert_save(request, None)


@app.put("/api/certs/{id_}")
async def cert_update(id_: int, request: Request, _: str = Depends(require_login)):
    return await _cert_save(request, id_)


@app.delete("/api/certs/{id_}")
def cert_delete(id_: int, _: str = Depends(require_login)):
    row_or_404("certificates", id_)
    db.ex("DELETE FROM deployments WHERE cert_id=?", (id_,))
    db.ex("DELETE FROM certificates WHERE id=?", (id_,))
    acme.remove_state(id_)
    return {"ok": True}


@app.post("/api/certs/{id_}/issue")
def cert_issue(id_: int, _: str = Depends(require_login)):
    c = row_or_404("certificates", id_)
    jid = jobs.enqueue("issue", id_, c["name"], "manuell")
    return {"job_id": jid}


@app.post("/api/certs/{id_}/deploy")
def cert_deploy_all(id_: int, _: str = Depends(require_login)):
    c = row_or_404("certificates", id_)
    ids = []
    for d in db.q("SELECT d.id, s.type, s.name FROM deployments d JOIN systems s ON s.id=d.system_id "
                  "WHERE d.cert_id=? AND d.enabled=1", (id_,)):
        if deployers.TYPES[d["type"]]["push"]:
            ids.append(jobs.enqueue("deploy", d["id"], f"{c['name']} → {d['name']}", "manuell"))
    return {"job_ids": ids}


@app.get("/api/certs/{id_}/download")
def cert_download(id_: int, _: str = Depends(require_login)):
    c = row_or_404("certificates", id_)
    b = certs.load_bundle(id_)
    if not b:
        raise HTTPException(404, "Noch kein Zertifikat vorhanden")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("cert.pem", b.cert_pem)
        z.writestr("chain.pem", b.chain_pem)
        z.writestr("fullchain.pem", b.fullchain_pem)
        z.writestr("privkey.pem", b.key_pem)
    fname = re.sub(r"[^A-Za-z0-9_.-]", "_", c["name"]) + ".zip"
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# ================================================================ Zuordnungen

async def _dep_save(request: Request, id_: int | None):
    data = await request.json()
    if id_:
        dep = row_or_404("deployments", id_)
        cert_id, system_id = dep["cert_id"], dep["system_id"]
        old = db.load_cfg(dep, "options_enc")
    else:
        cert_id, system_id = data.get("cert_id"), data.get("system_id")
        row_or_404("certificates", int(cert_id or 0))
        old = {}
    system = row_or_404("systems", int(system_id or 0))
    stype = system["type"]
    opts = data.get("options") or {}
    opts = merge(opts, old, deployers.secret_keys(stype, deploy=True))
    required(deployers.TYPES[stype]["deploy_fields"], opts)
    if stype == "sophos":
        maxlen = 50 if opts.get("name_mode") == "fixed" else 36
        if not re.match(rf"^[A-Za-z0-9_@.\-]{{1,{maxlen}}}$", opts.get("cert_name", "")):
            raise HTTPException(400, f"Name auf der Firewall: 1–{maxlen} Zeichen aus A-Z a-z 0-9 _ @ . -")
    if stype == "windows_smb" and opts.get("format") == "jks" and len(opts.get("password") or "") < 6:
        raise HTTPException(400, "JKS: Keystore-Passwort mit mindestens 6 Zeichen angeben")
    opts["agent_pfx_password"] = old.get("agent_pfx_password") or certs.random_password()
    enabled = 1 if data.get("enabled", True) else 0
    if id_:
        db.ex("UPDATE deployments SET options_enc=?, enabled=?, deployed_serial=NULL WHERE id=?",
              (encrypt_json(opts), enabled, id_))
    else:
        id_ = db.ex("""INSERT INTO deployments(cert_id, system_id, options_enc, enabled, token, created)
                       VALUES(?,?,?,?,?,?)""",
                    (cert_id, system_id, encrypt_json(opts), enabled, secrets.token_urlsafe(32), db.now()))
    d = row_or_404("deployments", id_)
    c = row_or_404("certificates", d["cert_id"])
    return _dep_out(d, c["serial"])


@app.post("/api/deployments")
async def dep_create(request: Request, _: str = Depends(require_login)):
    return await _dep_save(request, None)


@app.put("/api/deployments/{id_}")
async def dep_update(id_: int, request: Request, _: str = Depends(require_login)):
    return await _dep_save(request, id_)


@app.delete("/api/deployments/{id_}")
def dep_delete(id_: int, _: str = Depends(require_login)):
    row_or_404("deployments", id_)
    db.ex("DELETE FROM deployments WHERE id=?", (id_,))
    return {"ok": True}


@app.post("/api/deployments/{id_}/deploy")
def dep_deploy(id_: int, _: str = Depends(require_login)):
    d = row_or_404("deployments", id_)
    s = row_or_404("systems", d["system_id"])
    c = row_or_404("certificates", d["cert_id"])
    if not deployers.TYPES[s["type"]]["push"]:
        raise HTTPException(400, "Pull-Agent: Deploy erfolgt beim nächsten Agent-Lauf (oder Agent manuell starten)")
    if not c["serial"]:
        raise HTTPException(400, "Noch kein Zertifikat ausgestellt")
    return {"job_id": jobs.enqueue("deploy", id_, f"{c['name']} → {s['name']}", "manuell")}


@app.post("/api/deployments/{id_}/inspect")
def dep_inspect(id_: int, _: str = Depends(require_login)):
    """Sophos: Verwendungen des Zertifikats live von der Firewall lesen (ändert nichts)."""
    d = row_or_404("deployments", id_)
    s = row_or_404("systems", d["system_id"])
    if s["type"] != "sophos":
        raise HTTPException(400, "Nur für Sophos-Ziele")
    opts = db.load_cfg(d, "options_enc")
    try:
        opts["_last_result"] = json.loads(d["last_result"] or "null") or {}
    except ValueError:
        opts["_last_result"] = {}
    lines: list[str] = []
    try:
        return sophos.inspect(s, db.load_cfg(s), opts, certs.load_bundle(d["cert_id"]), lines.append)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"Firewall: {e}") from e


@app.post("/api/deployments/{id_}/token")
def dep_new_token(id_: int, _: str = Depends(require_login)):
    row_or_404("deployments", id_)
    db.ex("UPDATE deployments SET token=? WHERE id=?", (secrets.token_urlsafe(32), id_))
    return {"ok": True}


@app.get("/api/deployments/{id_}/agent.ps1")
def dep_agent(id_: int, request: Request, _: str = Depends(require_login)):
    d = row_or_404("deployments", id_)
    s = row_or_404("systems", d["system_id"])
    c = row_or_404("certificates", d["cert_id"])
    if s["type"] != "windows_pull":
        raise HTTPException(400, "Nur für Pull-Agent-Systeme")
    base = (db.get_settings().get("public_url") or "").strip() or str(request.base_url)
    cfg = db.load_cfg(s)
    data = win.agent_script(base, d["token"], f"{c['name']}", bool(cfg.get("skip_tls")))
    fname = "certmanager-agent-" + re.sub(r"[^A-Za-z0-9_-]", "_", c["name"])[:40] + ".ps1"
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# ================================================================ Pull-Agent (Token-Auth)

def _agent_dep(token: str) -> tuple[dict, dict, dict]:
    if len(token) < 20:
        raise HTTPException(404, "Unbekannt")
    d = db.q1("SELECT * FROM deployments WHERE token=?", (token,))
    if not d or not d["enabled"]:
        raise HTTPException(404, "Unbekannt")
    s = db.q1("SELECT * FROM systems WHERE id=?", (d["system_id"],))
    c = db.q1("SELECT * FROM certificates WHERE id=?", (d["cert_id"],))
    if not s or s["type"] != "windows_pull" or not c:
        raise HTTPException(404, "Unbekannt")
    return d, s, c


@app.get("/agent/v1/{token}/meta")
def agent_meta(token: str):
    d, s, c = _agent_dep(token)
    db.ex("UPDATE deployments SET last_seen=? WHERE id=?", (db.now(), d["id"]))
    b = certs.load_bundle(c["id"])
    opts = db.load_cfg(d, "options_enc")
    if not b:
        return {"thumbprint": None}
    return {
        "thumbprint": b.thumbprint, "serial": b.serial, "not_after": b.not_after, "names": b.dns_names,
        "pfx_password": opts.get("agent_pfx_password"),
        "options": {**win.ps_options(opts), "friendly_name": opts.get("friendly_name") or f"{c['name']} {{date}}"},
    }


@app.get("/agent/v1/{token}/pfx")
def agent_pfx(token: str):
    d, s, c = _agent_dep(token)
    b = certs.load_bundle(c["id"])
    if not b:
        raise HTTPException(404, "Kein Zertifikat")
    opts = db.load_cfg(d, "options_enc")
    pfx = certs.make_pfx(b, opts["agent_pfx_password"], c["name"], opts.get("pfx_encryption", "legacy"))
    return Response(pfx, media_type="application/x-pkcs12")


@app.post("/agent/v1/{token}/report")
async def agent_report(token: str, request: Request):
    d, s, c = _agent_dep(token)
    data = await request.json()
    b = certs.load_bundle(c["id"])
    result = data.get("result") or {}
    ok = bool(data.get("ok"))
    thumb = (result.get("thumbprint") or "").upper() if isinstance(result, dict) else ""
    serial = b.serial if (ok and b and thumb == b.thumbprint) else d["deployed_serial"]
    db.ex("""UPDATE deployments SET last_seen=?, last_status=?, last_error=?, deployed_serial=?,
             last_result=?, last_ok=CASE WHEN ? THEN ? ELSE last_ok END WHERE id=?""",
          (db.now(), "ok" if ok else "fehler", None if ok else str(data.get("error"))[:2000], serial,
           json.dumps(data)[:20000], ok, db.now(), d["id"]))
    return {"ok": True}


# ================================================================ Jobs

@app.get("/api/jobs")
def job_list(limit: int = 50, _: str = Depends(require_login)):
    rows = db.q("SELECT id, kind, ref_id, title, status, trigger, created, started, finished FROM jobs "
                "ORDER BY id DESC LIMIT ?", (min(max(limit, 1), 500),))
    return rows


@app.get("/api/jobs/{id_}")
def job_get(id_: int, _: str = Depends(require_login)):
    return row_or_404("jobs", id_)


@app.post("/api/check")
def check_now(_: str = Depends(require_login)):
    return jobs.check_due("manuell")


# ================================================================ System: Update, Backup, Wiederherstellung
# Die Aktionen führt der Updater-Container (./cm.sh daemon) aus. Dieser Container hat keinen
# Zugriff auf Docker oder den Host: er legt nur einen Auftrag im Daten-Volume ab und liest den Stand.

GIT_COMMIT = os.environ.get("CM_GIT_COMMIT", "").strip()
UPDATER_DIR = DATA_DIR / "updater"
BACKUP_NAME_RE = re.compile(r"^cm-\d{8}-\d{6}(-[A-Za-z0-9._-]+)?$")
SYSTEM_ACTIONS = {"check", "backup", "update", "restore", "delete"}


def _read_json(name: str) -> dict | None:
    try:
        return json.loads((UPDATER_DIR / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _updater_state() -> dict:
    st = _read_json("status.json") or {}
    alive = bool(st.get("alive")) and time.time() - float(st.get("alive", 0)) < 20
    return {"alive": alive, "busy": bool(st.get("busy")) and alive,
            "pending": (UPDATER_DIR / "request").exists(), **{k: st.get(k) for k in
            ("action", "started", "finished", "result", "message", "script_version")}}


@app.get("/api/system")
def system_info(_: str = Depends(require_login)):
    try:
        log = (UPDATER_DIR / "log.txt").read_text(encoding="utf-8", errors="replace")[-20000:]
    except OSError:
        log = ""
    running = db.q1("SELECT COUNT(*) AS n FROM jobs WHERE status='läuft'")["n"]
    return {"version": VERSION, "commit": GIT_COMMIT, "updater": _updater_state(),
            "check": _read_json("check.json"), "backups": _read_json("backups.json"),
            "log": log, "jobs_running": running}


@app.post("/api/system/action")
async def system_action(request: Request, _: str = Depends(require_login)):
    data = await request.json()
    action = str(data.get("action", ""))
    if action not in SYSTEM_ACTIONS:
        raise HTTPException(400, "Unbekannte Aktion")
    st = _updater_state()
    if not st["alive"]:
        raise HTTPException(409, "Der Updater-Container läuft nicht (docker compose up -d --build updater) "
                                 "– alternativ ./cm.sh auf dem Docker-Host verwenden")
    if st["busy"] or st["pending"]:
        raise HTTPException(409, "Der Updater führt bereits eine Aktion aus")
    name = str(data.get("name", "")).strip()
    if action in ("restore", "delete") and not BACKUP_NAME_RE.match(name):
        raise HTTPException(400, "Ungültiger Backup-Name")
    if action in ("update", "restore") and not data.get("force"):
        if db.q1("SELECT COUNT(*) AS n FROM jobs WHERE status='läuft'")["n"]:
            raise HTTPException(409, "Es laufen gerade Aufträge (Ausstellung/Verteilung). Bitte warten "
                                     "oder trotzdem fortfahren – sie werden nach dem Neustart wiederholt.")
    note = re.sub(r"[\x00-\x1f\"\\`$]", "", str(data.get("note", "")))[:120]
    lines = [f"action={action}"]
    if action in ("restore", "delete"):
        lines.append(f"name={name}")
    if action == "backup" and note:
        lines.append(f"note={note}")
    if action == "update" and data.get("reinstall"):
        lines.append("force=1")
    UPDATER_DIR.mkdir(parents=True, exist_ok=True)
    tmp = UPDATER_DIR / f".request-{secrets.token_hex(4)}"
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(UPDATER_DIR / "request")
    return {"ok": True}


# ================================================================ UI

@app.get("/")
def index():
    return FileResponse(APP_DIR / "static" / "index.html", headers={"Cache-Control": "no-cache"})


@app.get("/healthz")
def health():
    return JSONResponse({"ok": True})
