#!/usr/bin/env python3
# © Sebastian Hansen 2026
"""lego exec-Hook für Host Europe (KIS) per Headless-Chromium (Playwright).
Aufruf durch lego: hosteurope_hook.py present|cleanup <fqdn> <value>
Vorgehen analog steinsag/hosteurope-letsencrypt: bestehenden TXT-Record _acme-challenge.<name>
im KIS suchen und dessen Wert ersetzen. Der Record muss vorab im KIS angelegt sein.
"""
import os
import sys
import time
from pathlib import Path

KIS_URL = "https://kis.hosteurope.de/"
SHOT_DIR = Path(os.environ.get("CM_DATA_DIR", "/data")) / "work"


def zone_for(name: str) -> str:
    zones = [z.strip().lower().rstrip(".") for z in (os.environ.get("CMHOOK_ZONES") or "").splitlines() if z.strip()]
    for z in sorted(zones, key=len, reverse=True):
        if name == z or name.endswith("." + z):
            return z
    return ".".join(name.split(".")[-2:])


def shot(page, tag: str) -> None:
    try:
        SHOT_DIR.mkdir(parents=True, exist_ok=True)
        p = SHOT_DIR / f"hosteurope-{tag}-{int(time.time())}.png"
        page.screenshot(path=str(p), full_page=True)
        print(f"hosteurope: Screenshot {p}")
    except Exception:  # noqa: BLE001
        pass


def settle(page) -> None:
    """Warten, bis die Seite geladen ist. 'networkidle' wird auf sso.hosteurope.de nie erreicht
    (dauerhaft offene Verbindung) und ist daher nur ein kurzes, optionales Warten."""
    page.wait_for_load_state("load", timeout=60000)
    try:
        page.wait_for_load_state("networkidle", timeout=5000)
    except Exception:  # noqa: BLE001
        pass


def goto(page, url: str) -> None:
    page.goto(url, wait_until="domcontentloaded", timeout=60000)
    settle(page)


def login(page) -> None:
    goto(page, KIS_URL)
    user_sel = "input[autocomplete=email], input[type=email], input[name=username], input[name=identifier]"
    page.wait_for_selector(user_sel, timeout=30000)
    page.fill(user_sel, os.environ.get("CMHOOK_USERNAME", ""))
    page.fill("input[type=password]", os.environ.get("CMHOOK_PASSWORD", ""))
    page.keyboard.press("Enter")

    otp_sel = "input[autocomplete=one-time-code], input[name*=otp], input[name*=code]"
    # Bis zu 30 s warten: SSO verlassen oder 2FA-Feld erscheint
    for _ in range(60):
        time.sleep(0.5)
        try:
            if "sso." not in page.url or page.query_selector(otp_sel):
                break
        except Exception:  # noqa: BLE001 – Navigation läuft gerade
            pass
    settle(page)
    time.sleep(1)

    if page.query_selector(otp_sel):
        secret = os.environ.get("CMHOOK_TOTP_SECRET", "")
        if not secret:
            shot(page, "2fa")
            raise RuntimeError("KIS verlangt 2FA, aber kein TOTP-Secret konfiguriert (SMS-2FA nicht automatisierbar)")
        import pyotp
        page.fill(otp_sel, pyotp.TOTP(secret).now())
        page.keyboard.press("Enter")
        for _ in range(60):
            time.sleep(0.5)
            try:
                if "sso." not in page.url:
                    break
            except Exception:  # noqa: BLE001
                pass
        settle(page)
        time.sleep(1)

    if "sso." in page.url or page.query_selector("input[type=password]"):
        shot(page, "login")
        raise RuntimeError("KIS-Login fehlgeschlagen (Zugangsdaten prüfen)")


def find_row(page, name: str, zone: str):
    rel = name[: -len(zone) - 1] if name.endswith("." + zone) else name
    candidates = [name, name + ".", rel]
    for cand in candidates:
        rows = page.locator(f"xpath=//tr[td[normalize-space(.)='{cand}']][.//input[@name='pointer']]")
        if rows.count() > 0:
            return rows.first
    # Fallback wie Originalskript: enthält-Suche
    rows = page.locator(f"xpath=//tr[td[contains(normalize-space(.), '{name}')]][.//input[@name='pointer']]")
    if rows.count() > 0:
        return rows.first
    return None


def present(page, name: str, value: str) -> None:
    zone = zone_for(name)
    url = (os.environ.get("CMHOOK_DNS_URL") or "").replace("{domain}", zone)
    if not url:
        raise RuntimeError("Keine KIS-DNS-URL konfiguriert")
    goto(page, url)
    time.sleep(1)
    row = find_row(page, name, zone)
    if row is None:
        shot(page, "record")
        raise RuntimeError(f"TXT-Record {name} nicht im KIS gefunden – bitte einmalig manuell anlegen")
    field = row.locator("input[name='pointer']").first
    field.click(click_count=3)
    field.fill(value)
    field.press("Enter")
    time.sleep(1)
    settle(page)
    time.sleep(2)
    # Kontrolle
    goto(page, url)
    row = find_row(page, name, zone)
    if row is None or row.locator("input[name='pointer']").first.input_value().strip('"') != value:
        shot(page, "verify")
        raise RuntimeError("Wert wurde im KIS nicht übernommen")


def main() -> int:
    if len(sys.argv) < 4 or sys.argv[1] not in ("present", "cleanup"):
        print("Aufruf: hosteurope_hook.py present|cleanup <fqdn> <value>")
        return 2
    action, fqdn, value = sys.argv[1], sys.argv[2], sys.argv[3]
    name = fqdn.rstrip(".").lower()
    if action == "cleanup":
        # Record bleibt bestehen (wird beim nächsten Lauf überschrieben)
        print(f"hosteurope: cleanup {name} – nichts zu tun")
        return 0

    from playwright.sync_api import sync_playwright

    last_err = None
    for attempt in range(1, 3):
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1366, "height": 1000})
            try:
                login(page)
                present(page, name, value)
                print(f"hosteurope: present {name} ok")
                return 0
            except Exception as e:  # noqa: BLE001
                last_err = e
                print(f"hosteurope: Versuch {attempt} fehlgeschlagen: {e}")
                shot(page, f"fehler{attempt}")
            finally:
                browser.close()
        time.sleep(5)
    print(f"hosteurope: endgültig fehlgeschlagen: {last_err}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
