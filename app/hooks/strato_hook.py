#!/usr/bin/env python3
# © Sebastian Hansen 2026
"""lego exec-Hook für Strato.
Aufruf durch lego: strato_hook.py present|cleanup <fqdn> <value>
Zugangsdaten kommen als CMHOOK_*-Umgebungsvariablen vom CertManager.
Nutzt die Login-/Formularlogik aus strato-certbot (Buxdehuda/strato-certbot).
"""
import os
import sys
import time


def main() -> int:
    if len(sys.argv) < 4 or sys.argv[1] not in ("present", "cleanup"):
        print("Aufruf: strato_hook.py present|cleanup <fqdn> <value>")
        return 2
    action, fqdn, value = sys.argv[1], sys.argv[2], sys.argv[3]

    # strato-certbot erwartet certbot-Variablen; _acme-challenge. und der Punkt am Ende werden dort entfernt
    os.environ["CERTBOT_DOMAIN"] = fqdn
    os.environ["CERTBOT_VALIDATION"] = value
    from strato_certbot.certbotstratoapi import CertbotStratoApi

    username = os.environ.get("CMHOOK_USERNAME", "")
    password = os.environ.get("CMHOOK_PASSWORD", "")
    totp_secret = os.environ.get("CMHOOK_TOTP_SECRET") or None
    totp_device = os.environ.get("CMHOOK_TOTP_DEVICENAME") or None
    api_url = os.environ.get("CMHOOK_API_URL") or "https://www.strato.de/apps/CustomerService"
    waiting = int(float(os.environ.get("CMHOOK_WAITING_TIME") or 0))

    last_err = None
    for attempt in range(1, 4):
        try:
            api = CertbotStratoApi(api_url)
            if not api.login(username, password, totp_secret, totp_device):
                raise RuntimeError("Strato-Login abgelehnt (Zugangsdaten/2FA prüfen)")
            api.get_package_id()
            api.get_txt_records()
            if action == "present":
                api.set_amce_record()
            else:
                api.reset_amce_record()
            api.push_txt_records()
            print(f"strato: {action} {fqdn} ok")
            if action == "present" and waiting > 0:
                time.sleep(waiting)
            return 0
        except Exception as e:  # noqa: BLE001
            last_err = e
            print(f"strato: Versuch {attempt} fehlgeschlagen: {e}")
            time.sleep(5 * attempt)
    print(f"strato: {action} endgültig fehlgeschlagen: {last_err}")
    # Cleanup-Fehler sollen die Ausstellung nicht scheitern lassen
    return 0 if action == "cleanup" else 1


if __name__ == "__main__":
    sys.exit(main())
