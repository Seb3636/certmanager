#!/usr/bin/env python3
# © Sebastian Hansen 2026
"""lego exec-Hook für manuelle DNS-Einträge.
Aufruf durch lego: manual_hook.py present|cleanup <fqdn> <value>
Gibt nur eine Markierungszeile aus; acme.py zeigt den Wert in der UI an und verschickt die Mail.
Das Warten auf den Eintrag übernimmt lego über die Propagationsprüfung.
"""
import sys


def main() -> int:
    if len(sys.argv) < 4 or sys.argv[1] not in ("present", "cleanup"):
        print("Aufruf: manual_hook.py present|cleanup <fqdn> <value>")
        return 2
    action, fqdn, value = sys.argv[1], sys.argv[2], sys.argv[3]
    print(f"CMMANUAL {action} {fqdn.rstrip('.').lower()} {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
