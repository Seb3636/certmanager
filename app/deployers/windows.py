# © Sebastian Hansen 2026
"""Windows/IIS: Push per OpenSSH (SFTP + PowerShell) sowie Pull-Agent-Generierung."""
import base64
import json
import secrets
from typing import Callable

import certs
from config import APP_DIR
from deployers import ssh_common

PS_DIR = APP_DIR / "ps"
BOM = b"\xef\xbb\xbf"


def core_script() -> str:
    return (PS_DIR / "windows_core.ps1").read_text(encoding="utf-8")


def push_script() -> bytes:
    body = (PS_DIR / "deploy_push.ps1").read_text(encoding="utf-8").replace("#__CORE__#", core_script())
    return BOM + body.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def agent_script(server_url: str, token: str, name: str, skip_tls: bool) -> bytes:
    safe_name = "".join(ch for ch in name if ch.isalnum() or ch in " -_.")[:40] or "Zertifikat"
    body = ((PS_DIR / "agent.ps1").read_text(encoding="utf-8")
            .replace("#__CORE__#", core_script())
            .replace("__SERVER_URL__", server_url.rstrip("/").replace("'", "''"))
            .replace("__TOKEN_SHORT__", token[:8])
            .replace("__TOKEN__", token)
            .replace("__SKIP_TLS__", "true" if skip_tls else "false")
            .replace("__NAME__", safe_name.replace("'", "")))
    return BOM + body.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def ps_options(opts: dict) -> dict:
    """Nur die für PowerShell relevanten Optionen."""
    return {
        "bind_mode": opts.get("bind_mode", "auto"),
        "bindings": opts.get("bindings", ""),
        "remove_old": bool(opts.get("remove_old", False)),
        "exportable": bool(opts.get("exportable", False)),
        "friendly_name": opts.get("friendly_name", ""),
        "post_ps": opts.get("post_ps", ""),
    }


def _win_path(d: str) -> str:
    return d.strip().rstrip("\\/").replace("/", "\\")


def _sftp_path(win: str) -> str:
    return "/" + win.replace("\\", "/")


def _ps(cmd: str) -> str:
    """PowerShell-Befehl als -EncodedCommand – unabhängig davon, ob die SSH-Standardshell cmd oder PowerShell ist."""
    enc = base64.b64encode(cmd.encode("utf-16-le")).decode()
    return f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}"


def deploy(system_row: dict, cfg: dict, opts: dict, bundle: certs.Bundle, cert_row: dict,
           log: Callable[[str], None]) -> dict:
    rdir = _win_path(cfg.get("remote_dir") or r"C:\ProgramData\CertManager")
    pfx_pw = certs.random_password()
    friendly = (opts.get("friendly_name") or f"{cert_row['name']} {{date}}")
    pfx = certs.make_pfx(bundle, pfx_pw, friendly_name=cert_row["name"], encryption=opts.get("pfx_encryption", "legacy"))
    job = secrets.token_hex(6)
    pfx_win = f"{rdir}\\cm-{job}.pfx"
    cfg_win = f"{rdir}\\cm-{job}.json"
    ps1_win = f"{rdir}\\cm-deploy.ps1"

    client = ssh_common.connect(system_row, cfg, log)
    try:
        # Arbeitsverzeichnis anlegen und auf SYSTEM/Administratoren beschränken
        mk = (f"$d='{rdir}'; if(-not(Test-Path -LiteralPath $d)){{New-Item -ItemType Directory -Path $d -Force|Out-Null}};"
              f" icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null;"
              f" Write-Output ok")
        rc, out = ssh_common.run(client, _ps(mk), timeout=60)
        if rc != 0 or "ok" not in out:
            raise RuntimeError(f"Arbeitsverzeichnis {rdir} konnte nicht angelegt werden: {out[-500:]}")

        sftp = client.open_sftp()
        try:
            ssh_common.sftp_put_atomic(sftp, _sftp_path(ps1_win), push_script())
            with sftp.open(_sftp_path(pfx_win), "wb") as f:
                f.write(pfx)
            payload = {"pfx_path": pfx_win, "pfx_password": pfx_pw,
                       "options": {**ps_options(opts), "friendly_name": friendly}}
            with sftp.open(_sftp_path(cfg_win), "wb") as f:
                f.write(json.dumps(payload).encode("utf-8"))
        finally:
            sftp.close()
        log(f"Windows: Dateien nach {rdir} übertragen, starte Import")

        cmd = (f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{ps1_win}" '
               f'-ConfigPath "{cfg_win}"')
        rc, out = ssh_common.run(client, cmd, timeout=900)
        result, error = None, None
        for line in out.splitlines():
            if line.startswith("CM_RESULT:"):
                result = json.loads(line[len("CM_RESULT:"):])
            elif line.startswith("CM_ERROR:"):
                error = line[len("CM_ERROR:"):]
            elif line.strip():
                log("  " + line.rstrip())
        if rc != 0 or result is None:
            # Sicherheitsnetz: Dateien entfernen, falls das Skript nicht bis zum finally kam
            ssh_common.run(client, _ps(f"Remove-Item -LiteralPath '{pfx_win}','{cfg_win}' -Force "
                                       f"-ErrorAction SilentlyContinue"), timeout=60)
            raise RuntimeError(error or f"PowerShell beendet mit Code {rc}: {out[-800:]}")
        if (result.get("thumbprint") or "").upper() != bundle.thumbprint:
            raise RuntimeError(f"Kontrolle fehlgeschlagen: Thumbprint {result.get('thumbprint')} != {bundle.thumbprint}")
        n = len(result.get("bindings") or [])
        log(f"Windows: OK – Thumbprint {result['thumbprint']}, {n} Binding(s) geprüft")
        return result
    finally:
        client.close()


def test(system_row: dict, cfg: dict, log: Callable[[str], None]) -> str:
    client = ssh_common.connect(system_row, cfg, log)
    try:
        rc, out = ssh_common.run(client, _ps(
            "$i=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent();"
            " $a=$i.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);"
            " $w=[bool](Get-Module -ListAvailable -Name WebAdministration);"
            " Write-Output ('host=' + $env:COMPUTERNAME + ' admin=' + $a + ' iis=' + $w + ' ps=' + $PSVersionTable.PSVersion)"),
            timeout=60)
        if rc != 0:
            raise RuntimeError(out[-500:])
        line = next((ln for ln in out.splitlines() if ln.startswith("host=")), out)
        if "admin=False" in line:
            raise RuntimeError(f"Verbunden, aber Benutzer ist kein Administrator: {line}")
        return line
    finally:
        client.close()


def pull_test(system_row: dict, cfg: dict, log: Callable[[str], None]) -> str:
    return "Pull-Agent: kein Verbindungstest nötig – Status kommt über die Agent-Rückmeldung."
