# © Sebastian Hansen 2026
"""SSH/SFTP-Verbindung mit Hostkey-Pinning (Trust on first use)."""
import base64
import io
from typing import Callable

import paramiko

import db
from secrets_store import encrypt_json


class _CapturePolicy(paramiko.MissingHostKeyPolicy):
    def missing_host_key(self, client, hostname, key):  # noqa: D401
        client._cm_seen_key = key  # wird nach dem Connect geprüft


def load_private_key(text: str, passphrase: str | None) -> paramiko.PKey:
    last = None
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text.strip() + "\n"), password=passphrase or None)
        except Exception as e:  # noqa: BLE001
            last = e
    raise ValueError(f"Privater Schlüssel nicht lesbar: {last}")


def key_string(key: paramiko.PKey) -> str:
    return f"{key.get_name()} {key.get_base64()}"


def connect(system_row: dict, cfg: dict, log: Callable[[str], None], timeout: int = 20) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client._cm_seen_key = None
    client.set_missing_host_key_policy(_CapturePolicy())
    pinned = (cfg.get("host_key") or "").strip()
    host = cfg["host"].strip()
    port = int(cfg.get("port") or 22)
    if pinned:
        name, b64 = pinned.split(" ", 1)
        client.get_host_keys().add(f"[{host}]:{port}" if port != 22 else host, name,
                                   paramiko.PKey.from_type_string(name, base64.b64decode(b64)))
    kwargs = dict(hostname=host, port=port, username=cfg["username"], timeout=timeout,
                  banner_timeout=timeout, auth_timeout=timeout, allow_agent=False, look_for_keys=False)
    if cfg.get("auth", "password") == "key":
        kwargs["pkey"] = load_private_key(cfg.get("private_key", ""), cfg.get("key_passphrase"))
    else:
        kwargs["password"] = cfg.get("password", "")
    try:
        client.connect(**kwargs)
    except paramiko.BadHostKeyException as e:
        raise RuntimeError(f"Hostkey von {host} hat sich geändert! Erwartet {pinned[:40]}…, erhalten "
                           f"{key_string(e.key)[:40]}… – bei gewolltem Wechsel im System den Hostkey leeren.") from e
    seen = client._cm_seen_key
    if seen is not None and not pinned:
        ks = key_string(seen)
        cfg["host_key"] = ks
        db.ex("UPDATE systems SET config_enc=? WHERE id=?", (encrypt_json(cfg), system_row["id"]))
        log(f"Hostkey gepinnt: {seen.get_name()} {seen.get_fingerprint().hex()}")
    return client


def run(client: paramiko.SSHClient, command: str, timeout: int = 600) -> tuple[int, str]:
    chan = client.get_transport().open_session()
    chan.settimeout(timeout)
    chan.set_combine_stderr(True)
    chan.exec_command(command)
    chan.shutdown_write()
    buf = bytearray()
    while True:
        data = chan.recv(65536)
        if not data:
            break
        buf += data
    rc = chan.recv_exit_status()
    chan.close()
    return rc, buf.decode("utf-8", errors="replace").strip()


def sftp_put_atomic(sftp: paramiko.SFTPClient, path: str, data: bytes, mode: int | None = None) -> None:
    tmp = f"{path}.cmtmp"
    with sftp.open(tmp, "wb") as f:
        if mode is not None:
            try:
                sftp.chmod(tmp, mode)  # Rechte setzen, bevor Inhalt geschrieben wird
            except (OSError, IOError):
                pass
        f.write(data)
    try:
        sftp.posix_rename(tmp, path)
    except (OSError, IOError):
        try:
            sftp.remove(path)
        except (OSError, IOError):
            pass
        sftp.rename(tmp, path)
