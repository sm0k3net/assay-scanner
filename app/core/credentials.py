"""Encrypted SSH credential storage for Assay (v3).

Secrets are encrypted at rest with Fernet. The key lives in
``data/.credential_key`` (mode 0600, generated on first use) and is never
returned by the API, written to the audit trail or logged.

Only metadata crosses the API boundary: callers receive ``has_secret`` /
``has_passphrase`` booleans. ``get_scan_credential()`` is the single explicit
door used by the scan pipeline to decrypt a credential for tool injection.
"""
from __future__ import annotations

import os
import threading
from uuid import UUID
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from .. import config, db

AUTH_TYPES = {"password", "key", "windows", "aws", "azure", "http"}

# auth_type -> transport protocol used to pick a credential for a tool.
PROTOCOLS = {"password": "ssh", "key": "ssh", "windows": "winrm",
             "aws": "aws", "azure": "azure", "http": "http"}
_KEY_LOCK = threading.Lock()
_FERNET_CACHE: dict[str, tuple[float, Fernet]] = {}


class CredentialError(ValueError):
    """A credential is missing, outside the project or cannot be decrypted."""


# ---------------------------------------------------------------------- key


def _key_path():
    return config.CREDENTIAL_KEY_PATH


def _chmod_600(path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_key() -> bytes:
    """Read the Fernet key, generating it 0600 on first use."""
    path = _key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with _KEY_LOCK:
        if path.exists():
            _chmod_600(path)
            key = path.read_bytes().strip()
            if not key:
                raise CredentialError("credential key file is empty")
            try:
                Fernet(key)
            except (ValueError, TypeError) as exc:
                raise CredentialError("credential key file is invalid") from exc
            return key
        key = Fernet.generate_key()
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:  # another process won the race
            _chmod_600(path)
            return path.read_bytes().strip()
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        _chmod_600(path)
        return key


def get_fernet() -> Fernet:
    path = _key_path()
    try:
        stamp = path.stat().st_mtime
    except OSError:
        stamp = 0.0
    cached = _FERNET_CACHE.get(str(path))
    if cached and cached[0] == stamp:
        return cached[1]
    fernet = Fernet(load_key())
    _FERNET_CACHE[str(path)] = (stamp, fernet)
    return fernet


def encrypt(value: str) -> str:
    return get_fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str:
    if not token:
        return ""
    try:
        return get_fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError) as exc:
        raise CredentialError("credential secret cannot be decrypted "
                              "(encryption key missing or rotated)") from exc


# ------------------------------------------------------------------ metadata


def serialize(row: dict) -> dict:
    """Metadata only — secret material never leaves this module."""
    return {
        "id": row["id"], "project_id": row["project_id"],
        "name": row.get("name") or "", "protocol": row.get("protocol") or "ssh",
        "username": row.get("username") or "", "auth_type": row.get("auth_type") or "password",
        "target": row.get("target") or "",
        "port": int(row.get("port") or 22),
        "has_secret": bool(row.get("secret_enc")),
        "has_passphrase": bool(row.get("passphrase_enc")),
        "created_by": row.get("created_by") or "operator",
        "created_at": row.get("created_at"), "updated_at": row.get("updated_at"),
        "last_used_at": row.get("last_used_at"),
    }


def _row(credential_id: str) -> dict | None:
    return db.query_one("SELECT * FROM credentials WHERE id = ?", (credential_id,))


def _project_row(project_id: str) -> dict | None:
    return db.query_one("SELECT id, name FROM projects WHERE id = ?", (project_id,))


def _clean(data: dict[str, Any]) -> str:
    return str(data.get("name") or "").strip()[:120]


def list_credentials(project_id: str) -> list[dict]:
    rows = db.query("SELECT * FROM credentials WHERE project_id = ? ORDER BY created_at",
                    (project_id,))
    return [serialize(row) for row in rows]


def get_credential(credential_id: str) -> dict:
    row = _row(credential_id)
    if not row:
        raise CredentialError("credential not found")
    return serialize(row)


def _azure_ids(username, target, tenant):
    try:
        return tuple(str(UUID(str(value))) for value in (username, target, tenant))
    except ValueError as exc:
        raise CredentialError("Azure requires valid application, subscription and tenant UUIDs") from exc


def create_credential(project_id: str, data: dict[str, Any],
                      created_by: str = "operator") -> dict:
    if not _project_row(project_id):
        raise CredentialError("project not found")
    name = _clean(data)
    if not name:
        raise CredentialError("credential name is required")
    username = str(data.get("username") or "").strip()
    if not username:
        raise CredentialError("username is required")
    auth_type = str(data.get("auth_type") or "password").lower()
    if auth_type not in AUTH_TYPES:
        raise CredentialError(f"auth_type must be one of {sorted(AUTH_TYPES)}")
    secret = data.get("secret")
    if not secret or not str(secret).strip():
        raise CredentialError("secret is required")
    passphrase = data.get("passphrase")
    if passphrase is not None:
        passphrase = str(passphrase)
        if not passphrase:
            passphrase = None
    if auth_type == "azure":
        username, subscription, passphrase = _azure_ids(username, data.get("target"), passphrase)
        data = dict(data, target=subscription, port=443)
    port = int(data.get("port") or 22)
    if not 1 <= port <= 65535:
        raise CredentialError("port must be between 1 and 65535")
    credential_id = db.uid("crd_")
    ts = db.now()
    db.insert("credentials", {
        "id": credential_id, "project_id": project_id, "name": name[:120],
        "protocol": PROTOCOLS.get(auth_type, "ssh"),
        "username": username[:120], "auth_type": auth_type,
        "secret_enc": encrypt(str(secret)),
        "passphrase_enc": encrypt(passphrase) if passphrase else "",
        "target": str(data.get("target") or "").strip()[:300], "port": port,
        "created_by": created_by[:120], "created_at": ts, "updated_at": ts,
        "last_used_at": None,
    })
    db.audit("credential.created",
             f"id={credential_id} name={name[:80]} auth={auth_type} "
             f"target={str(data.get('target') or '')[:120]} port={port}",
             project_id=project_id)
    return get_credential(credential_id)


def update_credential(credential_id: str, data: dict[str, Any]) -> dict:
    row = _row(credential_id)
    if not row:
        raise CredentialError("credential not found")
    update: dict[str, Any] = {}
    audit_bits: list[str] = []
    if data.get("name") is not None:
        name = str(data["name"]).strip()[:120]
        if not name:
            raise CredentialError("credential name cannot be empty")
        update["name"] = name
    if data.get("username") is not None:
        username = str(data["username"]).strip()
        if not username:
            raise CredentialError("username cannot be empty")
        update["username"] = username[:120]
    if data.get("auth_type") is not None:
        auth_type = str(data["auth_type"]).lower()
        if auth_type not in AUTH_TYPES:
            raise CredentialError(f"auth_type must be one of {sorted(AUTH_TYPES)}")
        if auth_type != row["auth_type"] and "azure" in (auth_type, row["auth_type"]):
            raise CredentialError("Create a separate credential for another Azure identity")
        update["protocol"] = PROTOCOLS[auth_type]
        update["auth_type"] = auth_type
        audit_bits.append(f"auth={auth_type}")
    if data.get("secret") is not None:
        secret = str(data["secret"])
        if not secret.strip():
            raise CredentialError("secret cannot be empty")
        update["secret_enc"] = encrypt(secret)
        audit_bits.append("secret=rotated")
    if data.get("passphrase") is not None:
        passphrase = str(data["passphrase"])
        update["passphrase_enc"] = encrypt(passphrase) if passphrase else ""
        audit_bits.append("passphrase=rotated")
    if data.get("target") is not None:
        update["target"] = str(data["target"]).strip()[:300]
    if data.get("port") is not None:
        port = int(data["port"])
        if not 1 <= port <= 65535:
            raise CredentialError("port must be between 1 and 65535")
        update["port"] = port
    if row["auth_type"] == "azure":
        user, sub, tenant = _azure_ids(update.get("username", row["username"]),
                                       update.get("target", row["target"]),
                                       data.get("passphrase") if data.get("passphrase") is not None
                                       else decrypt(row["passphrase_enc"]))
        if (user, sub, tenant) != (row["username"], row["target"], decrypt(row["passphrase_enc"])):
            raise CredentialError("Azure identity is immutable. Create a new credential.")
        update["port"] = 443
    if not update:
        return get_credential(credential_id)
    update["updated_at"] = db.now()
    db.update("credentials", credential_id, update)
    db.audit("credential.updated",
             f"id={credential_id} fields={','.join(k for k in update if k != 'updated_at')} "
             f"{' '.join(audit_bits)}".strip(),
             project_id=row["project_id"])
    return get_credential(credential_id)


def delete_credential(credential_id: str) -> dict:
    row = _row(credential_id)
    if not row:
        raise CredentialError("credential not found")
    db.execute("DELETE FROM credentials WHERE id = ?", (credential_id,))
    db.audit("credential.deleted", f"id={credential_id} name={row.get('name') or ''}"[:200],
             project_id=row["project_id"])
    return {"ok": True, "id": credential_id}


def validate_credential(project_id: str, credential_id: str) -> dict:
    """Metadata check used at scan creation (never decrypts)."""
    row = _row(credential_id)
    if not row or row["project_id"] != project_id:
        raise CredentialError("credential not found in this project")
    if not row.get("secret_enc"):
        raise CredentialError("credential has no stored secret")
    return serialize(row)


def get_scan_credential(project_id: str, credential_id: str) -> dict:
    """Decrypt one credential for pipeline injection.

    Returns ``{username, secret, auth_type, passphrase, target, port}``.
    Raises ``ValueError`` (``CredentialError``) when missing, out of project or
    undecryptable. Callers must never log the returned dict.
    """
    if not credential_id:
        raise CredentialError("credential_id is required")
    row = _row(credential_id)
    if not row or row["project_id"] != project_id:
        raise CredentialError("credential not found in this project")
    if not row.get("secret_enc"):
        raise CredentialError("credential has no stored secret")
    return {
        "username": row.get("username") or "",
        "secret": decrypt(row["secret_enc"]),
        "auth_type": row.get("auth_type") or "password",
        "passphrase": decrypt(row["passphrase_enc"]) if row.get("passphrase_enc") else "",
        "target": row.get("target") or "",
        "port": int(row.get("port") or 22),
    }


def mark_used(credential_id: str, project_id: str | None = None,
              scan_id: str | None = None) -> None:
    row = _row(credential_id)
    if not row:
        return
    ts = db.now()
    db.update("credentials", credential_id, {"last_used_at": ts})
    db.audit("credential.used", f"id={credential_id}", scan_id=scan_id,
             project_id=project_id or row["project_id"])


def status() -> dict:
    """Non-sensitive credential inventory for the status page."""
    row = db.query_one("SELECT COUNT(*) AS c, SUM(secret_enc != '') AS with_secret "
                       "FROM credentials")
    return {"total": int((row or {}).get("c") or 0),
            "with_secret": int((row or {}).get("with_secret") or 0),
            "key_present": _key_path().exists()}


def protocol_of(credential: dict | None) -> str:
    """Transport a credential is valid for (ssh, winrm, aws, http)."""
    if not isinstance(credential, dict):
        return ""
    auth_type = str(credential.get("auth_type") or "password").lower()
    return PROTOCOLS.get(auth_type, "ssh")


def select_credential(credentials: list[dict] | None, protocol: str,
                      host: str = "") -> dict | None:
    """Pick the credential a tool should use.

    Preference: an exact target match, then the first credential of the right
    protocol. A credential of another protocol is never substituted, so a Windows
    credential cannot silently drive an SSH collector.
    """
    wanted = {
        "ssh": {"ssh"}, "winrm": {"winrm"}, "aws": {"aws"}, "http": {"http"},
    }.get(protocol, {protocol})
    candidates = [item for item in (credentials or [])
                  if isinstance(item, dict) and protocol_of(item) in wanted]
    if not candidates:
        return None
    if host:
        for item in candidates:
            if str(item.get("target") or "").strip().lower() == str(host).strip().lower():
                return item
    return candidates[0]
