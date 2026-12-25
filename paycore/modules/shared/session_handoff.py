"""Private, encrypted crash-recovery checkpoints. Never log the contents.

The key is host-local (0600); session envelopes are bound to a task and lane,
expire after 24 hours, and are removed after a durable terminal acknowledgement.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import time
from pathlib import Path


class SessionExpired(ValueError):
    pass


class SessionCorrupt(ValueError):
    """Unusable task checkpoint, distinct from an unavailable encryption key."""
    pass


def root() -> Path:
    return Path(os.environ.get("DPR_SESSION_HANDOFF_DIR", "/var/lib/dpr-worker/session-handoff"))


def atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.parent.chmod(0o700)
    temporary = path.with_name("." + path.name + "." + secrets.token_hex(8))
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        if os.name == "posix":
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def cipher():
    from cryptography.fernet import Fernet
    directory = root()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    path = directory / "key"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as handle:
            handle.write(Fernet.generate_key())
            handle.flush()
            os.fsync(handle.fileno())
    for _ in range(20):
        key = path.read_bytes()
        if len(key) == 44:
            return Fernet(key)
        time.sleep(0.01)
    raise ValueError("session handoff key unavailable")


def seal(task_id: str, value: dict) -> str:
    return cipher().encrypt(json.dumps({"task_id": task_id, "value": value},
                                      ensure_ascii=False).encode()).decode()


def unseal(task_id: str, envelope: str) -> dict:
    from cryptography.fernet import InvalidToken
    box = cipher()
    try:
        if time.time() - box.extract_timestamp(envelope.encode()) > 86400:
            raise SessionExpired("Session handoff expired")
        obj = json.loads(box.decrypt(envelope.encode(), ttl=86400))
    except (InvalidToken, UnicodeError, json.JSONDecodeError, AttributeError, TypeError) as exc:
        raise SessionCorrupt("session checkpoint unusable") from exc
    if not isinstance(obj, dict) or obj.get("task_id") != task_id or not isinstance(obj.get("value"), dict):
        raise SessionCorrupt("session handoff binding mismatch")
    return obj["value"]


def path_for(task_id: str, lane: str) -> Path:
    if not re.fullmatch(r"TASK-\d{8}-[A-F0-9]{12}", task_id):
        raise ValueError("invalid handoff task")
    if not re.fullmatch(r"payment|autorenew-[a-f0-9]{32}", lane):
        raise ValueError("invalid handoff lane")
    return root() / f"{task_id}.{lane}.json"


def save(task_id: str, lane: str, acct: dict, context: dict | None = None) -> None:
    atomic(path_for(task_id, lane), seal(task_id, {"lane": lane, "session": acct, "context": context or {}}).encode())


def load_checkpoint(task_id: str, lane: str) -> dict | None:
    path = path_for(task_id, lane)
    if not path.exists():
        return None
    try:
        value = unseal(task_id, path.read_text(encoding="utf-8"))
    except UnicodeError as exc:
        raise SessionCorrupt("session checkpoint encoding invalid") from exc
    except SessionExpired:
        path.unlink(missing_ok=True)
        return None
    if value.get("lane") != lane or not isinstance(value.get("session"), dict) or not isinstance(value.get("context"), dict):
        raise SessionCorrupt("session checkpoint binding mismatch")
    return value


def load(task_id: str, lane: str) -> dict | None:
    value = load_checkpoint(task_id, lane)
    return value["session"] if value else None


def clear(task_id: str, lane: str) -> None:
    path_for(task_id, lane).unlink(missing_ok=True)


def cleanup_expired() -> None:
    """Bound abandoned encrypted credentials; never delete the encryption key."""
    for path in root().glob("TASK-*.json"):
        if path.is_symlink() or not path.is_file():
            continue
        if re.fullmatch(r"TASK-\d{8}-[A-F0-9]{12}\.(payment|autorenew-[a-f0-9]{32})\.json", path.name):
            try:
                if time.time() - path.stat().st_mtime > 86400:
                    path.unlink(missing_ok=True)
            except FileNotFoundError:
                pass
