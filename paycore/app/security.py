"""凭据加密、口令哈希与控制台会话票据。

密钥落在 `<data_dir>/secret.key`（0600）。加密用于卡资料、账号 session、
供应商密码这类必须以明文回传给处理器的字段；不用于日志与展示。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

PBKDF2_ROUNDS = 240_000
SESSION_TTL = 12 * 3600


class Cipher:
    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.key_path = self.data_dir / "secret.key"
        self._fernet = Fernet(self._load_key())

    def _load_key(self) -> bytes:
        if self.key_path.exists():
            raw = self.key_path.read_bytes().strip()
            if raw:
                return raw
        key = Fernet.generate_key()
        self.key_path.write_bytes(key)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key

    def seal(self, text: str) -> str:
        if text is None:
            return ""
        return self._fernet.encrypt(str(text).encode("utf-8")).decode("ascii")

    def open(self, token: str) -> str:
        if not token:
            return ""
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError):
            return ""

    def seal_json(self, value) -> str:
        return self.seal(json.dumps(value, ensure_ascii=False))

    def open_json(self, token: str, default=None):
        raw = self.open(token)
        if not raw:
            return default if default is not None else {}
        try:
            return json.loads(raw)
        except ValueError:
            return default if default is not None else {}


# ------------------------------------------------------------------ 口令哈希
def hash_password(password: str, *, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ROUNDS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt_b64, digest_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(rounds))
        return hmac.compare_digest(got, expected)
    except (ValueError, TypeError):
        return False


# ------------------------------------------------------------------ 会话票据
def issue_ticket(secret: str, subject: str = "admin", *, ttl: int = SESSION_TTL) -> str:
    payload = {"sub": subject, "exp": int(time.time()) + ttl,
               "nonce": secrets.token_hex(8)}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")
    sig = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_ticket(secret: str, ticket: str) -> dict | None:
    if not ticket or "." not in ticket:
        return None
    body, _, sig = ticket.rpartition(".")
    expected = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        padded = body + "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, TypeError):
        return None
    if int(payload.get("exp") or 0) < time.time():
        return None
    return payload


# ------------------------------------------------------------------ 卡脱敏
def mask_card(number: str) -> str:
    digits = "".join(ch for ch in (number or "") if ch.isdigit())
    if len(digits) < 4:
        return "****"
    return f"{digits[:6]}{'*' * max(0, len(digits) - 10)}{digits[-4:]}"
