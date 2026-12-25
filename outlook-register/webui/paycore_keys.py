"""API Key 管理与额度查询。

充值拿到 sk- 后落库到当前工作区库的 api_keys 表；额度查询通过子进程调用
paycore 的 venv 执行 tools/quota_cli.py（复用它现成的登录能力），
避免跨 venv 导入 playwright 依赖。
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
import time
from typing import Any, Optional

QUOTA_CLI = "/opt/outlook-register/tools/quota_cli.py"
PAYCORE_PY = "/opt/paycore/venv/bin/python"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT NOT NULL,
    api_key         TEXT NOT NULL,
    key_name        TEXT DEFAULT '',
    project_id      TEXT DEFAULT '',
    org_id          TEXT DEFAULT '',
    amount_usd      REAL DEFAULT 0,
    invoice         TEXT DEFAULT '',
    card_order_no   TEXT DEFAULT '',
    created_at      REAL DEFAULT 0,
    last_check_at   REAL DEFAULT 0,
    credit_granted  REAL,
    credit_used     REAL,
    credit_available REAL,
    plan_id         TEXT DEFAULT '',
    plan_title      TEXT DEFAULT '',
    hard_limit_usd  REAL,
    wallet_balance  REAL,
    status          TEXT DEFAULT 'active',
    note            TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_api_keys_email ON api_keys(email);
CREATE INDEX IF NOT EXISTS idx_api_keys_created ON api_keys(created_at);
"""


def _conn() -> sqlite3.Connection:
    from . import db as _db  # 延迟导入，避免循环

    con = sqlite3.connect(str(_db.active_database_path()), timeout=30)
    con.row_factory = sqlite3.Row
    return con


def ensure_table() -> None:
    con = _conn()
    try:
        con.executescript(_SCHEMA)
        con.commit()
    finally:
        con.close()


def mask(key: str) -> str:
    key = str(key or "")
    if len(key) <= 16:
        return key[:4] + "…" if key else ""
    return f"{key[:10]}…{key[-6:]}"


def save_key(*, email: str, api_key: str, key_name: str = "paycore-auto",
             project_id: str = "", org_id: str = "", amount_usd: float = 0,
             invoice: str = "", card_order_no: str = "") -> int:
    """落库一条 key。同 key 已存在则返回既有 id。"""
    ensure_table()
    con = _conn()
    try:
        row = con.execute("select id from api_keys where api_key = ?", (api_key,)).fetchone()
        if row:
            return int(row["id"])
        cur = con.execute(
            "insert into api_keys(email, api_key, key_name, project_id, org_id, "
            "amount_usd, invoice, card_order_no, created_at) values (?,?,?,?,?,?,?,?,?)",
            (email.lower(), api_key, key_name, project_id, org_id,
             float(amount_usd or 0), invoice, card_order_no, time.time()))
        con.commit()
        return int(cur.lastrowid)
    finally:
        con.close()


def list_keys(limit: int = 200) -> list[dict]:
    ensure_table()
    con = _conn()
    try:
        rows = con.execute(
            "select * from api_keys order by created_at desc limit ?", (int(limit),)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["api_key_masked"] = mask(d.get("api_key"))
            d.pop("api_key", None)
            out.append(d)
        return out
    finally:
        con.close()


def get_key_row(key_id: int, *, reveal: bool = False) -> Optional[dict]:
    ensure_table()
    con = _conn()
    try:
        r = con.execute("select * from api_keys where id = ?", (int(key_id),)).fetchone()
        if not r:
            return None
        d = dict(r)
        if not reveal:
            d["api_key_masked"] = mask(d.get("api_key"))
            d.pop("api_key", None)
        return d
    finally:
        con.close()


def delete_key(key_id: int) -> bool:
    ensure_table()
    con = _conn()
    try:
        cur = con.execute("delete from api_keys where id = ?", (int(key_id),))
        con.commit()
        return cur.rowcount > 0
    finally:
        con.close()


def refresh_quota(key_id: int, *, password: str, totp_secret: str,
                  proxy: str = "", timeout: int = 300) -> dict[str, Any]:
    """重新登录该账号，拉取额度并写回缓存字段。"""
    row = get_key_row(key_id, reveal=True)
    if not row:
        return {"ok": False, "error": "key 不存在"}

    job = json.dumps({
        "email": row["email"],
        "password": password,
        "totp_secret": totp_secret,
        "proxy": proxy,
    }, ensure_ascii=False)

    try:
        proc = subprocess.run(
            [PAYCORE_PY, QUOTA_CLI], input=job, capture_output=True,
            text=True, timeout=timeout, cwd="/opt/outlook-register",
            env={"DISPLAY": ":99", "PATH": "/usr/local/bin:/usr/bin:/bin",
                 "PYTHONIOENCODING": "utf-8"})
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"查询超时（{timeout}s）"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    lines = (proc.stdout or "").strip().splitlines()
    if not lines:
        return {"ok": False, "error": "无输出", "stderr": (proc.stderr or "")[-400:]}
    try:
        data = json.loads(lines[-1])
    except ValueError:
        return {"ok": False, "error": "结果非 JSON", "raw": lines[-1][:300]}

    if not data.get("ok"):
        return data

    ensure_table()
    con = _conn()
    try:
        con.execute(
            "update api_keys set last_check_at=?, credit_granted=?, credit_used=?, "
            "credit_available=?, plan_id=?, plan_title=?, hard_limit_usd=?, "
            "wallet_balance=?, project_id=coalesce(nullif(?,''), project_id), "
            "org_id=coalesce(nullif(?,''), org_id) where id=?",
            (time.time(), data.get("credit_granted"), data.get("credit_used"),
             data.get("credit_available"), data.get("plan_id") or "",
             data.get("plan_title") or "", data.get("hard_limit_usd"),
             data.get("wallet_balance"), data.get("project_id") or "",
             data.get("org") or "", int(key_id)))
        con.commit()
    finally:
        con.close()

    data["key_id"] = int(key_id)
    return data
