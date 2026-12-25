"""SQLite 存储层：任务、出口、账号、卡、设置、事件。

单文件库，WAL 模式；每个线程各自持有连接（FastAPI 线程池与调度线程会并发访问）。
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS tasks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id       TEXT NOT NULL UNIQUE,
    queue         TEXT NOT NULL DEFAULT 'payment',
    domain        TEXT NOT NULL DEFAULT '',
    plan_type     TEXT NOT NULL DEFAULT '',
    payload_enc   TEXT NOT NULL DEFAULT '',
    summary       TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'queued',
    error_code    TEXT NOT NULL DEFAULT '',
    outcome_step  TEXT NOT NULL DEFAULT '',
    outcome_detail TEXT NOT NULL DEFAULT '',
    result_enc    TEXT NOT NULL DEFAULT '',
    exit_code     INTEGER,
    proxy_id      INTEGER,
    proxy_label   TEXT NOT NULL DEFAULT '',
    proxy_masked  TEXT NOT NULL DEFAULT '',
    proxy_exit_ip TEXT NOT NULL DEFAULT '',
    card_id       INTEGER,
    card_order_no  TEXT NOT NULL DEFAULT '',
    card_masked   TEXT NOT NULL DEFAULT '',
    log_path      TEXT NOT NULL DEFAULT '',
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL,
    started_at    REAL,
    finished_at   REAL
);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created_at DESC);

CREATE TABLE IF NOT EXISTS proxies (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    label         TEXT NOT NULL DEFAULT '',
    kind          TEXT NOT NULL DEFAULT 'userpass',
    country       TEXT NOT NULL DEFAULT '',
    state         TEXT NOT NULL DEFAULT '',
    city          TEXT NOT NULL DEFAULT '',
    sid           TEXT NOT NULL DEFAULT '',
    sticky_minutes INTEGER NOT NULL DEFAULT 0,
    rotate        INTEGER NOT NULL DEFAULT 0,
    url_enc       TEXT NOT NULL DEFAULT '',
    host          TEXT NOT NULL DEFAULT '',
    port          INTEGER NOT NULL DEFAULT 0,
    username      TEXT NOT NULL DEFAULT '',
    password_enc  TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'unknown',
    exit_ip       TEXT NOT NULL DEFAULT '',
    exit_country  TEXT NOT NULL DEFAULT '',
    exit_org      TEXT NOT NULL DEFAULT '',
    latency_ms    INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    checked_at    REAL,
    created_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL DEFAULT '',
    email         TEXT NOT NULL DEFAULT '',
    plan_type     TEXT NOT NULL DEFAULT '',
    session_enc   TEXT NOT NULL DEFAULT '',
    note          TEXT NOT NULL DEFAULT '',
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS cards (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    label         TEXT NOT NULL DEFAULT '',
    number_enc    TEXT NOT NULL DEFAULT '',
    masked        TEXT NOT NULL DEFAULT '',
    exp_month     INTEGER NOT NULL DEFAULT 0,
    exp_year      INTEGER NOT NULL DEFAULT 0,
    cvv_enc       TEXT NOT NULL DEFAULT '',
    holder        TEXT NOT NULL DEFAULT '',
    note          TEXT NOT NULL DEFAULT '',
    created_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL DEFAULT '',
    level      TEXT NOT NULL DEFAULT 'info',
    message    TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id, id);

-- 卡台异步回调留档（开卡通知 status=CARD，授权通知 AUTH/AUTH_FAIL/AUTH_REVERSE）。
-- 回调只给卡号与金额，不给 CVV/有效期，所以这里不写 cards 表；卡号加密存、掩码展示。
CREATE TABLE IF NOT EXISTS card_notify (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    status      TEXT NOT NULL DEFAULT '',
    order_no    TEXT NOT NULL DEFAULT '',
    trade_no    TEXT NOT NULL DEFAULT '',
    card_masked TEXT NOT NULL DEFAULT '',
    card_enc    TEXT NOT NULL DEFAULT '',
    amount      TEXT NOT NULL DEFAULT '',
    currency    TEXT NOT NULL DEFAULT '',
    sign        TEXT NOT NULL DEFAULT '',
    sign_ok     INTEGER NOT NULL DEFAULT -1,
    source_ip   TEXT NOT NULL DEFAULT '',
    payload_enc TEXT NOT NULL DEFAULT '',
    created_at  REAL NOT NULL,
    UNIQUE(status, order_no, trade_no)
);
CREATE INDEX IF NOT EXISTS idx_card_notify_order ON card_notify(order_no);

-- 账号与静态出口的绑定：注册时用了哪个 socks5 就记在这里，
-- 后续支付任务可据此沿用同一 IP，避免账号换出口触发风控。
CREATE TABLE IF NOT EXISTS account_ip (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id   INTEGER NOT NULL DEFAULT 0,
    email        TEXT NOT NULL DEFAULT '',
    task_id      TEXT NOT NULL DEFAULT '',
    scheme       TEXT NOT NULL DEFAULT '',
    host         TEXT NOT NULL DEFAULT '',
    port         INTEGER NOT NULL DEFAULT 0,
    username     TEXT NOT NULL DEFAULT '',
    password_enc TEXT NOT NULL DEFAULT '',
    proxy_enc    TEXT NOT NULL DEFAULT '',
    created_at   REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_account_ip_email ON account_ip(email);
CREATE INDEX IF NOT EXISTS idx_account_ip_host ON account_ip(host, port);
"""

TASK_FIELDS = (
    "task_id", "queue", "domain", "plan_type", "payload_enc", "summary", "status",
    "error_code", "outcome_step", "outcome_detail", "result_enc", "exit_code",
    "proxy_id", "proxy_label", "proxy_masked", "proxy_exit_ip",
    "card_id", "card_order_no", "card_masked",
    "log_path", "duration_ms",
    "created_at", "started_at", "finished_at",
)

# 旧库补列（SQLite 无 IF NOT EXISTS ADD COLUMN，先探测再 ALTER）
TASK_MIGRATIONS = {
    "proxy_id": "INTEGER",
    "proxy_exit_ip": "TEXT NOT NULL DEFAULT ''",
    "card_id": "INTEGER",
    "card_order_no": "TEXT NOT NULL DEFAULT ''",
    "card_masked": "TEXT NOT NULL DEFAULT ''",
}

PROXY_FIELDS = (
    "label", "kind", "country", "state", "city", "sid", "sticky_minutes", "rotate",
    "url_enc", "host", "port", "username", "password_enc", "status", "exit_ip",
    "exit_country", "exit_org", "latency_ms", "last_error", "checked_at", "created_at",
)


class Store:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        with self.connect() as conn:
            conn.executescript(SCHEMA)
            self._migrate(conn)
            conn.commit()

    @staticmethod
    def _migrate(conn: sqlite3.Connection) -> None:
        existing = {row[1] for row in conn.execute("PRAGMA table_info(tasks)")}
        for column, ddl in TASK_MIGRATIONS.items():
            if column not in existing:
                conn.execute(f"ALTER TABLE tasks ADD COLUMN {column} {ddl}")

    # ------------------------------------------------------------------ 连接
    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    @property
    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self.connect()
            self._local.conn = conn
        return conn

    # ------------------------------------------------------------------ 设置
    def get_setting(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, "" if value is None else str(value)),
        )

    def all_settings(self) -> dict[str, str]:
        rows = self.conn.execute("SELECT key, value FROM settings").fetchall()
        return {row["key"]: row["value"] for row in rows}

    def set_seed_settings(self, values: dict[str, str]) -> None:
        """只在键不存在时写入，避免覆盖用户已改的值。"""
        existing = set(self.all_settings())
        for key, value in values.items():
            if key not in existing:
                self.set_setting(key, value)

    # ------------------------------------------------------------------ 任务
    def create_task(self, **fields: Any) -> int:
        fields.setdefault("created_at", time.time())
        columns = [k for k in fields if k in TASK_FIELDS]
        sql = "INSERT INTO tasks({}) VALUES({})".format(
            ",".join(columns), ",".join("?" * len(columns)))
        cur = self.conn.execute(sql, [fields[k] for k in columns])
        return int(cur.lastrowid)

    def update_task(self, task_id: str, **fields: Any) -> None:
        columns = [k for k in fields if k in TASK_FIELDS]
        if not columns:
            return
        sql = "UPDATE tasks SET {} WHERE task_id=?".format(
            ",".join(f"{c}=?" for c in columns))
        self.conn.execute(sql, [fields[c] for c in columns] + [task_id])

    def get_task(self, task_id: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        return dict(row) if row else None

    def list_tasks(self, *, status: str = "", queue: str = "", limit: int = 100,
                   offset: int = 0, search: str = "") -> list[dict]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status=?")
            params.append(status)
        if queue:
            clauses.append("queue=?")
            params.append(queue)
        if search:
            clauses.append("(task_id LIKE ? OR summary LIKE ? OR plan_type LIKE ?)")
            params += [f"%{search}%"] * 3
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM tasks {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            params + [limit, offset],
        ).fetchall()
        return [dict(r) for r in rows]

    def count_tasks(self, *, status: str = "") -> int:
        if status:
            row = self.conn.execute("SELECT COUNT(*) c FROM tasks WHERE status=?", (status,)).fetchone()
        else:
            row = self.conn.execute("SELECT COUNT(*) c FROM tasks").fetchone()
        return int(row["c"])

    def task_stats(self) -> dict[str, int]:
        rows = self.conn.execute("SELECT status, COUNT(*) c FROM tasks GROUP BY status").fetchall()
        stats = {r["status"]: int(r["c"]) for r in rows}
        stats["total"] = sum(stats.values())
        return stats

    def pending_tasks(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM tasks WHERE status IN ('queued','running') ORDER BY created_at ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ 出口
    def add_proxy(self, **fields: Any) -> int:
        fields.setdefault("created_at", time.time())
        columns = [k for k in fields if k in PROXY_FIELDS]
        sql = "INSERT INTO proxies({}) VALUES({})".format(
            ",".join(columns), ",".join("?" * len(columns)))
        cur = self.conn.execute(sql, [fields[k] for k in columns])
        return int(cur.lastrowid)

    def update_proxy(self, proxy_id: int, **fields: Any) -> None:
        columns = [k for k in fields if k in PROXY_FIELDS]
        if not columns:
            return
        sql = "UPDATE proxies SET {} WHERE id=?".format(",".join(f"{c}=?" for c in columns))
        self.conn.execute(sql, [fields[c] for c in columns] + [int(proxy_id)])

    def get_proxy(self, proxy_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM proxies WHERE id=?", (int(proxy_id),)).fetchone()
        return dict(row) if row else None

    def list_proxies(self, *, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM proxies ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def healthy_proxies(self, *, limit: int = 5) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM proxies WHERE status='healthy' ORDER BY latency_ms ASC, id DESC LIMIT ?",
            (limit,)).fetchall()
        return [dict(r) for r in rows]

    def usable_proxies(self, *, limit: int = 40) -> list[dict]:
        """可用出口：healthy 优先，随后是尚未测活/状态未知的（供应商抖动时仍能用）。"""
        rows = self.conn.execute(
            "SELECT * FROM proxies WHERE status IN ('healthy','unknown') "
            "ORDER BY CASE status WHEN 'healthy' THEN 0 ELSE 1 END, "
            "latency_ms ASC, id DESC LIMIT ?",
            (limit,)).fetchall()
        return [dict(r) for r in rows]

    def delete_proxy(self, proxy_id: int) -> None:
        self.conn.execute("DELETE FROM proxies WHERE id=?", (int(proxy_id),))

    # ------------------------------------------------------------------ 账号
    def add_account(self, **fields: Any) -> int:
        now = time.time()
        fields.setdefault("created_at", now)
        fields.setdefault("updated_at", now)
        columns = ("name", "email", "plan_type", "session_enc", "note", "created_at", "updated_at")
        cols = [c for c in columns if c in fields]
        cur = self.conn.execute(
            f"INSERT INTO accounts({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
            [fields[c] for c in cols])
        return int(cur.lastrowid)

    def update_account(self, account_id: int, **fields: Any) -> None:
        fields["updated_at"] = time.time()
        columns = ("name", "email", "plan_type", "session_enc", "note", "updated_at")
        cols = [c for c in columns if c in fields]
        sql = "UPDATE accounts SET {} WHERE id=?".format(",".join(f"{c}=?" for c in cols))
        self.conn.execute(sql, [fields[c] for c in cols] + [int(account_id)])

    def list_accounts(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM accounts ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def get_account(self, account_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM accounts WHERE id=?", (int(account_id),)).fetchone()
        return dict(row) if row else None

    def delete_account(self, account_id: int) -> None:
        self.conn.execute("DELETE FROM accounts WHERE id=?", (int(account_id),))

    # ------------------------------------------------------------------ 卡
    def add_card(self, **fields: Any) -> int:
        fields.setdefault("created_at", time.time())
        columns = ("label", "number_enc", "masked", "exp_month", "exp_year",
                   "cvv_enc", "holder", "note", "created_at")
        cols = [c for c in columns if c in fields]
        cur = self.conn.execute(
            f"INSERT INTO cards({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
            [fields[c] for c in cols])
        return int(cur.lastrowid)

    def list_cards(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM cards ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def get_card(self, card_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM cards WHERE id=?", (int(card_id),)).fetchone()
        return dict(row) if row else None

    def delete_card(self, card_id: int) -> None:
        self.conn.execute("DELETE FROM cards WHERE id=?", (int(card_id),))

    # ------------------------------------------------------------------ 卡台回调
    def add_card_notify(self, **fields: Any) -> int:
        """幂等写入：同一 (status, order_no, trade_no) 重复推送只留首条，返回 0 表示已存在。"""
        fields.setdefault("created_at", time.time())
        columns = ("status", "order_no", "trade_no", "card_masked", "card_enc",
                   "amount", "currency", "sign", "sign_ok", "source_ip",
                   "payload_enc", "created_at")
        cols = [c for c in columns if c in fields]
        cur = self.conn.execute(
            f"INSERT OR IGNORE INTO card_notify({','.join(cols)}) "
            f"VALUES({','.join('?' * len(cols))})",
            [fields[c] for c in cols])
        return int(cur.lastrowid) if cur.rowcount else 0

    def list_card_notify(self, *, limit: int = 100, order_no: str = "") -> list[dict]:
        if order_no:
            rows = self.conn.execute(
                "SELECT * FROM card_notify WHERE order_no=? ORDER BY id DESC LIMIT ?",
                (order_no, int(limit))).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM card_notify ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ 账号出口绑定
    def bind_account_ip(self, **fields: Any) -> int:
        """记录账号用的静态出口；同一 email 只保留一条（重复注册时覆盖）。"""
        fields.setdefault("created_at", time.time())
        columns = ("account_id", "email", "task_id", "scheme", "host", "port",
                   "username", "password_enc", "proxy_enc", "created_at")
        cols = [c for c in columns if c in fields]
        cur = self.conn.execute(
            f"INSERT OR REPLACE INTO account_ip({','.join(cols)}) "
            f"VALUES({','.join('?' * len(cols))})",
            [fields[c] for c in cols])
        return int(cur.lastrowid or 0)

    def get_account_ip(self, email: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM account_ip WHERE email=? COLLATE NOCASE", (str(email or ""),)).fetchone()
        return dict(row) if row else None

    def list_account_ip(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM account_ip ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(r) for r in rows]

    def count_bindings_by_host(self) -> dict[str, int]:
        """host:port → 已绑定账号数，供静态池按最空闲分配。"""
        rows = self.conn.execute(
            "SELECT host || ':' || port AS k, COUNT(*) AS n FROM account_ip GROUP BY k").fetchall()
        return {str(r["k"]): int(r["n"]) for r in rows}

    # ------------------------------------------------------------------ 事件
    def log_event(self, task_id: str, message: str, level: str = "info") -> None:
        self.conn.execute(
            "INSERT INTO events(task_id, level, message, created_at) VALUES(?,?,?,?)",
            (task_id or "", level, message[:2000], time.time()),
        )

    def list_events(self, task_id: str = "", limit: int = 200) -> list[dict]:
        if task_id:
            rows = self.conn.execute(
                "SELECT * FROM events WHERE task_id=? ORDER BY id DESC LIMIT ?",
                (task_id, limit)).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def recent_activity(self, limit: int = 12) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def dumps(value: Iterable | dict) -> str:
    return json.dumps(value, ensure_ascii=False)
