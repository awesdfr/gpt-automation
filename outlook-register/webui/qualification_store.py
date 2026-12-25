"""Durable storage for payment qualification jobs."""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any

from . import db


def _connect() -> sqlite3.Connection:
    con = sqlite3.connect(str(db.DB_PATH), timeout=30)
    con.row_factory = sqlite3.Row
    return con


def init() -> None:
    with _connect() as con:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS qualification_tasks (
                job_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                total INTEGER NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                finished_at REAL,
                payload_json TEXT NOT NULL DEFAULT '{}',
                results_json TEXT NOT NULL DEFAULT '[]'
            );
            CREATE INDEX IF NOT EXISTS idx_qualification_tasks_created
                ON qualification_tasks(created_at DESC);
            """
        )


def save(job: dict[str, Any]) -> None:
    # The public API redacts the template; retaining it here lets a proxyhub task
    # resume or retry after a WebUI restart without exposing credentials.
    payload = {key: value for key, value in job.items() if key == "items" or key in {"regions", "retries", "workers", "proxy_mode", "proxy_template", "session_minutes"}}
    with _connect() as con:
        con.execute(
            """INSERT INTO qualification_tasks
               (job_id,status,total,completed,created_at,finished_at,payload_json,results_json)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(job_id) DO UPDATE SET
                 status=excluded.status, completed=excluded.completed,
                 finished_at=excluded.finished_at, payload_json=excluded.payload_json,
                 results_json=excluded.results_json""",
            (
                job["job_id"], job.get("status", "running"), int(job.get("total", 0)),
                int(job.get("completed", 0)), float(job.get("created_at", time.time())),
                job.get("finished_at"), json.dumps(payload, ensure_ascii=False),
                json.dumps(job.get("results") or [], ensure_ascii=False),
            ),
        )


def get(job_id: str) -> dict[str, Any] | None:
    with _connect() as con:
        row = con.execute("SELECT * FROM qualification_tasks WHERE job_id=?", (job_id,)).fetchone()
    if not row:
        return None
    payload = json.loads(row["payload_json"] or "{}")
    return {
        "job_id": row["job_id"], "status": row["status"], "total": row["total"],
        "completed": row["completed"], "created_at": row["created_at"],
        "finished_at": row["finished_at"], "results": json.loads(row["results_json"] or "[]"),
        **payload,
    }


def list_tasks(limit: int = 20, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    with _connect() as con:
        total = int(con.execute("SELECT COUNT(*) FROM qualification_tasks").fetchone()[0])
        rows = con.execute(
            "SELECT job_id,status,total,completed,created_at,finished_at FROM qualification_tasks "
            "ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)
        ).fetchall()
    return [dict(row) for row in rows], total


def delete(job_id: str) -> bool:
    with _connect() as con:
        cur = con.execute("DELETE FROM qualification_tasks WHERE job_id=?", (job_id,))
        return cur.rowcount > 0


init()
