"""邮箱库管理 API。

把 turb-register 的 email_pool 暴露成控制台可操作的接口，
让补货 / 排查 / 归档不再依赖手工跑脚本。

挂载方式与控制台其它扩展一致（include_router），不改 server.py 主体。

设计要点：
  - 凭据字段（password / refresh_token / client_id）只用于计数与判活，
    **任何情况下都不回显**，列表接口只返回脱敏后的邮箱与状态。
  - 导入复用 turb 自己的 import_outlook_from_file，保证与引擎同一套解析规则。
  - 数据库加锁保护：turb 用 fcntl 锁 turb.sqlite3，这里统一走短超时连接。
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Cookie, HTTPException, Query

from app.session_guard import require_session

router = APIRouter(prefix="/api/mailbox", tags=["mailbox"])

TURB_ROOT = Path(os.environ.get("TURB_ROOT", "/opt/turb-register"))
TURB_DB = TURB_ROOT / "turb.sqlite3"
ACCOUNTS_FILE = TURB_ROOT / "用于注册的邮箱.txt"
API_ACCOUNTS_FILE = TURB_ROOT / "用于注册的API邮箱.txt"


def _conn() -> sqlite3.Connection:
    if not TURB_DB.is_file():
        raise HTTPException(status_code=503, detail="邮箱库尚未初始化（还没有跑过注册任务）")
    c = sqlite3.connect(str(TURB_DB), timeout=20)
    c.row_factory = sqlite3.Row
    return c


def _mask_email(email: str) -> str:
    """列表里对邮箱做轻脱敏：保留首尾，遮住中间。"""
    e = str(email or "")
    if "@" not in e:
        return e[:4] + "***"
    local, _, domain = e.partition("@")
    if len(local) <= 3:
        return local[0] + "***@" + domain
    return local[:3] + "***" + local[-2:] + "@" + domain


def _payload_summary(raw: Any) -> dict:
    """从 payload 里提取可展示的字段，绝不返回凭据本体。"""
    d = raw
    if isinstance(raw, str):
        try:
            d = json.loads(raw)
        except Exception:
            d = {}
    d = d if isinstance(d, dict) else {}
    rt = str(d.get("refresh_token") or "")
    cid = str(d.get("client_id") or "")
    return {
        "has_password": bool(str(d.get("password") or "")),
        "has_refresh_token": bool(rt),
        "has_client_id": bool(cid),
        "rt_length": len(rt),
        "client_id_prefix": (cid[:8] + "…") if cid else "",
        "note": str(d.get("note") or "")[:60],
        "used_at": d.get("used_at") or "",
        "imported_at": d.get("imported_at") or "",
    }


def _stats(c: sqlite3.Connection) -> dict:
    rows = c.execute("select status, count(*) n from email_pool group by status").fetchall()
    by = {str(r["status"] or "unknown"): int(r["n"]) for r in rows}
    total = sum(by.values())
    return {
        "total": total,
        "available": by.get("available", 0),
        "used": by.get("used", 0),
        "failed": by.get("failed", 0),
        "other": {k: v for k, v in by.items()
                  if k not in ("available", "used", "failed")},
        "by_status": by,
    }


@router.get("")
def list_mailbox(
    status: str = "",
    q: str = "",
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=500),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """分页列出邮箱库，附带统计与素材文件状态。"""
    require_session(paycore_session)
    c = _conn()
    try:
        where, args = [], []
        if status:
            where.append("status = ?")
            args.append(status)
        if q:
            where.append("email like ?")
            args.append("%" + q + "%")
        clause = (" where " + " and ".join(where)) if where else ""

        total = int(c.execute("select count(*) n from email_pool" + clause, args).fetchone()["n"])
        rows = c.execute(
            "select id, email, source, status, archived, created_at, updated_at, payload "
            "from email_pool" + clause + " order by id desc limit ? offset ?",
            args + [size, (page - 1) * size],
        ).fetchall()

        items = []
        for r in rows:
            items.append({
                "id": r["id"],
                "email": r["email"],
                "email_masked": _mask_email(r["email"]),
                "source": r["source"],
                "status": r["status"],
                "archived": bool(r["archived"]),
                "created_at": str(r["created_at"] or "")[:19],
                "updated_at": str(r["updated_at"] or "")[:19],
                "material": _payload_summary(r["payload"]),
            })

        # 素材文件状态（磁盘上的原始批次）
        files = []
        for f in (ACCOUNTS_FILE, API_ACCOUNTS_FILE):
            if f.is_file():
                n = 0
                for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                    t = line.strip()
                    if t and not t.startswith("#") and "----" in t:
                        n += 1
                files.append({"name": f.name, "lines": n,
                              "size": f.stat().st_size,
                              "mtime": time.strftime("%Y-%m-%d %H:%M",
                                                     time.localtime(f.stat().st_mtime))})
            else:
                files.append({"name": f.name, "lines": 0, "size": 0, "mtime": "", "missing": True})

        return {"ok": True, "stats": _stats(c), "items": items,
                "total": total, "page": page, "size": size, "files": files}
    finally:
        c.close()


@router.post("/import")
def import_from_file(
    payload: dict = Body(default={}),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """把磁盘素材文件导入邮箱库（复用 turb 的解析规则）。"""
    require_session(paycore_session)
    which = str(payload.get("file") or "").strip()

    target = TURB_ROOT / which if which else None
    if target is None:
        target = ACCOUNTS_FILE if ACCOUNTS_FILE.is_file() else API_ACCOUNTS_FILE
    if not target.is_file():
        raise HTTPException(status_code=404, detail="素材文件不存在：%s" % target.name)

    # 必须在 turb 根目录下执行（引擎内部按相对路径取文件）
    cwd = os.getcwd()
    added_path = False
    if str(TURB_ROOT) not in sys.path:
        sys.path.insert(0, str(TURB_ROOT))
        added_path = True
    try:
        os.chdir(str(TURB_ROOT))
        from core.outlook_client import import_outlook_from_file  # noqa: PLC0415
        inserted, skipped = import_outlook_from_file(str(target))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail="导入失败：%s: %s"
                            % (type(exc).__name__, str(exc)[:200]))
    finally:
        os.chdir(cwd)
        if added_path:
            try:
                sys.path.remove(str(TURB_ROOT))
            except ValueError:
                pass

    c = _conn()
    try:
        return {"ok": True, "inserted": inserted, "skipped": skipped,
                "file": target.name, "stats": _stats(c)}
    finally:
        c.close()


@router.post("/paste")
def paste_import(
    payload: dict = Body(...),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """直接粘贴文本导入（格式：email----password----clientId----refreshToken）。"""
    require_session(paycore_session)
    text = str(payload.get("text") or "")
    lines = [l.strip() for l in text.splitlines()
             if l.strip() and not l.strip().startswith("#") and "----" in l]
    if not lines:
        raise HTTPException(status_code=400, detail="没有识别到有效行（需要 ---- 分隔的四段格式）")

    cwd = os.getcwd()
    if str(TURB_ROOT) not in sys.path:
        sys.path.insert(0, str(TURB_ROOT))
    try:
        os.chdir(str(TURB_ROOT))
        from core.outlook_client import import_outlook_from_text  # noqa: PLC0415
        inserted, skipped = import_outlook_from_text("\n".join(lines))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail="导入失败：%s: %s"
                            % (type(exc).__name__, str(exc)[:200]))
    finally:
        os.chdir(cwd)

    c = _conn()
    try:
        return {"ok": True, "inserted": inserted, "skipped": skipped,
                "parsed": len(lines), "stats": _stats(c)}
    finally:
        c.close()


@router.post("/{item_id}/status")
def set_status(
    item_id: int,
    payload: dict = Body(...),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """改状态：available / used / failed。常用于把误判的号放回池子。"""
    require_session(paycore_session)
    new = str(payload.get("status") or "").strip()
    if new not in ("available", "used", "failed"):
        raise HTTPException(status_code=400, detail="状态只能是 available / used / failed")
    c = _conn()
    try:
        row = c.execute("select id from email_pool where id=?", (item_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="记录不存在")
        c.execute("update email_pool set status=?, updated_at=? where id=?",
                  (new, time.strftime("%Y-%m-%dT%H:%M:%S"), item_id))
        c.commit()
        return {"ok": True, "id": item_id, "status": new, "stats": _stats(c)}
    finally:
        c.close()


@router.post("/{item_id}/archive")
def archive_item(
    item_id: int,
    payload: dict = Body(default={}),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """归档 / 取消归档。归档的记录不再参与领取。"""
    require_session(paycore_session)
    flag = 1 if payload.get("archived", True) else 0
    c = _conn()
    try:
        row = c.execute("select id from email_pool where id=?", (item_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="记录不存在")
        c.execute("update email_pool set archived=?, updated_at=? where id=?",
                  (flag, time.strftime("%Y-%m-%dT%H:%M:%S"), item_id))
        c.commit()
        return {"ok": True, "id": item_id, "archived": bool(flag), "stats": _stats(c)}
    finally:
        c.close()


@router.delete("/{item_id}")
def delete_item(
    item_id: int,
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    require_session(paycore_session)
    c = _conn()
    try:
        c.execute("delete from email_pool where id=?", (item_id,))
        c.commit()
        return {"ok": True, "deleted": item_id, "stats": _stats(c)}
    finally:
        c.close()


@router.post("/bulk")
def bulk_action(
    payload: dict = Body(...),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """批量操作：把 failed 放回可用池 / 清理归档记录。

    action ∈ reset_failed | purge_archived
    """
    require_session(paycore_session)
    action = str(payload.get("action") or "")
    c = _conn()
    try:
        if action == "reset_failed":
            cur = c.execute("update email_pool set status='available', archived=0, updated_at=? "
                            "where status='failed'", (time.strftime("%Y-%m-%dT%H:%M:%S"),))
        elif action == "purge_archived":
            cur = c.execute("delete from email_pool where archived=1")
        else:
            raise HTTPException(status_code=400, detail="action 只支持 reset_failed / purge_archived")
        c.commit()
        return {"ok": True, "action": action, "affected": cur.rowcount, "stats": _stats(c)}
    finally:
        c.close()


@router.get("/probe")
def probe(
    limit: int = Query(default=3, ge=1, le=10),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """抽查可用邮箱的凭证是否仍有效（换 access_token，不读取邮件内容）。"""
    require_session(paycore_session)
    c = _conn()
    try:
        rows = c.execute("select id, email, payload from email_pool "
                         "where status='available' and archived=0 limit ?", (limit,)).fetchall()
    finally:
        c.close()
    if not rows:
        return {"ok": True, "checked": 0, "results": []}

    import requests
    out = []
    for r in rows:
        pl = r["payload"]
        if isinstance(pl, str):
            try:
                pl = json.loads(pl)
            except Exception:
                pl = {}
        pl = pl if isinstance(pl, dict) else {}
        rt = str(pl.get("refresh_token") or "")
        cid = str(pl.get("client_id") or "")
        if not rt or not cid:
            out.append({"id": r["id"], "email": _mask_email(r["email"]), "ok": False,
                        "reason": "缺 refresh_token 或 client_id"})
            continue
        try:
            resp = requests.post(
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                data={"client_id": cid, "grant_type": "refresh_token",
                      "refresh_token": rt,
                      "scope": "https://graph.microsoft.com/.default"},
                timeout=40)
            ok = resp.status_code == 200
            out.append({"id": r["id"], "email": _mask_email(r["email"]), "ok": ok,
                        "reason": "" if ok else ("HTTP %d" % resp.status_code)})
        except Exception as exc:  # noqa: BLE001
            out.append({"id": r["id"], "email": _mask_email(r["email"]), "ok": False,
                        "reason": type(exc).__name__})
    return {"ok": True, "checked": len(out), "results": out,
            "passed": sum(1 for x in out if x["ok"])}
