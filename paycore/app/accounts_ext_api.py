"""账号 session 批量维护 API。

用途：对已有账号重新登录，刷新 accessToken 并补齐 sessionToken。
新注册的账号已自动带 sessionToken（注册链已修），此接口用于：
  - 历史遗留账号补 session
  - session 过期后重新获取
  - 顺带做存活检查（区分「已停用」与「网络抖动」）

实现要点：
  - 复用 turb 的 check_account_liveness（它内部走 reauth OTP 链）
  - 串行执行：并发重新登录会同时打 Microsoft Graph 取信，触发限流
  - 结果写回 turb.sqlite3 的 payload.extra_json.session_token
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import APIRouter, Body, Cookie, HTTPException, Query

from app.session_guard import require_session

router = APIRouter(prefix="/api/accounts", tags=["accounts-ext"])

TURB_ROOT = Path(os.environ.get("TURB_ROOT", "/opt/turb-register"))
TURB_DB = TURB_ROOT / "turb.sqlite3"

# 同一时间只允许一个批量任务在跑
_LOCK = threading.Lock()
# 并行 worker 会同时改 _JOB，所有读写都在这个锁里
_JOB_LOCK = threading.Lock()
_JOB: dict = {"running": False, "total": 0, "done": 0, "ok": 0, "failed": 0,
              "current": "", "started_at": 0.0, "results": [], "stop": False,
              "concurrency": 0}


def _conn() -> sqlite3.Connection:
    if not TURB_DB.is_file():
        raise HTTPException(status_code=503, detail="账号库不存在")
    c = sqlite3.connect(str(TURB_DB), timeout=20)
    c.row_factory = sqlite3.Row
    return c


def _decode_payload(raw) -> dict:
    p = raw
    if isinstance(p, str):
        try:
            p = json.loads(p)
        except Exception:
            p = {}
    return p if isinstance(p, dict) else {}


def _extra(p: dict) -> dict:
    ej = p.get("extra_json")
    if isinstance(ej, str):
        try:
            ej = json.loads(ej)
        except Exception:
            ej = {}
    return ej if isinstance(ej, dict) else {}


def _session_token_of(p: dict) -> str:
    return str(_extra(p).get("session_token") or p.get("session_token") or "")


def _console_index() -> dict:
    """邮箱 → 控制台库账号 id。

    控制台库（paycore.db）和注册引擎库（turb.sqlite3）是两套独立的表，id 之间
    没有任何对应关系。凡是需要跨库关联的地方，一律按邮箱对齐。
    """
    out: dict[str, int] = {}
    db = Path("/opt/paycore/data/paycore.db")
    if not db.is_file():
        return out
    try:
        c = sqlite3.connect(str(db), timeout=10)
        try:
            for row in c.execute("select id, email from accounts").fetchall():
                email = str(row[1] or "").strip().lower()
                if email:
                    out.setdefault(email, int(row[0]))
        finally:
            c.close()
    except Exception:  # noqa: BLE001
        return out
    return out


@router.get("/sessions")
def list_sessions(
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """列出所有账号的完整信息（凭据本体不外泄，只给长度与状态）。"""
    require_session(paycore_session)
    console_index = _console_index()
    c = _conn()
    try:
        rows = c.execute("select id, email, status, payload from accounts order by id desc").fetchall()
        items = []
        for r in rows:
            p = _decode_payload(r["payload"])
            ej = _extra(p)
            user = ej.get("user") if isinstance(ej.get("user"), dict) else {}
            account = ej.get("account") if isinstance(ej.get("account"), dict) else {}
            at = str(p.get("access_token") or "")
            st = _session_token_of(p)

            # 注册时间：payload.created_at 是 ISO 串；库里 created_at 也有一份
            created = str(p.get("created_at") or p.get("imported_at") or "")
            expires = str(ej.get("expires") or p.get("expires_at") or "")
            # 出口只保留 IP:端口，去掉可能的凭据
            proxy = str(p.get("proxy_used") or "")
            if "@" in proxy:
                proxy = proxy.rsplit("@", 1)[-1]

            items.append({
                "id": r["id"],
                "email": r["email"],
                "status": r["status"],
                # 账号身份
                "user_name": str(user.get("name") or p.get("user_name") or ""),
                "user_id": str(user.get("id") or p.get("user_id") or ""),
                "account_id": str(account.get("id") or ""),
                # 套餐：顶层 plan_type 是套餐检测写回的实时权威值，
                # extra_json.account.planType 只是注册那一刻的快照。
                "plan_type": str(p.get("plan_type") or account.get("planType") or ""),
                "plan_snapshot": str(p.get("plan_snapshot") or account.get("planType") or ""),
                "plan_state": str(p.get("plan_state") or ""),
                "plan_checked_at": str(p.get("plan_checked_at") or ""),
                "plan_error": str(p.get("plan_error") or ""),
                # 池维护写的独立状态，只作参考；"能不能用"以 plan_state 为准
                "pool_state": str(p.get("pool_state") or ""),
                "pool_detail": str(p.get("pool_detail") or ""),
                # 该账号在控制台库里的 id（没有则说明未入库），所有跨库操作都用它
                "console_id": console_index.get(str(r["email"] or "").strip().lower()),
                "mfa": bool(user.get("mfa")),
                "totp": bool(p.get("totp_secret")),
                # 凭证
                "has_at": bool(at),
                "at_len": len(at),
                "has_st": bool(st),
                "st_len": len(st),
                # 时间
                "created_at": created[:19].replace("T", " "),
                "expires": expires[:19].replace("T", " "),
                # 来源
                "email_source": str(p.get("email_source") or ""),
                "proxy_used": proxy,
                "device_id": str(ej.get("device_id") or ""),
                "codex_status": str(p.get("codex_status") or ""),
            })
        total = len(items)
        return {
            "ok": True,
            "total": total,
            "with_st": sum(1 for x in items if x["has_st"]),
            "without_st": sum(1 for x in items if not x["has_st"]),
            "items": items,
            "job": {k: v for k, v in _JOB.items() if k != "stop"},
        }
    finally:
        c.close()


def _store_session_token(account_id: int, session_token: str) -> None:
    """把 sessionToken 写回 payload.extra_json，保留其它字段。"""
    c = _conn()
    try:
        row = c.execute("select payload from accounts where id=?", (account_id,)).fetchone()
        if not row:
            return
        p = _decode_payload(row["payload"])
        ej = _extra(p)
        ej["session_token"] = session_token
        # extra_json 在库里是文本列，统一重新序列化
        p["extra_json"] = json.dumps(ej, ensure_ascii=False)
        c.execute("update accounts set payload=?, updated_at=? where id=?",
                  (json.dumps(p, ensure_ascii=False),
                   time.strftime("%Y-%m-%dT%H:%M:%S"), account_id))
        c.commit()
    finally:
        c.close()


def _worker(account_ids: list[int], concurrency: int = 3) -> None:
    """并行重新登录：拿 AT + ST，写回库。

    并行是安全的：每个账号走各自的 Outlook 邮箱取信，Microsoft Graph 的
    限流按邮箱维度计，互不影响。真正需要留意的是出口——若所有任务共用
    同一个出口 IP，并发越高越容易触发目标站的风控，因此并发数可调，
    默认 3 而不是把所有账号一次放出去。
    """
    cwd = os.getcwd()
    if str(TURB_ROOT) not in sys.path:
        sys.path.insert(0, str(TURB_ROOT))
    try:
        os.chdir(str(TURB_ROOT))
        from core.account_liveness import check_account_liveness  # noqa: PLC0415

        # 静态兜底池：只在 turb 的 pick_proxy() 完全取不到时用
        pool = []
        try:
            from config.proxy import PROXY_POOL  # noqa: PLC0415
            pool = [p for p in (PROXY_POOL or []) if p]
        except Exception:  # noqa: BLE001
            pool = []
        index = {"n": 0}

        # 出口分配：走 turb 的 pick_proxy()，它每次实时提取全新端点并用完即弃。
        # 不要直接读 PROXY_POOL —— 那是静态兜底池，里面的端点会失效，
        # 之前批量取 session 报 ProxyError(56) 就是因为这里读了静态池。
        def pick_proxy():
            try:
                from config.proxy import pick_proxy as _turb_pick  # noqa: PLC0415
                p = _turb_pick()
                if p:
                    return p
            except Exception:  # noqa: BLE001
                pass
            with _JOB_LOCK:
                if pool:
                    p = pool[index["n"] % len(pool)]
                    index["n"] += 1
                    return p
            return None

        def one(aid: int) -> None:
            with _JOB_LOCK:
                if _JOB.get("stop"):
                    _JOB["results"].append({"id": aid, "status": "stopped", "detail": "已手动停止",
                                            "st_len": 0})
                    _JOB["failed"] += 1
                    _JOB["done"] += 1
                    return

            c = _conn()
            try:
                row = c.execute("select email from accounts where id=?", (aid,)).fetchone()
            finally:
                c.close()
            if not row:
                with _JOB_LOCK:
                    _JOB["results"].append({"id": aid, "status": "missing", "detail": "记录不存在",
                                            "st_len": 0})
                    _JOB["failed"] += 1
                    _JOB["done"] += 1
                return

            email = row["email"]
            with _JOB_LOCK:
                _JOB["current"] = email
            t0 = time.time()
            try:
                res = check_account_liveness(email, proxy=pick_proxy(),
                                             email_source="outlook", clear_log=True)
                status = str(res.get("status") or "")
                err = str(res.get("error") or "")
                sess = res.get("session")
                st = ""
                if isinstance(sess, dict):
                    st = str(sess.get("session_token") or sess.get("sessionToken") or "")
                if st:
                    _store_session_token(aid, st)
                entry = {
                    "id": aid, "email": email, "status": status or "unknown",
                    "st_len": len(st), "elapsed": round(time.time() - t0, 1),
                    "detail": err[:140],
                }
            except Exception as exc:  # noqa: BLE001
                status = "exception"
                entry = {
                    "id": aid, "email": email, "status": "exception",
                    "st_len": 0, "elapsed": round(time.time() - t0, 1),
                    "detail": "%s: %s" % (type(exc).__name__, str(exc)[:120]),
                }

            with _JOB_LOCK:
                _JOB["results"].append(entry)
                # 只有「拿到 ST」或「确认活着」才算成功；账号已停用算失败
                if entry["st_len"] or entry["status"] == "live":
                    _JOB["ok"] += 1
                else:
                    _JOB["failed"] += 1
                _JOB["done"] += 1

        workers = max(1, min(int(concurrency or 3), 12, len(account_ids) or 1))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="batch-session") as ex:
            list(ex.map(one, account_ids))
    finally:
        os.chdir(cwd)
        _JOB["running"] = False
        _JOB["current"] = ""


@router.get("/{account_id}/session")
def get_full_session(
    account_id: int,
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """取单个账号的完整字段（含凭据），供详情面板展示与复制。

    这是唯一会返回凭据本体的接口——控制台登录已按运维要求关闭，
    调用方即操作者本人。
    """
    require_session(paycore_session)
    c = _conn()
    try:
        row = c.execute("select id, email, status, payload from accounts where id=?",
                        (account_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="账号不存在")
        p = _decode_payload(row["payload"])
        ej = _extra(p)
        at = str(p.get("access_token") or "")
        st = _session_token_of(p)
        user = ej.get("user") if isinstance(ej.get("user"), dict) else {}
        account = ej.get("account") if isinstance(ej.get("account"), dict) else {}
        proxy = str(p.get("proxy_used") or "")
        if "@" in proxy:
            proxy = proxy.rsplit("@", 1)[-1]

        # 兑换站需要的 session JSON 形态（与用户粘贴的格式一致）
        session_json = json.dumps({
            "accessToken": at,
            "sessionToken": st,
            "user": user,
            "account": account,
            "expires": ej.get("expires") or p.get("expires_at"),
        }, ensure_ascii=False) if at else ""

        return {
            "ok": True,
            "id": row["id"],
            "email": row["email"],
            "status": row["status"],
            "user_name": str(user.get("name") or p.get("user_name") or ""),
            "user_id": str(user.get("id") or p.get("user_id") or ""),
            "account_id": str(account.get("id") or ""),
            # 同列表接口：顶层是套餐检测写回的实时值，快照另存对照
            "plan_type": str(p.get("plan_type") or account.get("planType") or ""),
            "plan_snapshot": str(p.get("plan_snapshot") or account.get("planType") or ""),
            "plan_state": str(p.get("plan_state") or ""),
            "plan_checked_at": str(p.get("plan_checked_at") or ""),
            "plan_detail": p.get("plan_detail") if isinstance(p.get("plan_detail"), dict) else {},
            "plan_error": str(p.get("plan_error") or ""),
            "plan_display": str(account.get("plan_display_name") or ""),
            "mfa": bool(user.get("mfa")),
            "totp": bool(p.get("totp_secret")),
            "created_at": str(p.get("created_at") or p.get("imported_at") or "")[:19].replace("T", " "),
            "expires": str(ej.get("expires") or p.get("expires_at") or "")[:19].replace("T", " "),
            "email_source": str(p.get("email_source") or ""),
            "proxy_used": proxy,
            "device_id": str(ej.get("device_id") or ""),
            "codex_status": str(p.get("codex_status") or ""),
            "at_len": len(at),
            "st_len": len(st),
            "has_st": bool(st),
            "session_json": session_json,
        }
    finally:
        c.close()


@router.post("/refresh-session")
def refresh_session(
    payload: dict = Body(...),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """对指定账号批量重新登录，刷新 AT 并补齐 ST。

    body: {"ids": [1,2,3]} 或 {"ids": "1,2,3"} 或 {"scope": "missing_st"}
          可选 {"concurrency": 3}（1-12，默认取设置 batch_session_concurrency）
    """
    require_session(paycore_session)

    ids = payload.get("ids")
    if isinstance(ids, str):
        ids = [int(x) for x in ids.replace(" ", "").split(",") if x.strip().isdigit()]
    ids = [int(x) for x in (ids or [])]

    if not ids and str(payload.get("scope") or "") == "missing_st":
        c = _conn()
        try:
            for r in c.execute("select id, payload from accounts order by id").fetchall():
                p = _decode_payload(r["payload"])
                if str(p.get("access_token") or "") and not _session_token_of(p):
                    ids.append(int(r["id"]))
        finally:
            c.close()

    if not ids:
        raise HTTPException(status_code=400, detail="没有指定要处理的账号")

    # 并发数：请求参数优先，否则取设置，最后落到 3
    conc = payload.get("concurrency")
    if conc in (None, "", 0, "0"):
        try:
            c = _conn()
            row = c.execute("select value from settings where key='batch_session_concurrency'").fetchone()
            c.close()
            conc = int(row["value"]) if row and row["value"] else 3
        except Exception:  # noqa: BLE001
            conc = 3
    conc = max(1, min(int(conc), 12))

    with _LOCK:
        if _JOB.get("running"):
            raise HTTPException(status_code=409,
                                detail="已有批量任务在运行中，请等待完成或先停止")
        _JOB.update({"running": True, "total": len(ids), "done": 0, "ok": 0,
                     "failed": 0, "current": "", "started_at": time.time(),
                     "results": [], "stop": False, "concurrency": conc})

    t = threading.Thread(target=_worker, args=(ids, conc), name="batch-session", daemon=True)
    t.start()
    return {"ok": True, "started": True, "total": len(ids), "concurrency": conc}


@router.get("/refresh-session/status")
def refresh_status(
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    require_session(paycore_session)
    return {"ok": True, "job": {k: v for k, v in _JOB.items() if k != "stop"}}


@router.post("/refresh-session/stop")
def refresh_stop(
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    require_session(paycore_session)
    if not _JOB.get("running"):
        return {"ok": True, "stopped": False, "detail": "当前没有运行中的任务"}
    _JOB["stop"] = True
    return {"ok": True, "stopped": True}
