"""账号池维护：探测 → 清理 → 计数 → 算缺口 → 补号。

设计参照成熟项目的池维护范式（probe / clean / count / gap / refill），
但接的是我们自己的两套库：

    turb.sqlite3  accounts    注册产出的账号（含 AT/ST、存活状态）
    turb.sqlite3  email_pool  邮箱素材池
    paycore.db     tasks       注册任务（补号走这里下发）
    paycore.db     settings    池阈值等配置

关键点：
  - 清理是「标记」而不是「删除」。账号记录连同它的失败原因一起留着，
    这样才能回溯"哪个 IP 段/哪个时间段注册的号阵亡率最高"。
  - 判定可用的标准是「有 sessionToken」——只有 AT 没有 ST 的号交付不了，
    不算可用库存。
  - 补号不直接调注册引擎，而是下发注册任务，走和手动注册完全一样的
    链路，避免两套逻辑分叉。
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

from fastapi import APIRouter, Body, Cookie, HTTPException

from app.session_guard import require_session

router = APIRouter(prefix="/api/pool", tags=["pool"])

TURB_DB = Path(os.environ.get("TURB_ROOT", "/opt/turb-register")) / "turb.sqlite3"
GPT_DB = Path("/opt/paycore/data/paycore.db")

# 维护任务同一时刻只允许一个
_MAINT_LOCK = threading.Lock()
_MAINT: dict = {"running": False, "stage": "", "started_at": 0.0,
                "probed": 0, "cleaned": 0, "refilled": 0, "error": ""}

# 默认配置（可在 settings 里覆盖）
DEFAULTS = {
    "pool_target_accounts": "10",       # 池内可用账号目标数
    "pool_min_email_material": "5",     # 邮箱素材最低保有量
    "pool_auto_maintain": "1",          # 是否启用自动维护
    "pool_maintain_interval_minutes": "240",
    "pool_probe_batch": "5",            # 单次维护最多探测几个账号
    # 自动补号默认关闭：注册链路本身成功率不到一半，缺口一出现就补号只会
    # 白白烧掉邮箱素材（实测从 56 掉到 1），要补号请人工确认后再开。
    "pool_auto_refill": "0",
}


def _settings() -> dict:
    c = sqlite3.connect(str(GPT_DB))
    try:
        rows = c.execute("select key, value from settings").fetchall()
    finally:
        c.close()
    cfg = dict(DEFAULTS)
    for k, v in rows:
        if k in DEFAULTS:
            cfg[k] = str(v)
    return cfg


def _set_setting(key: str, value: str) -> None:
    c = sqlite3.connect(str(GPT_DB))
    try:
        c.execute("insert into settings(key,value) values(?,?) "
                  "on conflict(key) do update set value=excluded.value", (key, value))
        c.commit()
    finally:
        c.close()


def _decode(raw) -> dict:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            raw = {}
    return raw if isinstance(raw, dict) else {}


def _extra(p: dict) -> dict:
    e = p.get("extra_json")
    return _decode(e) if isinstance(e, str) else (e if isinstance(e, dict) else {})


def _st_len(p: dict) -> int:
    return len(str(_extra(p).get("session_token") or p.get("session_token") or ""))


def pool_status() -> dict:
    """池子现状：总数 / 可用 / 死号 / 待探测 / 缺口。"""
    cfg = _settings()
    target = int(cfg["pool_target_accounts"])
    c = sqlite3.connect(str(TURB_DB))
    c.row_factory = sqlite3.Row
    try:
        rows = c.execute("select id, email, status, payload from accounts").fetchall()
        # 邮箱素材
        try:
            email_avail = c.execute(
                "select count(*) from email_pool where status='available' and archived=0"
            ).fetchone()[0]
        except Exception:
            email_avail = 0
    finally:
        c.close()

    usable, pending, deactivated, unreachable, unchecked, other = [], [], [], [], [], []
    for r in rows:
        p = _decode(r["payload"])
        st = _st_len(p)
        mark = str(p.get("pool_state") or "")
        plan_state = str(p.get("plan_state") or "")
        # "能不能用"以套餐检测的 plan_state 为准 —— 那是直连 ChatGPT 查到的权威
        # 结论。pool_state 是池维护自己的旧快照，判据是"有 sessionToken 就算可用"，
        # 而实测 75/80 的账号 ST 还在（4120 字符）却已被 OpenAI 停用，ST 存在
        # 并不等于账号能用。
        #
        # 顺序不能反：plan_state 是更新的结论。让 pool_state 压过它，会把重登救
        # 回来的账号又算成死的。
        if plan_state == "deactivated":
            deactivated.append(r["id"])
        elif plan_state == "ok":
            usable.append(r["id"])
        elif plan_state in ("network_failed", "token_invalid", "no_credential",
                            "risk_flagged"):
            # risk_flagged：建单被 OpenAI 风控拒（换过出口仍被拒），与凭证
            # 失效一样属于「本账号当前不可用」，纳入同一档不计入可用。
            unreachable.append(r["id"])
        elif st > 0 or mark == "live":
            # 还没做过套餐检测的老记录，沿用旧判据，但只算"待确认"
            pending.append(r["id"])
        elif mark == "dead":
            unreachable.append(r["id"])
        elif mark == "unchecked":
            unchecked.append(r["id"])
        else:
            other.append(r["id"])

    gap = max(0, target - len(usable))
    return {
        "ok": True,
        "target": target,
        "total": len(rows),
        "usable": len(usable),              # 套餐检测确认可用
        "deactivated": len(deactivated),    # OpenAI 确认停用（与账号页同口径）
        "unreachable": len(unreachable),    # 探测失败/凭据不可用，可复检
        "pending": len(pending),            # 有 ST 但没做过套餐检测
        "dead": len(deactivated) + len(unreachable),   # 兼容旧字段：不可用合计
        "unchecked": len(unchecked),
        "other": len(other),
        "gap": gap,
        "email_available": email_avail,
        "min_email": int(cfg["pool_min_email_material"]),
        "auto_maintain": cfg["pool_auto_maintain"] == "1",
        "interval_minutes": int(cfg["pool_maintain_interval_minutes"]),
        "probe_batch": int(cfg["pool_probe_batch"]),
        "needs_refill": gap > 0,
        "job": {k: v for k, v in _MAINT.items()},
    }


def _probe_one(account_id: int) -> dict:
    """探测单个账号并写回 pool_state。

    注意导入顺序：turb 的 config/core 只能在 chdir 到它的根目录、并且
    把该目录放进 sys.path 之后再导入。之前把 `from config.proxy import
    pick_proxy` 写在 chdir 之前，导致 config 以空模块形式被缓存进
    sys.modules，随后所有 turb 模块导入全部失败。
    """
    c = sqlite3.connect(str(TURB_DB))
    c.row_factory = sqlite3.Row
    try:
        row = c.execute("select email, payload from accounts where id=?", (account_id,)).fetchone()
    finally:
        c.close()
    if not row:
        return {"id": account_id, "state": "missing"}

    email = row["email"]
    p = _decode(row["payload"])

    root = str(TURB_DB.parent)
    cwd = os.getcwd()
    if root not in sys.path:
        sys.path.insert(0, root)
    os.chdir(root)
    try:
        # 清掉可能被污染的半初始化模块，让它们按正确的路径重新加载
        for bad in ("config", "core"):
            mod = sys.modules.get(bad)
            if mod is not None and not getattr(mod, "__file__", None):
                for k in [k for k in sys.modules if k == bad or k.startswith(bad + ".")]:
                    sys.modules.pop(k, None)

        try:
            from config.proxy import pick_proxy  # noqa: PLC0415
            proxy = pick_proxy()
        except Exception:  # noqa: BLE001
            proxy = None

        from core.account_liveness import check_account_liveness  # noqa: PLC0415
        res = check_account_liveness(email, proxy=proxy, email_source="outlook", clear_log=True)
        status = str(res.get("status") or "")
        sess = res.get("session")
        st = ""
        if isinstance(sess, dict):
            st = str(sess.get("session_token") or sess.get("sessionToken") or "")
    finally:
        os.chdir(cwd)

    # 判定：拿到 ST 或明确 live 才算活
    if st:
        state, detail = "live", "已刷新 sessionToken"
        p["extra_json"] = json.dumps(
            dict(_extra(p), session_token=st), ensure_ascii=False)
    elif status == "live":
        state, detail = "live", "存活但未取得 ST"
    elif status == "deactivated":
        state, detail = "dead", "account_deactivated"
    else:
        state, detail = "unchecked", (status or "unknown")

    p["pool_state"] = state
    p["pool_checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    p["pool_detail"] = detail

    c = sqlite3.connect(str(TURB_DB))
    try:
        c.execute("update accounts set payload=?, updated_at=? where id=?",
                  (json.dumps(p, ensure_ascii=False),
                   time.strftime("%Y-%m-%dT%H:%M:%S"), account_id))
        c.commit()
    finally:
        c.close()
    return {"id": account_id, "email": email, "state": state, "detail": detail,
            "st_len": len(st), "status": status}


def _submit_refill(count: int, driver: str = "cloak") -> dict:
    """下发注册任务补号。走和手动注册同一条链路。"""
    import urllib.request

    payload = json.dumps({
        "domain": "register",
        "params": {"count": int(count), "email_source": "outlook", "driver": driver},
        "auto_start": True,
    }).encode()
    req = urllib.request.Request(
        "http://127.0.0.1:8788/api/tasks", data=payload,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = json.loads(resp.read().decode())
        return {"ok": True, "task_id": body.get("task_id"), "count": count, "driver": driver}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, str(exc)[:200])}


def _maint_worker(*, probe_limit: int, refill: bool, driver: str) -> None:
    try:
        _MAINT.update({"running": True, "stage": "probing", "started_at": time.time(),
                       "probed": 0, "cleaned": 0, "refilled": 0, "error": "", "stop": False})
        st = pool_status()

        # 1) 探测：优先探还没有明确结论的号
        c = sqlite3.connect(str(TURB_DB))
        c.row_factory = sqlite3.Row
        try:
            ids = []
            for r in c.execute("select id, payload from accounts order by id").fetchall():
                p = _decode(r["payload"])
                if str(p.get("plan_state") or "") == "deactivated":
                    continue          # 套餐检测已确认停用，不必再重登一次
                if str(p.get("pool_state") or "") in ("dead",):
                    continue
                if _st_len(p) > 0 and str(p.get("pool_state") or "") == "live":
                    continue          # 已确认活着且带 ST，跳过
                ids.append(int(r["id"]))
        finally:
            c.close()
        ids = ids[:probe_limit]

        dead_n = 0
        for aid in ids:
            if _MAINT.get("stop"):
                _MAINT["error"] = "已手动停止（剩余 %d 个未探测）" % (len(ids) - _MAINT["probed"])
                break
            r = _probe_one(aid)
            _MAINT["probed"] += 1
            if r["state"] == "dead":
                dead_n += 1
        _MAINT["cleaned"] = dead_n

        # 2) 算缺口 + 补号（被停止时不再补号，避免半途下发注册任务）
        st2 = pool_status()
        gap = int(st2["gap"])
        if refill and gap > 0 and not _MAINT.get("stop"):
            if st2["email_available"] < max(1, gap):
                _MAINT["error"] = ("邮箱素材不足：可用 %d，需要 %d。"
                                   % (st2["email_available"], gap))
            else:
                _MAINT["stage"] = "refilling"
                res = _submit_refill(gap, driver=driver)
                if res.get("ok"):
                    _MAINT["refilled"] = gap
                else:
                    _MAINT["error"] = str(res.get("error"))[:200]
        _MAINT["stage"] = "done"
    except Exception as exc:  # noqa: BLE001
        _MAINT["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
        _MAINT["stage"] = "failed"
    finally:
        _MAINT["running"] = False


@router.get("/status")
def api_status(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return pool_status()


@router.post("/maintain")
def api_maintain(
    payload: dict = Body(default={}),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """手动触发一次池维护。

    body: {"probe_limit": 5, "refill": true, "driver": "cloak"}
    """
    require_session(paycore_session)
    cfg = _settings()
    probe_limit = int(payload.get("probe_limit") or cfg["pool_probe_batch"])
    refill = bool(payload.get("refill", True))
    driver = str(payload.get("driver") or "cloak")

    with _MAINT_LOCK:
        if _MAINT.get("running"):
            raise HTTPException(status_code=409, detail="已有维护任务在运行")
        _MAINT.update({"running": True, "stage": "starting", "error": ""})
    t = threading.Thread(target=_maint_worker,
                         kwargs={"probe_limit": max(1, min(probe_limit, 50)),
                                 "refill": refill, "driver": driver},
                         name="pool-maintain", daemon=True)
    t.start()
    return {"ok": True, "started": True, "probe_limit": probe_limit,
            "refill": refill, "driver": driver}


@router.get("/config")
def api_get_config(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return {"ok": True, "config": _settings()}


@router.post("/maintain/stop")
def api_maintain_stop(paycore_session: str | None = Cookie(default=None)) -> dict:
    """停止正在跑的维护：探测循环当前账号结束后不再往下探，也不再补号。"""
    require_session(paycore_session)
    if not _MAINT.get("running"):
        return {"ok": True, "stopped": False, "detail": "当前没有运行中的维护"}
    _MAINT["stop"] = True
    return {"ok": True, "stopped": True}


@router.post("/config")
def api_set_config(
    payload: dict = Body(...),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    require_session(paycore_session)
    saved = {}
    for k, v in (payload or {}).items():
        if k in DEFAULTS:
            _set_setting(k, str(v))
            saved[k] = str(v)
    return {"ok": True, "saved": saved, "config": _settings()}
