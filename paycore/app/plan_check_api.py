"""账号套餐检测：实时确认每个账号在 ChatGPT 侧的真实套餐。

为什么必须实时查
----------------
注册时写进库的 `plan_type` 只是那一刻的快照。账号后续被升级、订阅到期、
或 AT 被服务端撤销，库里都不会跟着变。UI 里清一色 `free` 不代表账号真没订阅。

三层判定，由便宜到贵
--------------------
① 用现有 AT 查 `/backend-api/accounts/check`（权威）        —— 2~5 秒
② 401 且 `token_revoked`/`token_expired` 时，用 sessionToken
   换一份新 AT 再查（同一个 NextAuth 快照，可能直接就是死的）—— +2 秒
③ 仍失败且 mode=deep 时，走 turb 的重登链路（reauth → 邮箱 OTP →
   OAuth callback）拿一份全新会话再查                        —— 1~3 分钟

②的必要性：NextAuth 的 `/api/auth/session` 只按 Cookie 鉴权，AT 被撤销后它
依然返回 200，但 body 里的 accessToken 与刚被拒的那个字节相同 —— 那说明快照
本身已死，任何重试/换代理都救不回来，只有③能救。判据是「新旧 AT 是否相同」，
不是「HTTP 是否 200」。

落库（turb.sqlite3 → accounts.payload）
--------------------------------------
    plan_type        权威实时套餐，UI 直接读它
    plan_snapshot    首次检测前的注册快照，保留对照
    plan_state       ok / token_invalid / deactivated / network_failed / no_credential
    plan_checked_at  检测时间
    plan_detail      订阅细节（到期、周期、试用资格、经由哪条链路）
    plan_error       失败原因

并发：fast 默认 6（纯 HTTP 探测），deep 默认 2（要过 Outlook 取 OTP，
并发高会被 Microsoft Graph 限流）。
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
from urllib.parse import quote

from fastapi import APIRouter, Body, Cookie, HTTPException

from app.session_guard import require_session

router = APIRouter(prefix="/api/accounts", tags=["plan-check"])

TURB_ROOT = Path(os.environ.get("TURB_ROOT", "/opt/turb-register"))
TURB_DB = TURB_ROOT / "turb.sqlite3"
GPT_DB = Path("/opt/paycore/data/paycore.db")

CHATGPT = "https://chatgpt.com"
CHECK_PATH = "/backend-api/accounts/check/v4-2023-04-27"
SESSION_PATH = "/api/auth/session"

# 服务端明确撤销/失效的信号。命中它们意味着重试与换代理都无意义。
REVOKED_CODES = {"token_revoked", "token_expired", "oauth_token_invalidated",
                 "invalid_api_key"}
# 账号本身没了（停用/删除）
DEAD_CODES = {"account_deactivated", "account_deleted", "deactivated"}

STATE_LABEL = {
    "ok": "正常",
    "token_invalid": "AT已失效",
    "deactivated": "账号停用",
    "network_failed": "网络失败",
    "no_credential": "无凭据",
    "skipped": "已跳过",
}

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")

# 同一时间只允许一个批量检测在跑
_LOCK = threading.Lock()
# 并行 worker 都会改 _JOB
_JOB_LOCK = threading.Lock()
_JOB: dict = {"running": False, "mode": "", "total": 0, "done": 0, "ok": 0,
              "failed": 0, "current": "", "started_at": 0.0, "finished_at": 0.0,
              "concurrency": 0, "stop": False, "results": [],
              "plans": {}, "states": {}}

_TURB_READY = {"ok": False, "error": ""}
_TURB_LOCK = threading.Lock()


# --------------------------------------------------------------------- 基础设施
def _turb_bootstrap() -> bool:
    """把 turb 拉进当前进程。

    必须在 turb 作为 cwd 时导入：`config` / `core` 是顶层包名，控制台进程里
    一旦有人以命名空间包的形式碰过这两个名字，后续导入会全部失败。
    这里沿用 pool_maintainer 已验证的做法 —— 切到 turb、清掉被污染的命名空间
    包、导入、再切回来。导入完成后调用不再需要 cwd。
    """
    if _TURB_READY["ok"]:
        return True
    with _TURB_LOCK:
        if _TURB_READY["ok"]:
            return True
        cwd = os.getcwd()
        try:
            if str(TURB_ROOT) not in sys.path:
                sys.path.insert(0, str(TURB_ROOT))
            os.chdir(str(TURB_ROOT))
            for bad in ("config", "core"):
                mod = sys.modules.get(bad)
                if mod is not None and not getattr(mod, "__file__", None):
                    for key in [k for k in sys.modules
                                if k == bad or k.startswith(bad + ".")]:
                        sys.modules.pop(key, None)
            import config.proxy  # noqa: F401,PLC0415
            import core.account_liveness  # noqa: F401,PLC0415
            _TURB_READY["ok"] = True
        except Exception as exc:  # noqa: BLE001
            _TURB_READY["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
            return False
        finally:
            os.chdir(cwd)
    return _TURB_READY["ok"]


def _pick_proxy() -> str:
    """每次取一条全新的住宅出口。取不到就返回空串（直连）。"""
    if not _turb_bootstrap():
        return ""
    try:
        from config.proxy import pick_proxy  # noqa: PLC0415
        return str(pick_proxy() or "")
    except Exception:  # noqa: BLE001
        return ""


def _turbo_proxies(proxy: str):
    return {"http": proxy, "https": proxy} if proxy else None


def _headers(at: str = "", acc: str = "", cookie: str = "") -> dict:
    h = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": CHATGPT + "/",
        "Origin": CHATGPT,
        "sec-ch-ua": '"Chromium";v="141", "Not?A_Brand";v="24", "Google Chrome";v="141"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
    }
    if at:
        h["Authorization"] = "Bearer " + at
        h["oai-language"] = "en-US"
    if acc:
        h["ChatGPT-Account-Id"] = acc
    if cookie:
        h["Cookie"] = cookie
    return h


def _get(url: str, headers: dict, proxy: str, timeout: float = 25.0):
    """返回 (status, text)。status=0 表示连接层失败。"""
    proxies = _turbo_proxies(proxy)
    try:
        from curl_cffi import requests as cr  # noqa: PLC0415
        r = cr.get(url, headers=headers, proxies=proxies, impersonate="chrome",
                   timeout=timeout, allow_redirects=False)
        return int(r.status_code), (r.text or "")
    except ImportError:
        pass
    except Exception as exc:  # noqa: BLE001 - curl_cffi 的异常类型很杂
        return 0, "%s: %s" % (type(exc).__name__, str(exc)[:200])

    import urllib.error  # noqa: PLC0415
    import urllib.request  # noqa: PLC0415
    opener = (urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
              if proxies else urllib.request.build_opener())
    try:
        with opener.open(urllib.request.Request(url, headers=headers),
                         timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return 0, "%s: %s" % (type(exc).__name__, str(exc)[:200])


def _jload(value, default=None):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:  # noqa: BLE001
            return default if default is not None else {}
    return value if isinstance(value, dict) else (default if default is not None else {})


def _error_code(text: str) -> str:
    try:
        body = json.loads(text)
    except Exception:  # noqa: BLE001
        return ""
    err = (body or {}).get("error")
    if isinstance(err, dict):
        return str(err.get("code") or "")
    return ""


def _plan_from_check(text: str, account_id: str) -> dict:
    """从 accounts/check 响应里取权威套餐。"""
    body = json.loads(text)
    accounts = body.get("accounts") or {}
    item = None
    if account_id and isinstance(accounts.get(account_id), dict):
        item = accounts[account_id]
    elif isinstance(accounts.get("default"), dict):
        item = accounts["default"]
    else:
        for key, value in accounts.items():
            if key != "default" and isinstance(value, dict):
                item = value
                break
    if not isinstance(item, dict):
        raise ValueError("响应里没有账号条目")
    blk = item.get("account") or {}
    ent = item.get("entitlement") or {}
    promo = (item.get("eligible_promo_campaigns") or {})
    plus_campaign = promo.get("plus") if isinstance(promo, dict) else None
    return {
        "plan_type": str(blk.get("plan_type") or "").lower(),
        "subscription_plan": str(ent.get("subscription_plan") or ""),
        "has_active_subscription": bool(ent.get("has_active_subscription")),
        "is_gratis": bool(ent.get("is_active_subscription_gratis")),
        "expires_at": ent.get("expires_at"),
        "renews_at": ent.get("renews_at"),
        "cancels_at": ent.get("cancels_at"),
        "billing_period": ent.get("billing_period"),
        "billing_currency": ent.get("billing_currency"),
        "is_delinquent": bool(ent.get("is_delinquent")),
        "account_id": str(blk.get("account_id") or account_id or ""),
        "plan_display_name": str(blk.get("plan_display_name") or ""),
        "plus_trial_eligible": bool(
            str(blk.get("plan_type") or "").lower() == "free" and plus_campaign),
    }


# --------------------------------------------------------------------- 单账号检测
def _check_one(rec: dict, *, deep: bool, timeout: float = 25.0) -> dict:
    """检测一个账号。任何一步失败都记录原因，绝不抛异常。"""
    out = {
        "id": rec["id"], "email": rec["email"], "snapshot": rec.get("snapshot") or "",
        "state": "", "plan_type": "", "via": "", "detail": {},
        "error": "", "ms": 0, "at_valid": False, "relogged": False,
    }
    t0 = time.time()
    proxy = _pick_proxy()
    at, st = rec["at"], rec["st"]

    def probe(token: str) -> tuple[int, str]:
        url = "%s%s?timezone_offset_min=0" % (CHATGPT, CHECK_PATH)
        return _get(url, _headers(at=token, acc=rec["acc"]), proxy, timeout)

    def take_plan(text: str) -> None:
        out["detail"] = _plan_from_check(text, rec["acc"])
        out["plan_type"] = out["detail"].get("plan_type") or ""
        # 成功即清空中间失败留下的文案：否则 #61 这类账号会带着
        # “重登后仍 401” 的错误提示显示成正常
        out["error"] = ""

    try:
        # ① 先用手上的 AT
        if not at:
            status, text = 0, ""
            out["error"] = "本地没有 accessToken"
            if not st:
                out["state"] = "no_credential"
                return _finish(out, t0)
        else:
            status, text = probe(at)

        if status == 200:
            out.update({"state": "ok", "at_valid": True, "via": "at"})
            take_plan(text)
            return _finish(out, t0)

        code = _error_code(text)
        out["error"] = "HTTP %s%s" % (status, " " + code if code else "")

        if code in DEAD_CODES:
            out["state"] = "deactivated"
            return _finish(out, t0)

        # ② 用 ST 换一份新 AT（同一个 NextAuth 快照）
        if st:
            s2, t2 = _get(CHATGPT + SESSION_PATH,
                          _headers(cookie="__Secure-next-auth.session-token=" + st),
                          proxy, timeout)
            fresh = ""
            if s2 == 200:
                fresh = str((_jload(t2, {}) or {}).get("accessToken") or "")
            if fresh and fresh != at:
                out["via"] = "st_refresh"
                status, text = probe(fresh)
                if status == 200:
                    at = fresh
                    out.update({"state": "ok", "at_valid": True, "via": "st_refresh"})
                    take_plan(text)
                    _store_tokens(rec["id"], at, st)
                    return _finish(out, t0)
                out["error"] = "换新 AT 后仍 HTTP %s" % status
            elif fresh:
                out["error"] = "ST 换回的 AT 与失效的相同（快照已死）"
            elif s2:
                out["error"] = "ST 换 AT 失败 HTTP %s" % s2

        if not deep:
            out["state"] = "token_invalid"
            return _finish(out, t0)

        # ③ 重登：走 turb 的 reauth → 邮箱 OTP → OAuth callback
        if not _turb_bootstrap():
            out["state"] = "network_failed"
            out["error"] = "turb 模块不可用：" + _TURB_READY["error"]
            return _finish(out, t0)
        from core.account_liveness import check_account_liveness  # noqa: PLC0415

        login = check_account_liveness(rec["email"], proxy=proxy or None,
                                       email_source=rec["email_source"],
                                       clear_log=True)
        if not login.get("ok"):
            status = str(login.get("status") or "")
            out["state"] = "deactivated" if status == "deactivated" else "network_failed"
            out["error"] = str(login.get("error") or status)[:200]
            return _finish(out, t0)

        out["relogged"] = True
        new_at = str(login.get("access_token") or "")
        sess = login.get("session") if isinstance(login.get("session"), dict) else {}
        new_st = str(sess.get("sessionToken") or sess.get("session_token") or st)
        if new_at:
            _store_tokens(rec["id"], new_at, new_st)
        status, text = probe(new_at)
        if status == 200:
            out.update({"state": "ok", "at_valid": True, "via": "relogin"})
            take_plan(text)
            return _finish(out, t0)

        out["state"] = "network_failed" if status == 0 else "token_invalid"
        out["error"] = "重登后查套餐仍 HTTP %s" % status
        return _finish(out, t0)
    except Exception as exc:  # noqa: BLE001
        out["state"] = out["state"] or "network_failed"
        out["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:180])
        return _finish(out, t0)


def _finish(out: dict, t0: float) -> dict:
    out["state"] = out["state"] or "network_failed"
    out["state_label"] = STATE_LABEL.get(out["state"], out["state"])
    out["ms"] = int((time.time() - t0) * 1000)
    if not out["plan_type"]:
        # 检测失败时至少回落到本地快照，前端不会显示成空白
        out["plan_type"] = out.get("snapshot") or ""
    return out


# --------------------------------------------------------------------- 落库
def _store_tokens(account_id: int, access_token: str, session_token: str) -> None:
    """把重登/续期拿到的新凭据写回 turb（保留 payload 其它字段）。"""
    try:
        conn = sqlite3.connect(str(TURB_DB), timeout=20)
        try:
            row = conn.execute("select payload from accounts where id=?",
                               (account_id,)).fetchone()
            if not row:
                return
            p = _jload(row[0])
            if access_token:
                p["access_token"] = access_token
            if session_token:
                ej = _jload(p.get("extra_json"))
                ej["session_token"] = session_token
                p["extra_json"] = json.dumps(ej, ensure_ascii=False)
            p["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            conn.execute("update accounts set payload=?, updated_at=? where id=?",
                         (json.dumps(p, ensure_ascii=False),
                          time.strftime("%Y-%m-%dT%H:%M:%S"), account_id))
            conn.commit()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - 写不回凭据不该毁掉检测结论
        pass


def _persist(rec: dict, res: dict) -> None:
    """把检测结论写回 turb 与控制台库。"""
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    try:
        conn = sqlite3.connect(str(TURB_DB), timeout=20)
        try:
            row = conn.execute("select payload from accounts where id=?",
                               (rec["id"],)).fetchone()
            if row:
                p = _jload(row[0])
                # 只在第一次检测时留档注册快照，避免后续覆盖成实时值
                if "plan_snapshot" not in p:
                    p["plan_snapshot"] = str(p.get("plan_type") or "")
                # 只在检测成功时覆盖套餐：失败时 out["plan_type"] 是回落值，
                # 写进去会让“实时值”和“注册快照”再也分不开
                if res.get("state") == "ok" and res.get("plan_type"):
                    p["plan_type"] = res["plan_type"]
                p["plan_state"] = res.get("state") or ""
                p["plan_checked_at"] = now
                # 直接存嵌套对象：payload 本身就是 JSON，读侧不必再解一层
                p["plan_detail"] = res.get("detail") or {}
                p["plan_error"] = res.get("error") or ""
                conn.execute("update accounts set payload=?, updated_at=? where id=?",
                             (json.dumps(p, ensure_ascii=False), now, rec["id"]))
                conn.commit()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        pass

    # 控制台自己的 accounts 表（截图上「账号列表」那一份），按邮箱对齐
    if res.get("state") == "ok" and res.get("plan_type"):
        try:
            conn = sqlite3.connect(str(GPT_DB), timeout=20)
            try:
                conn.execute("update accounts set plan_type=?, updated_at=? where email=?",
                             (res["plan_type"], now, rec["email"]))
                conn.commit()
            finally:
                conn.close()
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------- 取账号
def _load_accounts(ids: list[int], scope: str) -> list[dict]:
    if not TURB_DB.is_file():
        raise HTTPException(status_code=503, detail="账号库不存在")
    conn = sqlite3.connect(str(TURB_DB), timeout=20)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("select id, email, payload from accounts order by id").fetchall()
    finally:
        conn.close()

    wanted = set(int(x) for x in ids)
    out: list[dict] = []
    for r in rows:
        p = _jload(r["payload"])
        ej = _jload(p.get("extra_json"))
        rec = {
            "id": int(r["id"]),
            "email": str(r["email"] or ""),
            "at": str(p.get("access_token") or ""),
            "st": str(ej.get("session_token") or ""),
            "acc": str(((ej.get("account") or {}) if isinstance(ej.get("account"), dict) else {})
                       .get("id") or ""),
            "snapshot": str(p.get("plan_type") or ""),
            "state": str(p.get("plan_state") or ""),
            "checked_at": str(p.get("plan_checked_at") or ""),
            "email_source": str(p.get("email_source") or "outlook"),
        }
        if wanted and rec["id"] not in wanted:
            continue
        if not wanted:
            if scope == "stale" and rec["checked_at"]:
                continue
            if scope == "missing" and rec["at"]:
                continue
        out.append(rec)
    return out


# --------------------------------------------------------------------- 批处理
def _worker(recs: list[dict], mode: str, concurrency: int) -> None:
    deep = mode == "deep"
    # 重登链路跑在 turb 里，那里还有按相对路径读写的旧代码。整批期间把 cwd
    # 固定在 turb 根目录，让并发线程共享同一个 cwd —— 逐次 chdir 会有竞态。
    cwd = os.getcwd() if deep else ""
    if deep:
        try:
            os.chdir(str(TURB_ROOT))
        except Exception:  # noqa: BLE001
            cwd = ""

    def one(rec: dict) -> None:
        with _JOB_LOCK:
            if _JOB.get("stop"):
                _JOB["results"].append({"id": rec["id"], "email": rec["email"],
                                        "state": "skipped", "state_label": "已停止",
                                        "plan_type": rec["snapshot"], "error": ""})
                _JOB["failed"] += 1
                _JOB["done"] += 1
                return
            _JOB["current"] = rec["email"]

        try:
            res = _check_one(rec, deep=deep)
        except Exception as exc:  # noqa: BLE001
            res = {"id": rec["id"], "email": rec["email"], "state": "network_failed",
                   "state_label": "网络失败", "plan_type": rec["snapshot"], "via": "",
                   "detail": {}, "error": "%s: %s" % (type(exc).__name__, str(exc)[:150]),
                   "ms": 0, "at_valid": False}
        res["snapshot"] = rec["snapshot"]
        try:
            _persist(rec, res)
        except Exception:  # noqa: BLE001
            pass

        with _JOB_LOCK:
            _JOB["results"].append(res)
            if res["state"] == "ok":
                _JOB["ok"] += 1
            else:
                _JOB["failed"] += 1
            _JOB["done"] += 1
            plan = res.get("plan_type") or "(未知)"
            _JOB["plans"][plan] = _JOB["plans"].get(plan, 0) + 1
            st = res["state"]
            _JOB["states"][st] = _JOB["states"].get(st, 0) + 1

    try:
        workers = max(1, min(int(concurrency or 1), 12, len(recs) or 1))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="plan-check") as ex:
            list(ex.map(one, recs))
    finally:
        if cwd:
            try:
                os.chdir(cwd)
            except Exception:  # noqa: BLE001
                pass
        with _JOB_LOCK:
            _JOB["running"] = False
            _JOB["current"] = ""
            _JOB["finished_at"] = time.time()


# --------------------------------------------------------------------- 路由
def _job_view() -> dict:
    job = {k: v for k, v in _JOB.items() if k != "stop"}
    job["results"] = list(_JOB["results"])[-200:]
    if job.get("started_at"):
        end = job.get("finished_at") or time.time()
        job["elapsed"] = round(end - job["started_at"], 1)
    return job


@router.post("/plan-check")
def start_plan_check(
    payload: dict = Body(default=None),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """批量检测套餐。

    body:
        ids          [1,2,3] 或 "1,2,3"，给了就只检测这些
        scope        未给 ids 时的范围：all（默认）/ stale（只查没检测过的）
        mode         fast（默认，只走 HTTP）/ deep（AT 失效时重登）
        concurrency  1-12，fast 默认 6，deep 默认 2
    """
    require_session(paycore_session)
    payload = payload or {}

    ids = payload.get("ids")
    if isinstance(ids, str):
        ids = [int(x) for x in ids.replace(" ", "").split(",") if x.strip().lstrip("-").isdigit()]
    ids = [int(x) for x in (ids or [])]

    mode = str(payload.get("mode") or "fast").lower()
    if mode not in ("fast", "deep"):
        raise HTTPException(status_code=400, detail="mode 只能是 fast / deep")
    scope = str(payload.get("scope") or "all").lower()

    recs = _load_accounts(ids, scope)
    if not recs:
        raise HTTPException(status_code=400, detail="没有匹配到要检测的账号")

    default_conc = 2 if mode == "deep" else 6
    conc = max(1, min(int(payload.get("concurrency") or default_conc), 12))

    with _LOCK:
        if _JOB.get("running"):
            raise HTTPException(status_code=409, detail="已有检测任务在运行，请等待完成或先停止")
        _JOB.update({"running": True, "mode": mode, "total": len(recs), "done": 0,
                     "ok": 0, "failed": 0, "current": "", "started_at": time.time(),
                     "finished_at": 0.0, "concurrency": conc, "stop": False,
                     "results": [], "plans": {}, "states": {}})

    threading.Thread(target=_worker, args=(recs, mode, conc),
                     name="plan-check", daemon=True).start()
    return {"ok": True, "started": True, "total": len(recs), "mode": mode,
            "concurrency": conc}


@router.get("/plan-check/status")
def plan_check_status(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return {"ok": True, "job": _job_view(), "turb": dict(_TURB_READY)}


@router.post("/plan-check/stop")
def plan_check_stop(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    if not _JOB.get("running"):
        return {"ok": True, "stopped": False, "detail": "当前没有运行中的检测"}
    _JOB["stop"] = True
    return {"ok": True, "stopped": True}


@router.get("/plans")
def plan_summary(paycore_session: str | None = Cookie(default=None)) -> dict:
    """套餐总览：每个账号的实时套餐 + 分组统计。"""
    require_session(paycore_session)
    recs = _load_accounts([], "all")
    items = [{"id": r["id"], "email": r["email"], "plan_type": r["snapshot"] or "unknown",
              "state": r["state"], "state_label": STATE_LABEL.get(r["state"], r["state"] or "未检测"),
              "checked_at": r["checked_at"], "has_at": bool(r["at"]), "has_st": bool(r["st"])}
             for r in recs]
    groups: dict[str, int] = {}
    for x in items:
        groups[x["plan_type"] or "unknown"] = groups.get(x["plan_type"] or "unknown", 0) + 1
    checked = sum(1 for x in items if x["checked_at"])
    return {"ok": True, "total": len(items), "checked": checked,
            "unchecked": len(items) - checked, "groups": groups, "items": items}
