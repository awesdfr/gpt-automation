"""FastAPI 控制台：任务、出口、账号、卡、设置、日志。

设计取向：单进程内跑调度线程，处理器以子进程方式被拉起；状态只在 SQLite 里，
不引入消息队列。前端用轮询读增量日志，避免长连接在反代上的配置负担。
"""
from __future__ import annotations

import base64
import hmac
import httpx
import ipaddress
import json
import random
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from fastapi import Body, Cookie, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import config, domains, cardplatform, fx, names, proxy_config, static_ip
from .db import Store
from .scheduler import STATUS_LABEL, TaskRunner, client_for
from .security import Cipher, hash_password, issue_ticket, mask_card, verify_password, verify_ticket
from .proxygateway import ProxyEndpoint, probe_direct, probe_proxy

config.ensure_dirs()

store = Store(config.DB_PATH)
cipher = Cipher(config.DATA_DIR)
runner = TaskRunner(store, cipher)

app = FastAPI(title="paycore 控制台", version=config.VERSION, docs_url=None, redoc_url=None)
# 直连 uvicorn 时也压缩（经 nginx 时两边都开，压缩比更稳）
app.add_middleware(GZipMiddleware, minimum_size=512)

SESSION_COOKIE = "paycore_session"


# ------------------------------------------------------------------ 引导
def bootstrap() -> None:
    """首次启动：写入默认设置、执行设置迁移、准备管理员口令。"""
    store.set_seed_settings(config.DEFAULT_SETTINGS)
    for name, values in config.SETTING_MIGRATIONS.items():
        marker = f"migration_{name}"
        if store.get_setting(marker) == "done":
            continue
        for key, value in values.items():
            store.set_setting(key, value)
        store.set_setting(marker, "done")
    if not store.get_setting("session_secret"):
        store.set_setting("session_secret", secrets.token_hex(32))
    if not store.get_setting("admin_password_hash"):
        initial = secrets.token_urlsafe(12)
        store.set_setting("admin_password_hash", hash_password(initial))
        store.set_setting("admin_password_initial", initial)
    try:
        import os
        os.chmod(config.DATA_DIR, 0o700)
        os.chmod(config.DB_PATH, 0o600)
    except OSError:
        pass


def session_secret() -> str:
    return store.get_setting("session_secret") or "paycore-console"


# 登录校验已按运维要求关闭（控制台不再要求口令）。实现挪到
# app/session_guard.py —— 各扩展模块原先在**模块顶层** import 本模块的
# require_session，而本文件末尾又要 import 它们的 router，形成循环导入：
# 一旦先导入扩展模块（例如独立脚本里 import plan_check_api），该模块的
# router 就会因为模块尚未初始化完而挂载失败（实测丢过 plan-check 的 4 个路由）。
# 这里 re-export，保持 server.require_session 对既有调用点仍然可用。
from .session_guard import require_session  # noqa: E402,F401
# ------------------------------------------------------------------ 会话
@app.post("/api/login")
def api_login(payload: dict = Body(...)) -> dict:
    password = str(payload.get("password") or "")
    stored = store.get_setting("admin_password_hash")
    if not stored or not verify_password(password, stored):
        store.log_event("", "控制台登录失败", "warn")
        raise HTTPException(status_code=401, detail="口令错误")
    ticket = issue_ticket(session_secret())
    response = JSONResponse({"ok": True, "user": "admin"})
    response.set_cookie(SESSION_COOKIE, ticket, httponly=True, samesite="lax",
                        max_age=12 * 3600, path="/")
    store.log_event("", "控制台登录成功", "info")
    return response  # type: ignore[return-value]


@app.post("/api/logout")
def api_logout() -> dict:
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response  # type: ignore[return-value]


@app.get("/api/session")
def api_session(paycore_session: str | None = Cookie(default=None)) -> dict:
    # 登录已关闭：直接视为已认证，让前端跳过登录页。
    # 如需恢复，用同目录 server.py.pre-session-* 备份覆盖。
    return {"authenticated": True, "user": "admin"}
@app.post("/api/password")
def api_password(payload: dict = Body(...), paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    new = str(payload.get("new_password") or "")
    if len(new) < 8:
        raise HTTPException(status_code=400, detail="新口令至少 8 位")
    store.set_setting("admin_password_hash", hash_password(new))
    store.set_setting("admin_password_initial", "")
    store.log_event("", "控制台口令已更新", "info")
    return {"ok": True}


# ------------------------------------------------------------------ 总览
_OVERVIEW_CACHE: dict[str, Any] = {"at": 0.0, "data": None}


@app.get("/api/summary")
def api_summary(paycore_session: str | None = Cookie(default=None)) -> dict:
    """侧栏专用轻量接口：只数数，不做全表查询与文件探测。"""
    require_session(paycore_session)
    stats = store.task_stats()
    row = store.conn.execute(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN status='healthy' THEN 1 ELSE 0 END) AS healthy "
        "FROM proxies").fetchone()
    return {
        "stats": stats,
        "proxies": {"total": int(row["total"] or 0), "healthy": int(row["healthy"] or 0)},
        "active": len(runner.active),
        "concurrency": store.get_setting("concurrency", "1"),
    }


@app.get("/api/overview")
def api_overview(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    now = time.time()
    if _OVERVIEW_CACHE["data"] and now - _OVERVIEW_CACHE["at"] < 4:
        return _OVERVIEW_CACHE["data"]
    stats = store.task_stats()
    row = store.conn.execute(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN status='healthy' THEN 1 ELSE 0 END) AS healthy, "
        "SUM(CASE WHEN checked_at IS NOT NULL THEN 1 ELSE 0 END) AS checked FROM proxies").fetchone()
    cards_row = store.conn.execute("SELECT COUNT(*) AS c FROM cards").fetchone()
    accounts_row = store.conn.execute("SELECT COUNT(*) AS c FROM accounts").fetchone()
    data = {
        "version": config.VERSION,
        "stats": stats,
        "queues": {
            "active": len(runner.active),
            "concurrency": store.get_setting("concurrency", "1"),
        },
        "proxies": {
            "total": int(row["total"] or 0),
            "healthy": int(row["healthy"] or 0),
            "checked": int(row["checked"] or 0),
        },
        "accounts": int(accounts_row["c"] or 0),
        "cards": int(cards_row["c"] or 0),
        "events": store.recent_activity(15),
        "running": list(runner.active.values()),
        "initial_password": store.get_setting("admin_password_initial") or "",
        "modules": module_status(),
    }
    _OVERVIEW_CACHE.update({"at": now, "data": data})
    return data


def module_status() -> dict:
    missing = []
    for key, path in config.PROCESSORS.items():
        if not Path(path).exists():
            missing.append({"domain": key, "path": str(path)})
    return {
        "root": str(config.MODULES_DIR),
        "missing": missing,
        "proxy_config": proxy_config.read_config().get("proxy_pool", {}).get("username_template", ""),
        "ready": not missing,
    }


# ------------------------------------------------------------------ 业务域
@app.get("/api/domains")
def api_domains(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return {"domains": domains.domain_catalog(),
            "countries": domains.COUNTRY_OPTIONS,
            "business_units": domains.BUSINESS_STANDARD_UNIT_MINOR,
            "upgrade_net": domains.UPGRADE_PLAN_NET_MINOR,
            "codex_unit": domains.CODEX_CREDIT_UNIT_MINOR}


@app.post("/api/authorize")
def api_authorize(payload: dict = Body(...), paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    domain = str(payload.get("domain") or "")
    params = payload.get("params") or {}
    out = domains.authorize_preview(domain, params)
    # 自动国家（pending）此时还没有币种，估不出开卡额度，跳过而不是报一条假错误
    if out.get("ok") and not out.get("pending"):
        try:
            out["card_estimate"] = fx.card_amount(int(out["minor"]), str(out["currency"]),
                                                  settings=store.all_settings())
        except Exception as exc:  # noqa: BLE001 - 估算失败不影响护栏结果
            out["card_estimate"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return out


# ------------------------------------------------------------------ 任务
_ALREADY_SUBSCRIBED_PLANS = ("plus", "pro", "pro_5", "pro5", "business", "team", "enterprise")


def _mark_turb_account_state(email: str, state: str, note: str) -> None:
    """把账号体检结论写回 turb 库。

    `pick_usable_accounts` 与 `pool_maintainer` 都以 turb 的 `plan_state` 为
    权威判据，所以这里写一次，后续选号就会自动跳过这个账号。
    """
    if not email or not state:
        return
    try:
        import sqlite3  # noqa: PLC0415

        db = Path(config.TURB_ROOT) / "turb.sqlite3"
        if not db.is_file():
            return
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        conn = sqlite3.connect(str(db), timeout=20)
        try:
            row = conn.execute("select id, payload from accounts where email=?",
                               (email,)).fetchone()
            if not row:
                return
            try:
                payload = json.loads(row[1] or "{}")
            except ValueError:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            if str(payload.get("plan_state") or "") == state:
                return
            payload["plan_state"] = state
            payload["plan_checked_at"] = now
            payload["plan_error"] = note[:200]
            conn.execute("update accounts set payload=?, updated_at=? where id=?",
                         (json.dumps(payload, ensure_ascii=False), now, int(row[0])))
            conn.commit()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - 回写失败不该影响建单
        pass


def _precheck_account(session_json: str, reason: str) -> dict:
    """建单前的只读账号体检，返回 ``{"state", "plan", "detail"}``。

    state 取值：
      ``""``              没查出问题；**探测本身出问题时也返回空串**
      ``"subscribed"``    账号已有生效订阅 —— 建单必被拒
      ``"token_invalid"`` AT 已撤销，且用 sessionToken 也换不回来

    为什么要有这一层：账号失效有两种，一种能在任务里被修复（AT 过期、ST 还
    能换回来），另一种不能（AT 被服务端撤销，NextAuth 返回的还是同一份死快照）。
    后者如果放过去，任务会在 refresh 阶段失败，白占一次任务与并发名额。

    判定要严格，宁可放过不可误杀：
      * 只有 401/403 才进入死号判定，其它状态码一律放行；
      * 用 ST 刷新后：新 AT 与旧 AT **字节相同**（说明拿回的还是同一份死快照）
        或重探仍 401/403，才判 `token_invalid`；
      * ST 缺失、刷新失败、网络异常一律返回空串，交给 processor 的
        validate_session 走完整判定 —— 探测这一层不越权判死。
    """
    import base64  # noqa: PLC0415
    import urllib.error  # noqa: PLC0415
    import urllib.request  # noqa: PLC0415
    import uuid  # noqa: PLC0415

    try:
        acct = json.loads(session_json) if isinstance(session_json, str) else (session_json or {})
        at = str((acct or {}).get("accessToken") or "")
        if not at.startswith("eyJ"):
            return {"state": "", "plan": "", "detail": "无有效 AT，交给处理器判定"}
        acc_id = ""
        try:
            seg = at.split(".")[1]
            seg += "=" * (-len(seg) % 4)
            jwt = json.loads(base64.urlsafe_b64decode(seg))
            acc_id = str((jwt.get("https://api.openai.com/auth") or {})
                         .get("chatgpt_account_id") or "")
        except Exception:  # noqa: BLE001 - 解不开 JWT 就不带该头
            acc_id = ""

        proxy = ""
        try:
            proxy = runner.fresh_pay_proxy() or ""
        except Exception:  # noqa: BLE001
            proxy = ""
        if not proxy:
            try:
                proxy = runner.assign_proxy("") or ""
                proxy = str(proxy.get("url") or "") if isinstance(proxy, dict) else str(proxy or "")
            except Exception:  # noqa: BLE001
                proxy = ""

        headers = {
            "authorization": "Bearer " + at,
            "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                           "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"),
            "Accept": "application/json, text/plain, */*",
            "Referer": "https://chatgpt.com/",
            "oai-language": "en-US",
            "oai-client-version": "prod-58d038eb4b2279a0c3bbab22bdb23e3e5bc9ac56",
            "oai-client-build-number": "10211443",
        }
        if acc_id:
            headers["chatgpt-account-id"] = acc_id

        url = "https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27"

        def _probe(token: str) -> tuple[int, str]:
            h = dict(headers)
            h["authorization"] = "Bearer " + token
            req = urllib.request.Request(url, headers=h)
            op = urllib.request.build_opener()
            if proxy:
                op = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
            try:
                with op.open(req, timeout=15) as resp:
                    return int(getattr(resp, "status", 200) or 200), resp.read().decode(errors="replace")
            except urllib.error.HTTPError as exc:
                body = ""
                try:
                    body = exc.read().decode(errors="replace")
                except Exception:  # noqa: BLE001
                    body = ""
                return int(getattr(exc, "code", 0) or 0), body
            except Exception:  # noqa: BLE001 - 传输问题交给调用方放行
                return 0, ""

        code, body = _probe(at)
        if code in (401, 403):
            # AT 过期和"账号已废"必须分开：前者 ST 还能换回来，直接判死会把好号
            # 挡在门外。用 sessionToken 走一次 NextAuth 刷新再判。
            st = str((acct or {}).get("sessionToken") or "")
            fresh = ""
            if st:
                try:
                    ref = urllib.request.Request(
                        "https://chatgpt.com/api/auth/session?refresh=true&reason=token_expired"
                        "&method=GET&path=/backend-api/payments/checkout",
                        headers={
                            "User-Agent": headers["User-Agent"],
                            "Accept": "application/json, text/plain, */*",
                            "Referer": "https://chatgpt.com/",
                            "Cookie": "__Secure-next-auth.session-token=%s" % st,
                            "oai-device-id": uuid.uuid4().hex,
                            "oai-language": "en-US",
                        })
                    op = urllib.request.build_opener()
                    if proxy:
                        op = urllib.request.build_opener(
                            urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
                    with op.open(ref, timeout=15) as resp:
                        fresh = str((json.loads(resp.read().decode(errors="replace")) or {})
                                    .get("accessToken") or "")
                except Exception:  # noqa: BLE001 - 刷新失败就按后面逻辑处理
                    fresh = ""
            if fresh and fresh != at:
                code, body = _probe(fresh)
                if code not in (401, 403) and body.strip():
                    # 换到新 AT 后能读了：账号没死，只是 AT 过期
                    pass
                else:
                    store.log_event("", "建单前体检：账号凭证已失效（刷新后仍被拒，%s）" % reason, "warn")
                    return {"state": "token_invalid", "plan": "",
                            "detail": "刷新后仍 401/403"}
            elif fresh and fresh == at:
                # NextAuth 返回的是同一份已死快照：AT 被撤销后它照样 200，
                # 但 body 里的 token 与刚被拒的字节相同，重试与换代理都救不回来。
                store.log_event("", "建单前体检：账号凭证已失效（刷新返回同一份死快照，%s）" % reason, "warn")
                return {"state": "token_invalid", "plan": "",
                        "detail": "刷新返回同一份快照"}
            else:
                # 拿不到 ST 或刷新失败：不越权判死，交给 processor
                return {"state": "", "plan": "", "detail": "无法刷新验证，交给处理器"}

        try:
            data = json.loads(body)
        except Exception:  # noqa: BLE001
            return {"state": "", "plan": "", "detail": "响应非 JSON"}
        plans = []
        for _aid, node in (data.get("accounts") or {}).items():
            acc = (node or {}).get("account") or {}
            plan = str(acc.get("plan_type") or "").strip().lower()
            if plan:
                plans.append(plan)
        for plan in plans:
            if plan in _ALREADY_SUBSCRIBED_PLANS:
                store.log_event("", "建单前体检：账号已订阅 %s（%s）" % (plan, reason), "info")
                return {"state": "subscribed", "plan": plan, "detail": ""}
        return {"state": "", "plan": "", "detail": ""}
    except Exception as exc:  # noqa: BLE001 - 体检整体失败不影响建单
        try:
            store.log_event("", "建单前体检异常，按原流程继续：%s: %s"
                            % (type(exc).__name__, str(exc)[:120]), "warn")
        except Exception:  # noqa: BLE001
            pass
        return {"state": "", "plan": "", "detail": ""}


def _find_reusable_card(min_amount: float = 0.0, limit: int = 8,
                        scan_cache: dict | None = None
                        ) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """从本地卡库找一张卡台侧「激活 + 从未刷过」的卡复用。

    为什么值得做：开卡时付的 `open_card_extra_usd`（默认 10 USD）在销卡时
    **不退**，而支付失败（风控 / 传输层断开）几乎都是一次都没刷到卡就结束了。
    于是每失败重试一次就白烧 10 USD，余额被手续费吃光——这正是 2026-10-15
    卡台余额从 137.93 掉到 7.38 的全部原因。把上一轮没用掉的卡接着用，这笔钱
    就省下来了。

    代价是要问卡台才能知道 useTime（本地 cards 表没有状态字段），所以只扫最近
    limit 张：够覆盖失败重试的场景，又不会把每次支付拖长几十秒。
    """
    try:
        client = card_client()
    except Exception as exc:  # noqa: BLE001
        try:
            store.log_event("", "复用卡探测跳过：卡台客户端不可用 %s" % type(exc).__name__, "warn")
        except Exception:  # noqa: BLE001
            pass
        return None

    limit = max(1, min(20, int(limit)))
    try:
        rows = store.list_cards()[:limit]
    except Exception:  # noqa: BLE001
        return None

    # 本地占用表：卡台的 status/useTime 有明显延迟（实测一张卡刚被刷过、
    # 2.8 秒后再查仍显示 useTime=0），只靠卡台会让并发提交拿到同一张卡。
    # 2026-10-15 实测：JuliePorter 与 AndreaMiller 两个账号隔着 2.8 秒复用
    # 同一张 536489******5118，后者立刻被要求 3DS（CONFIRM_REQUIRES_ACTION）。
    #
    # 判定用 has_payment_intent 而不是任务状态：只有"卡确实被提交给 Stripe"
    # 才叫占用。SENTINEL_UNAVAILABLE / CHECKOUT_RISK_BLOCKED 这类停在前置步骤的
    # 失败根本没碰卡，那些卡面值完好，继续参与复用才对。
    busy: set[str] = set()
    try:
        import time as _time
        cutoff = _time.time() - 3600
        for row in store.conn.execute(
            "SELECT card_masked, status, outcome_detail FROM tasks WHERE created_at > ?",
            (cutoff,),
        ).fetchall():
            masked = str(row["card_masked"] or "")
            if not masked:
                continue
            status = str(row["status"] or "")
            # ① 活跃任务无条件占用。原判据只看 has_payment_intent，而排队中/
            #    执行中的任务 outcome_detail 还是空的，判不出来 —— 并发的另一个
            #    任务就趁这个窗口拿走了同一张卡。实测 2026-10-16 01:58：卡
            #    536489******1891 在 20 秒内被 4 个任务共用，只有第一单
            #    OK_PAID，其余接连 CARD_GENERIC_DECLINE / CONFIRM_REQUIRES_ACTION
            #    / CARD_DECLINED。
            if status in ("queued", "running"):
                busy.add(masked)
                continue
            # ② 已终结的任务：仍然只在"卡确实被提交给 Stripe"时占用。
            #    SENTINEL_UNAVAILABLE / CHECKOUT_RISK_BLOCKED 这类停在前置步骤的
            #    失败根本没碰卡，卡面值完好，继续参与复用才对。
            try:
                detail = json.loads(row["outcome_detail"]) if row["outcome_detail"] else {}
            except (TypeError, ValueError):
                detail = {}
            if isinstance(detail, dict) and detail.get("has_payment_intent"):
                busy.add(masked)
    except Exception:  # noqa: BLE001 - 查不到占用表就退回纯卡台判定
        busy = set()

    cache = scan_cache if isinstance(scan_cache, dict) else {}
    for row in rows:
        if str(row.get("masked") or "") in busy:
            continue          # 已被活跃任务占用，跳过去看下一张
        note = str(row.get("note") or "")
        match = re.search(r"orderNo=([A-Za-z0-9]+)", note)
        if not match:
            continue
        order_no = match.group(1)
        if order_no in cache:          # 本次提交已经问过卡台了，别重复查
            continue
        cache[order_no] = True
        try:
            out = card_client().query_card(order_no)
        except Exception:  # noqa: BLE001
            continue
        data = cardplatform._maybe_json(out.get("data"))
        if not isinstance(data, dict):
            continue
        # 必须是：激活(1) + 一次都没刷过(useTime=0) + 未锁
        if str(data.get("status")) != "1":
            continue
        use_time = str(data.get("useTime") if data.get("useTime") is not None else "0")
        if use_time.strip() not in ("0", ""):
            continue
        if str(data.get("isLocked") or "0") != "0":
            continue
        # 面值要够这次支付，否则刷到一半余额不足反而更麻烦
        try:
            amount = float(data.get("cardAmount") or 0)
        except (TypeError, ValueError):
            amount = 0.0
        if min_amount and amount and amount < float(min_amount):
            continue
        # 有效期不能已经过了
        month, year = cardplatform.parse_validity(str(data.get("validityDate") or ""))
        if not month or not year:
            continue
        now = time.localtime()
        if (int(year), int(month)) < (now.tm_year, now.tm_mon):
            continue
        try:
            number = cipher.open(row["number_enc"])
            cvv = cipher.open(row["cvv_enc"])
        except Exception:  # noqa: BLE001
            continue
        if not number or not cvv:
            continue
        try:
            store.log_event("", "复用未使用的卡 #%s %s（orderNo=%s，useTime=0）"
                            % (row["id"], row.get("masked") or "", order_no), "info")
        except Exception:  # noqa: BLE001
            pass
        return (
            {"cardNumber": number, "expMonth": int(month), "expYear": int(year), "cvv": cvv},
            {"card_id": int(row["id"]), "card_order_no": order_no,
             "card_masked": row.get("masked") or "", "card_calc": {},
             "card_reused": True},
        )
    return None


def _normalize_proxy_url(raw: str) -> str:
    """把手填的代理整理成 httpx 能直接用的 URL。

    兼容 Clash / V2Ray 一类导出的写法：
        socks://<base64(user:pass)>@host:port#节点名

    这一步必须做，否则：
      * 下游按 host:port 切端口时会把 #节点名 一起带进去，
        实测 ValueError: invalid literal for int() with base 10: '1080#JP-SOCKS5'；
      * httpx 不认 socks:// 这个 scheme；
      * Clash 的用户名是 base64(user:pass)，不解码则认证必失败。
    """
    text = str(raw or "").strip()
    if not text:
        return ""

    # 1) 去掉 #节点名 / ?query —— 代理 URL 只需要 scheme://auth@host:port
    text = text.split("#", 1)[0].split("?", 1)[0].strip()
    if "://" not in text:
        text = "socks5h://" + text
    scheme, _, rest = text.partition("://")
    scheme = scheme.strip().lower()

    # 2) 代理 URL 不带路径
    if "/" in rest:
        rest = rest.split("/", 1)[0]

    # 3) scheme 归一化：httpx 只认 http / socks5 / socks5h
    if scheme in ("socks", "socks4", "socks5", "socks5h"):
        scheme = "socks5h"          # DNS 交给代理端解析，避免本机解析暴露
    elif scheme in ("http", "https"):
        scheme = "http"
    else:
        scheme = "socks5h"

    # 4) base64 用户名还原成 user:pass
    if "@" in rest:
        cred, _, host_port = rest.rpartition("@")
        if cred and ":" not in cred:
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    decoded = decoder(cred + "=" * (-len(cred) % 4)).decode("utf-8")
                except Exception:  # noqa: BLE001
                    continue
                if ":" in decoded:
                    user, _, pwd = decoded.partition(":")
                    cred = "%s:%s" % (quote(user, safe=""), quote(pwd, safe=""))
                    break
        rest = ("%s@%s" % (cred, host_port)) if cred else host_port

    return "%s://%s" % (scheme, rest)


def _open_card_for_task(domain: str, params: dict[str, Any], task_id: str,
                        holder_name: str = "") -> tuple[dict[str, Any], dict[str, Any]]:
    """按汇率开一张卡台卡并写入卡库，返回 (卡字段, 元数据)。

    额度规则：`授权金额 ÷ 汇率 × 缓冲 + 固定余量(U)`——默认缓冲 1、
    固定加 10 美元，即用户要求的"汇率换算后再加 10U"。
    """
    quote = domains.authorize_preview(domain, params)
    if not quote.get("ok"):
        raise HTTPException(status_code=400,
                            detail=f"自动开卡被护栏拦截：{quote.get('error')}")
    settings = store.all_settings()
    calc = fx.card_amount(int(quote["minor"]), str(quote["currency"]), settings=settings)
    if not calc.get("ok"):
        raise HTTPException(status_code=400, detail=f"自动开卡额度计算失败：{calc.get('error')}")

    if store.get_setting("open_card_dry_run", "0") == "1":
        # 演练模式：只算钱、不真开卡，用于核对汇率与额度规则
        store.log_event(task_id, f"[演练] 应开卡 {calc['amount']} {calc['currency']}｜{calc['note']}", "info")
        return (
            {"cardNumber": "4111111111111111", "expMonth": 12, "expYear": 2030, "cvv": "123"},
            {"card_id": None, "card_order_no": "", "card_masked": "演练卡(未真实开卡)",
             "card_calc": calc},
        )

    out = card_client().create_card(amount=str(calc["amount"]), currency=str(calc["currency"]),
                                   bill_currency=store.get_setting("card_bill_currency", "USD"),
                                   remark=f"{domain} {task_id}"[:100],
                                   order_guest=holder_name)
    data = cardplatform._maybe_json(out.get("data"))
    if not out.get("ok") or not isinstance(data, dict) or not data.get("cardNo"):
        raise HTTPException(status_code=502,
                            detail=f"卡台开卡失败：{out.get('code')} {out.get('msg')}")
    month, year = cardplatform.parse_validity(data.get("validityDate") or "")
    order_no = str(data.get("orderNo") or "")
    masked = cardplatform._mask(str(data["cardNo"]))
    card_id = store.add_card(
        label=f"CARD 自动 {calc['currency']} {order_no[-6:]}",
        number_enc=cipher.seal(str(data["cardNo"])),
        masked=masked, exp_month=month, exp_year=year,
        cvv_enc=cipher.seal(str(data.get("cvvPassword") or "")),
        holder=holder_name or names.random_holder(),
        note=f"card orderNo={order_no} {calc['note']}",
    )
    store.log_event(task_id, f"按汇率开卡 #{card_id} {masked} → {calc['amount']} {calc['currency']}"
                             f"（{calc['note']}）", "info")
    return (
        {
            "cardNumber": str(data["cardNo"]),
            "expMonth": int(month),
            "expYear": int(year),
            "cvv": str(data.get("cvvPassword") or ""),
        },
        {"card_id": card_id, "card_order_no": order_no, "card_masked": masked,
         "card_calc": calc},
    )


def _build_payload(domain: str, params: dict[str, Any]) -> tuple[dict[str, Any], str, dict[str, Any]]:
    spec = domains.DOMAINS.get(domain)
    if spec is None:
        raise HTTPException(status_code=400, detail=f"未知业务域 {domain}")
    error = spec.guard(params) if spec.guard else ""
    if error:
        raise HTTPException(status_code=400, detail=error)

    # 注册域：不需要账号 session 与支付卡；出口由静态 socks5 池分配，未启用时交给注册子系统自选
    if spec.queue == "register":
        task_id = domains.new_task_id()
        all_settings = store.all_settings()
        payload = spec.build(params, {"task_id": task_id, "session_json": "",
                                      "card_fields": {}, "store": store,
                                      "settings": all_settings,
                                      "static_entries": _static_entries_from_proxies()})
        payload.update({
            "task_id": task_id, "queue": spec.queue, "processor_type": "turb_register",
            "task_status": "submitted", "__queue": spec.queue,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        })
        static_note = str(payload.pop("static_proxy_note", "") or "")
        static_error = str(payload.pop("static_proxy_error", "") or "")
        if static_error:
            # 选了专线却没条件走专线：直接拒绝，不静默用动态出口顶替
            raise HTTPException(status_code=400, detail=static_error)
        summary = f"注册 {payload.get('count', 1)} 个 ChatGPT 账号（{payload.get('email_source') or '默认邮箱源'}）"
        if static_note:
            summary += f" · 静态出口 {static_note}"
        return payload, summary, {"proxy_id": None,
                                  "proxy_label": static_note or "注册子系统自选",
                                  "proxy_masked": "", "proxy_exit_ip": "",
                                  "card_id": None, "card_order_no": "", "card_masked": "",
                                  "card_calc": {}}

    account_row = None
    if params.get("account_id"):
        account_row = store.get_account(int(params["account_id"]))
        if not account_row:
            raise HTTPException(status_code=400, detail="账号不存在")
    session_json = params.get("session_json") or ""
    if account_row:
        session_json = cipher.open(account_row["session_enc"]) or session_json
    if not session_json:
        raise HTTPException(status_code=400, detail="缺少账号 session（选择账号或直接粘贴 JSON）")
    try:
        json.loads(session_json)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"session JSON 解析失败: {exc}") from exc

    task_id = domains.new_task_id()
    # 账单国家在卡/姓名解析之前就要确定（随机姓名按国家取名）。
    # billing_country=auto 时顺序反过来：先挑一条出口，再按出口所在国家决定账单国家与币种，
    # 只在这三个支持币种的国家里选，避免出口落在 JP/US 时既没有金额表也没有汇率。
    _country_param = str(params.get("billing_country") or "").strip()
    _auto_country = _country_param.lower() == "auto"
    _preassigned_proxy: dict[str, Any] | None = None
    if _auto_country:
        _supported = [c.upper() for c in domains.SUBSCRIBE_CURRENCY]
        _healthy_countries = {
            str(row.get("country") or "").upper()
            for row in store.list_proxies(limit=1000)
            if str(row.get("status") or "") == "healthy"
        } & set(_supported)
        _candidates = sorted(_healthy_countries) or list(_supported)
        random.shuffle(_candidates)
        # 先按域护栏过滤：PLUS 只支持 PH 这类约束要在占出口之前就排除掉，
        # 否则会白白消耗一条不能用国家的出口。
        _usable: list[str] = []
        for _candidate in _candidates:
            if spec.guard:
                _err = spec.guard({**params, "billing_country": _candidate.lower()})
                if _err:
                    continue
            _usable.append(_candidate)
        if not _usable:
            raise HTTPException(
                status_code=400,
                detail="账单国家选了「自动」，但出口池里可用的国家都不被当前业务域接受"
                       "（例如 PLUS 仅支持 PH、GO 支持 PH/EG）。请换套餐或改手工指定国家。")
        for _candidate in _usable:
            _meta_try = runner.assign_proxy(_candidate)
            if _meta_try:
                _preassigned_proxy = _meta_try
                country = _candidate
                break
        else:
            raise HTTPException(
                status_code=400,
                detail="账单国家选了「自动」，但出口池里 PH / EG / CL 三地都没有可用出口。"
                       "请先在「出口代理」页生成或添加出口，或改为手工指定国家。")
        store.log_event("", f"账单国家自动匹配：出口 {country} → {country}"
                            f"（{domains.SUBSCRIBE_CURRENCY.get(country.lower(), '')}）", "info")
    else:
        country = (_country_param or store.get_setting("default_country", "ph")).upper()
    # 让下游域按最终国家算金额/币种/随机姓名
    params["billing_country"] = country.lower()
    holder_name = str(params.get("bill_name") or "").strip()

    # 账号体检必须在**所有**用卡路径之前。手动建单最常用的两条路径是
    # 「指定已有卡（card_id）」和「手输卡号」，原先它们完全没有体检 —— 账号
    # 已订阅或凭证已死时照样下单，一路跑到 processor 才失败，白占一次任务与
    # 并发名额（若走自动开卡还要白付 10 USD 手续费）。体检对所有域生效。
    _check = _precheck_account(session_json, "%s/%s" % (domain, task_id))
    _check_state = str(_check.get("state") or "")
    # upgrade 域的用途恰恰是给「已有订阅」的账号补差价升级（plus → pro20 等），
    # 与这里「已有订阅不许下单」的防重复购买逻辑冲突，必须放行。
    # 放行是安全的：upgrade 处理器自己会比对 current_plan 与目标套餐，
    # 已不低于目标时返回 UPGRADE_NOT_ELIGIBLE，不会重复扣款。
    UPGRADE_ALLOW_SUBSCRIBED = str(domain or "").startswith("upgrade")
    if _check_state == "subscribed" and not UPGRADE_ALLOW_SUBSCRIBED:
        raise HTTPException(
            status_code=409,
            detail="账号已有 %s 订阅，本次未下单。同一账号重复下单必然被拒，"
                   "如需再次购买请先在账号侧取消现有订阅。" % str(_check.get("plan") or "生效"))
    if _check_state == "token_invalid":
        try:
            _email = str((json.loads(session_json) or {}).get("user", {}).get("email") or "")
        except Exception:  # noqa: BLE001
            _email = ""
        _mark_turb_account_state(_email, "token_invalid",
                                 "建单前体检：%s" % str(_check.get("detail") or ""))
        raise HTTPException(
            status_code=409,
            detail="账号登录凭证已失效（AT 已被服务端撤销，用 sessionToken 刷新后仍无效），"
                   "请重新登录该账号获取新的 session 后再提交。")

    card_fields: dict[str, Any] = {}
    card_meta: dict[str, Any] = {"card_id": None, "card_order_no": "", "card_masked": ""}
    if params.get("card_id"):
        card_row = store.get_card(int(params["card_id"]))
        if not card_row:
            raise HTTPException(status_code=400, detail="卡不存在")
        card_fields = {
            "cardNumber": cipher.open(card_row["number_enc"]),
            "expMonth": int(card_row["exp_month"]),
            "expYear": int(card_row["exp_year"]),
            "cvv": cipher.open(card_row["cvv_enc"]),
        }
        card_meta["card_id"] = int(card_row["id"])
        card_meta["card_masked"] = card_row.get("masked") or ""
        match = re.search(r"orderNo=([A-Za-z0-9]+)", str(card_row.get("note") or ""))
        if match:
            card_meta["card_order_no"] = match.group(1)
        holder_name = holder_name or str(card_row.get("holder") or "").strip()
    elif params.get("card_number"):
        digits = "".join(ch for ch in str(params["card_number"]) if ch.isdigit())
        if len(digits) < 13:
            raise HTTPException(status_code=400, detail="卡号位数不足")
        card_fields = {
            "cardNumber": digits,
            "expMonth": int(params.get("exp_month") or 0),
            "expYear": int(params.get("exp_year") or 0),
            "cvv": str(params.get("cvv") or ""),
        }
    elif params.get("auto_open_card") or store.get_setting("auto_open_card", "0") == "1":
        holder_name = holder_name or names.random_name(country)
        # 账号体检已提到所有用卡路径之前（见上面 _precheck_account），这里不再重复。
        # 优先复用本地「卡台侧从未刷过」的卡：上一轮失败重试留下的卡面值完好，
        #    直接拿来用，省掉一张新卡的 10 USD 手续费。查不到/不够用才开新卡。
        card_fields = {}
        card_meta = {}
        if (store.get_setting("reuse_unused_card", "1") == "1"
                and not params.get("force_new_card")):
            try:
                _limit = int(store.get_setting("reuse_scan_limit", "8") or 8)
            except (TypeError, ValueError):
                _limit = 8
            # REUSE_MIN_AMOUNT：_find_reusable_card 早就实现了 min_amount 校验，
            # 但这里一直没传，等于关着。后果是价格表改过之后，旧价格开出来的卡
            # （面值偏小）仍会被复用来付更大的金额，刷到一半余额不足 ——
            # 发卡行对欧洲卡更倾向回 requires_action，看起来像要 3DS。
            _min_amount = 0.0
            try:
                _q = domains.authorize_preview(domain, params)
                if _q.get("ok"):
                    _calc = fx.card_amount(int(_q["minor"]), str(_q["currency"]),
                                           settings=store.all_settings())
                    if _calc.get("ok"):
                        _min_amount = float(_calc["amount"])
            except Exception:  # noqa: BLE001 - 算不出来就退回不校验额度
                _min_amount = 0.0
            got = _find_reusable_card(limit=_limit, min_amount=_min_amount)
            if got:
                card_fields, card_meta = got
        if not card_fields:
            card_fields, card_meta = _open_card_for_task(domain, params, task_id, holder_name)
    else:
        # PRICE_FIRST_ALLOW_NOCARD：价格优先模式（pay_price_first=1）下，
        # 正确顺序是「先建单拿真实应付 → 按这个金额开卡 → 回填重跑」。
        # 所以这一轮允许不带卡下发：处理器 preview 拿到差价后返回
        # NEED_CARD_FOR_AMOUNT，控制台再用 tools/price_first_helper.py 按
        # 真实金额开卡并回填。这样开出的卡额度与实付严格匹配，
        # 不会被发卡行按「授权金额/次数超上限」拒掉。
        _pf = (store.get_setting("pay_price_first", "0") == "1")
        _pf_ok = _pf and (domain.startswith("upgrade") or domain == "subscribe")
        if not _pf_ok:
            raise HTTPException(status_code=400, detail="缺少支付卡")
        store.log_event(task_id,
                        f"价格优先：本轮不带卡下发（{domain}），等处理器建单返回真实应付",
                        "info")
        card_fields, card_meta = {}, {"card_calc": {"price_first": True}}
    # PRICE_FIRST_SKIP_CARDCHECK：价格优先模式允许本轮无卡（卡要等真实应付出来再开），
    # 这一层卡号/CVV 校验必须一起放行，否则「先取价后开卡」的闭环根本下发不了。
    _pf_skip = (store.get_setting("pay_price_first", "0") == "1"
                and (domain.startswith("upgrade") or domain == "subscribe")
                and not card_fields)
    if not card_fields.get("cvv") and not _pf_skip:
        raise HTTPException(status_code=400, detail="缺少 CVV")

    # 持卡人姓名不留空：没给就按国家随机生成一个
    if not holder_name:
        holder_name = names.random_name(country)
    params["bill_name"] = holder_name
    card_meta["card_holder"] = holder_name

    # 出口：任务创建时就把出口定下来，任务列表里立刻能看到它匹配到的 IP
    proxy_meta: dict[str, Any] = {"proxy_id": None, "proxy_label": "", "proxy_masked": "",
                                  "proxy_exit_ip": ""}
    _outlet_mode = str(params.pop("outlet_mode", "") or "").strip().lower()
    if _outlet_mode == "static":
        # 与注册的 ip_mode=static 用同一个总闸，避免"建单能选、注册被拒"的不一致
        if not static_ip.enabled(store.all_settings()):
            raise HTTPException(
                status_code=400,
                detail="建单选了静态 IP，但总开关没开（设置项 static_ip_enabled=0）。"
                       "先在「出口代理」页确认静态记录测活通过，再把开关设为 1。")
        # 静态专线：取一条从未被账号用过的出口，写进 __proxy_url 供本次建单使用。
        # 专线不复用——同一 IP 服务两个账号会暴露关联，用完就从可用集里消失。
        _entry, _note = static_ip.allocate(
            store.all_settings(), store.count_bindings_by_host(),
            extra_entries=_static_entries_from_proxies(), exclusive=True,
            country=str(params.get("billing_country") or ""))
        if _entry is None:
            raise HTTPException(status_code=400, detail=f"静态专线不可用：{_note}")
        params["proxy_url"] = _entry.url
        proxy_meta.update({"proxy_label": f"静态 {_entry.host}:{_entry.port}",
                           "proxy_masked": _entry.masked})
        store.log_event("", f"建单指定静态出口 {_entry.masked}（{_note}）", "info")
    elif params.get("proxy_id"):
        row = store.get_proxy(int(params["proxy_id"]))
        if row:
            proxy_meta.update({
                "proxy_id": row["id"], "proxy_label": row.get("label") or "",
                "proxy_masked": f"http://{row['username']}:***@{row['host']}:{row['port']}",
                "proxy_exit_ip": row.get("exit_ip") or "",
            })
    elif _preassigned_proxy is not None:
        # 自动国家时出口已经挑好了，这里直接沿用，不能再按国家重新分配一条
        proxy_meta.update({
            "proxy_id": _preassigned_proxy.get("proxy_id"),
            "proxy_label": _preassigned_proxy.get("label") or "",
            "proxy_masked": _preassigned_proxy.get("masked") or "",
            "proxy_exit_ip": _preassigned_proxy.get("exit_ip") or "",
        })
    elif store.get_setting("auto_proxy", "1") == "1":
        assigned = runner.assign_proxy(country)
        if assigned and assigned.get("proxy_id"):
            proxy_meta.update({
                "proxy_id": assigned["proxy_id"], "proxy_label": assigned.get("label") or "",
                "proxy_masked": assigned.get("masked") or "",
                "proxy_exit_ip": assigned.get("exit_ip") or "",
            })

    ctx = {"task_id": task_id, "session_json": session_json, "card_fields": card_fields}
    payload = spec.build(params, ctx) if spec.build else {}
    payload.update({
        "task_id": task_id,
        "queue": spec.queue,
        "processor_type": {"payment": "dpr_worker_byoc", "codex": "dpr_worker_codex",
                           "upgrade": "dpr_worker_upgrade"}.get(spec.queue, "dpr_worker_byoc"),
        # 调度器要按业务域决定是否给处理器开"价格优先"。plan_type 是套餐名
        # （pro20/plus…），business 才是唯一能靠它区分的，所以显式带 domain。
        "__domain": domain,
        "task_status": "submitted",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "__queue": spec.queue,
    })
    if proxy_meta["proxy_id"]:
        payload["__proxy_id"] = int(proxy_meta["proxy_id"])
    # 记录出口模式，供调度器判断是否忽略注册期绑定
    if _outlet_mode:
        payload["__outlet_mode"] = _outlet_mode
    if params.get("proxy_url"):
        payload["__proxy_url"] = _normalize_proxy_url(params["proxy_url"])
        # PROXY_URL_FORCE：界面上手工填的出口必须赢过注册期绑定。
        # _bound_proxy_for 会从 session_json 的 user.email 回溯 account_ip，
        # 所以手动粘贴 Session 同样会命中绑定 —— 不加这个标记，
        # 用户填了代理也会被静默换成账号注册时的老出口。
        payload["__proxy_url_force"] = True
        # 静态专线来自 outlet_mode=static 的显式选择，是本次账单国家对应的出口。
        # 打上标记，调度器就不会把它当成「没有绑定」而去动态池另取一个。
        if _outlet_mode == "static":
            payload["__outlet_static"] = True
    # 带上账号邮箱：调度器据此查 account_ip，让支付沿用注册时绑定的静态出口
    if account_row:
        payload["__account_email"] = str(account_row.get("email") or "").strip()
    summary = _summarize(spec, payload)
    meta = {**card_meta, **proxy_meta}
    meta["card_calc"] = card_meta.get("card_calc") or {}
    return payload, summary, meta


def _summarize(spec: domains.DomainSpec, payload: dict[str, Any]) -> str:
    parts = [spec.title]
    country = payload.get("billing_country")
    if country:
        parts.append(str(country).upper())
    if spec.key == "business":
        parts.append(f"{payload.get('business_standard_seats')}标准+{payload.get('business_premium_seats')}高级")
    if spec.key == "codex_credit":
        parts.append(f"{payload.get('credit_quantity')} credits")
    parts.append(f"{payload.get('authorized_amount_minor')} {payload.get('authorized_currency')}")
    return " · ".join(parts)


@app.post("/api/tasks")
def api_create_task(payload: dict = Body(...), paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    domain = str(payload.get("domain") or "")
    params = dict(payload.get("params") or {})
    task_payload, summary, meta = _build_payload(domain, params)
    spec = domains.DOMAINS[domain]
    store.create_task(
        task_id=task_payload["task_id"], queue=spec.queue, domain=domain,
        plan_type=task_payload.get("plan_type", ""),
        payload_enc=cipher.seal_json(task_payload),
        summary=summary, status="queued",
        proxy_id=meta.get("proxy_id"),
        proxy_label=meta.get("proxy_label", "") or "",
        proxy_masked=meta.get("proxy_masked", "") or "",
        proxy_exit_ip=meta.get("proxy_exit_ip", "") or "",
        card_id=meta.get("card_id"),
        card_order_no=meta.get("card_order_no", "") or "",
        card_masked=meta.get("card_masked", "") or "",
    )
    store.log_event(task_payload["task_id"],
                    f"任务已创建：{summary}"
                    + (f"｜出口 #{meta['proxy_id']} {meta.get('proxy_exit_ip') or ''}"
                       if meta.get("proxy_id") else "｜未绑定出口")
                    + (f"｜卡 {meta.get('card_masked') or ''}" if meta.get("card_masked") else ""),
                    "info")
    if payload.get("auto_start", True):
        runner.enqueue(task_payload["task_id"])
    return {"ok": True, "task_id": task_payload["task_id"], "summary": summary,
            "proxy": {k: meta.get(k) for k in ("proxy_id", "proxy_label", "proxy_masked", "proxy_exit_ip")},
            "card": {k: meta.get(k) for k in ("card_id", "card_masked", "card_order_no")},
            "card_calc": meta.get("card_calc") or {},
            "auto_cancel_on_success": store.get_setting("auto_cancel_card_on_success", "1") == "1",
            "payload_preview": _redact(task_payload)}


@app.get("/api/tasks")
def api_list_tasks(status: str = "", queue: str = "", search: str = "",
                   limit: int = Query(default=100, le=500), offset: int = 0,
                   paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    rows = store.list_tasks(status=status, queue=queue, limit=limit, offset=offset, search=search)
    return {"tasks": [_task_view(row, full=False) for row in rows],
            "total": store.count_tasks(status=status)}


@app.get("/api/tasks/{task_id}")
def api_task_detail(task_id: str, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    row = store.get_task(task_id)
    if not row:
        raise HTTPException(status_code=404, detail="任务不存在")
    return _task_view(row, full=True)


@app.post("/api/tasks/{task_id}/start")
def api_task_start(task_id: str, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    row = store.get_task(task_id)
    if not row:
        raise HTTPException(status_code=404, detail="任务不存在")
    if row["status"] == "running":
        raise HTTPException(status_code=409, detail="任务正在执行")
    store.update_task(task_id, status="queued", error_code="", outcome_step="",
                      outcome_detail="", exit_code=None, started_at=None, finished_at=None)
    runner.enqueue(task_id)
    store.log_event(task_id, "任务重新入队", "info")
    return {"ok": True}


@app.post("/api/tasks/{task_id}/cancel")
def api_task_cancel(task_id: str, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    runner.cancel(task_id)
    return {"ok": True}


@app.delete("/api/tasks/{task_id}")
def api_task_delete(task_id: str, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    row = store.get_task(task_id)
    if row and row["status"] in {"running", "queued"}:
        # 先停掉再删，避免留下仍在跑的处理器进程
        runner.cancel(task_id)
        time.sleep(0.8)
    store.conn.execute("DELETE FROM tasks WHERE task_id=?", (task_id,))
    store.conn.execute("DELETE FROM events WHERE task_id=?", (task_id,))
    return {"ok": True}


@app.get("/api/tasks/{task_id}/log")
def api_task_log(task_id: str, offset: int = 0, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    row = store.get_task(task_id)
    if not row:
        raise HTTPException(status_code=404, detail="任务不存在")
    path = Path(row.get("log_path") or "")
    if not path.is_file():
        return {"offset": 0, "content": "", "status": row["status"],
                "status_label": STATUS_LABEL.get(row["status"], row["status"])}
    size = path.stat().st_size
    if offset > size:
        offset = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        chunk = fh.read()
    return {"offset": size, "content": chunk, "status": row["status"],
            "status_label": STATUS_LABEL.get(row["status"], row["status"]),
            "finished": row["status"] in ("completed", "failed", "manual_review", "canceled")}


def _redact(payload: dict[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    for key in ("cardNumber", "cvv"):
        if out.get(key):
            out[key] = mask_card(str(out[key])) if key == "cardNumber" else "***"
    if out.get("session_json"):
        try:
            session = json.loads(out["session_json"])
            out["session_json"] = {
                "user": (session.get("user") or {}).get("email", ""),
                "account": (session.get("account") or {}).get("id", ""),
                "accessToken": "***",
                "sessionToken": "***",
            }
        except ValueError:
            out["session_json"] = "***"
    for key in ("__proxy_url", "__proxy_url_force"):
        out.pop(key, None)
    return out


def _task_view(row: dict, *, full: bool) -> dict:
    view = {
        "task_id": row["task_id"],
        "queue": row["queue"],
        "domain": row["domain"],
        "plan_type": row["plan_type"],
        "summary": row["summary"],
        "status": row["status"],
        "status_label": STATUS_LABEL.get(row["status"], row["status"]),
        "error_code": row["error_code"],
        "outcome_step": row["outcome_step"],
        "exit_code": row["exit_code"],
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "duration_ms": row["duration_ms"],
        "proxy_label": row["proxy_label"],
        "proxy_exit_ip": row["proxy_exit_ip"] if "proxy_exit_ip" in row.keys() else "",
        "card_masked": row["card_masked"] if "card_masked" in row.keys() else "",
        "card_order_no": row["card_order_no"] if "card_order_no" in row.keys() else "",
    }
    if full:
        view["outcome_detail"] = row["outcome_detail"]
        result = cipher.open(row.get("result_enc") or "")
        try:
            view["result"] = json.loads(result) if result else {}
        except ValueError:
            view["result"] = {"raw": result}
        view["payload"] = _redact(cipher.open_json(row.get("payload_enc") or "", {}))
        view["events"] = store.list_events(row["task_id"], limit=60)
        journal = config.JOURNAL_DIR / f"{row['task_id']}.json"
        if journal.is_file():
            try:
                view["journal"] = json.loads(journal.read_text(encoding="utf-8"))
            except ValueError:
                view["journal"] = {}
    return view


@app.get("/api/tasks/{task_id}/stream")
def api_task_stream(task_id: str, paycore_session: str | None = Cookie(default=None)):
    """SSE 日志流：把处理器输出推给浏览器，替代 1 秒一轮的轮询。"""
    require_session(paycore_session)
    row = store.get_task(task_id)
    if not row:
        raise HTTPException(status_code=404, detail="任务不存在")
    log_path = Path(row.get("log_path") or "")
    terminal = {"completed", "failed", "manual_review", "canceled"}

    def event(name: str, payload: dict[str, Any]) -> str:
        return f"event: {name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"

    def generate():
        offset = 0
        idle = 0
        yield "retry: 4000\n\n"
        while True:
            current = store.get_task(task_id)
            status = (current or {}).get("status", "unknown")
            if log_path.is_file():
                try:
                    size = log_path.stat().st_size
                except OSError:
                    size = offset
                if size > offset:
                    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(offset)
                        chunk = fh.read()
                    offset = size
                    for line in chunk.split("\n"):
                        if line.strip() or line == "":
                            yield event("log", {"line": line, "offset": offset})
                    idle = 0
                else:
                    idle += 1
            else:
                idle += 1
            if idle % 5 == 0:
                yield event("status", {"status": status})
            if status in terminal and idle >= 2:
                yield event("done", {"status": status})
                return
            if idle > 600:  # 十分钟无输出，收摊，前端会回退到轮询
                yield event("done", {"status": status, "reason": "idle_timeout"})
                return
            time.sleep(0.8)

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-store",
                                      "X-Accel-Buffering": "no",
                                      "Connection": "keep-alive"})


# ------------------------------------------------------------------ 出口
@app.get("/api/proxies")
def api_proxies(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    rows = store.list_proxies(limit=1000)
    return {"proxies": [_proxy_view(row) for row in rows],
            "gateway": {
                "host": store.get_setting("pgw_gateway_host", ""),
                "port": store.get_setting("pgw_gateway_port", ""),
                "username": store.get_setting("pgw_username", ""),
                "password_set": bool(store.get_setting("pgw_password", "")),
                "token_set": bool(store.get_setting("pgw_dev_token", "")),
            },
            "config_file": proxy_config.read_config().get("proxy_pool", {}).get("username_template", "")}


def _proxy_view(row: dict) -> dict:
    # 静态出口是 socks5，不能按 http 展示，否则界面误导人以为配置错了
    scheme = "http"
    if str(row.get("kind") or "") == "static":
        entry = static_ip.parse_line(cipher.open(row.get("url_enc") or "") or "")
        scheme = entry.scheme if entry is not None else "socks5h"
    return {
        "id": row["id"],
        "label": row["label"],
        "kind": row["kind"],
        "scheme": scheme,
        "country": row["country"],
        "city": row["city"],
        "sid": row["sid"],
        "sticky_minutes": row["sticky_minutes"],
        "rotate": bool(row["rotate"]),
        "host": row["host"],
        "port": row["port"],
        "username": row["username"],
        "masked": f"{scheme}://{row['username']}:***@{row['host']}:{row['port']}",
        "status": row["status"],
        "exit_ip": row["exit_ip"],
        "exit_country": row["exit_country"],
        "exit_org": row["exit_org"],
        "latency_ms": row["latency_ms"],
        "last_error": row["last_error"],
        "checked_at": row["checked_at"],
    }


def _static_entries_from_proxies() -> list:
    """出口代理页里 kind=static 且测活通过的记录，作为静态池的一部分。

    这样用户在「出口代理」页直接添加 socks5 就能用，不必再去设置页粘贴文本。
    """
    out = []
    try:
        for row in store.list_proxies(limit=1000):
            if str(row.get("kind") or "") != "static":
                continue
            if str(row.get("status") or "") != "healthy":
                continue
            url = cipher.open(row.get("url_enc") or "") or ""
            entry = static_ip.parse_line(url)
            if entry is not None:
                # 带上国家，供 allocate 按账单国家过滤。
                # StaticProxy 是 frozen dataclass，只能通过 replace 构造新实例。
                try:
                    from dataclasses import replace as _dc_replace
                    entry = _dc_replace(
                        entry, country=str(row.get("country") or "").strip().upper())
                except Exception:  # noqa: BLE001
                    pass
                out.append(entry)
    except Exception:  # noqa: BLE001 - 池读取失败不能影响建档
        return []
    return out


@app.post("/api/proxies")
def api_proxy_create(payload: dict = Body(default=None),
                     paycore_session: str | None = Cookie(default=None)) -> dict:
    """手动添加一条固定出口（socks5 / socks5h）。加完立即可用于静态专线。"""
    require_session(paycore_session)
    data = payload or {}
    raw = str(data.get("url") or data.get("proxy") or "").strip()
    entry = static_ip.parse_line(raw)
    if entry is None:
        raise HTTPException(
            status_code=400,
            detail="无法解析这条代理，支持 socks5://u:p@host:port 或 host:port:user:pass")
    for row in store.list_proxies(limit=1000):
        if (str(row.get("host") or "") == entry.host
                and int(row.get("port") or 0) == entry.port):
            raise HTTPException(status_code=400,
                                detail=f"这条出口已存在（#{row['id']} {row.get('label') or ''}）")
    label = str(data.get("label") or "").strip() or f"静态 {entry.host}:{entry.port}"
    country = str(data.get("country") or "").strip().upper()
    proxy_id = store.add_proxy(
        label=label, kind="static", country=country,
        host=entry.host, port=entry.port, username=entry.username,
        password_enc=cipher.seal(entry.password), url_enc=cipher.seal(entry.url),
        status="unknown", rotate=0, sticky_minutes=0,
    )
    try:
        probe = probe_proxy(entry.url, timeout=20, attempts=1) or {}
    except Exception as exc:  # noqa: BLE001 - 测活失败也要把记录留下
        probe = {"error": f"{type(exc).__name__}: {exc}"}
    if probe.get("ip"):
        store.update_proxy(proxy_id, status="healthy", exit_ip=str(probe.get("ip") or ""),
                           exit_country=str(probe.get("country") or ""),
                           exit_org=str(probe.get("org") or ""),
                           latency_ms=int(probe.get("latency_ms") or 0),
                           last_error="", checked_at=time.time())
        store.log_event("", f"添加静态出口 #{proxy_id} {entry.masked} → {probe.get('ip')}", "info")
    else:
        store.update_proxy(proxy_id, status="dead", checked_at=time.time(),
                           last_error=str(probe.get("error") or "测活未返回出口 IP")[:200])
        store.log_event("", f"添加静态出口 #{proxy_id} {entry.masked} 测活失败", "warn")
    return {"proxy_id": proxy_id, "kind": "static", "masked": entry.masked,
            "status": "healthy" if probe.get("ip") else "dead", "probe": probe}


@app.post("/api/proxies/generate")
def api_proxy_generate(payload: dict = Body(default={}),
                       paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    client = client_for(store)
    if not client.username:
        raise HTTPException(status_code=400, detail="请先在设置里填写 ProxyGateway 账号")
    country = str(payload.get("country") or store.get_setting("default_country", "ph")).upper()
    sticky = int(payload.get("sticky_minutes") or store.get_setting("default_sticky_minutes", "5") or 5)
    rotate = bool(payload.get("rotate"))
    city = str(payload.get("city") or "").strip() or None
    endpoint = client.endpoint(country=country, city=city, sticky_minutes=sticky,
                               rotate=rotate, label=str(payload.get("label") or "") or
                               f"{country} {'轮换' if rotate else f'粘性{sticky}m'}")
    proxy_id = store.add_proxy(
        label=endpoint.label, kind="userpass", country=country, city=city or "",
        sid=endpoint.sid, sticky_minutes=0 if rotate else sticky, rotate=1 if rotate else 0,
        url_enc=cipher.seal(endpoint.url), host=endpoint.host, port=endpoint.port,
        username=endpoint.username, password_enc=cipher.seal(endpoint.password),
        status="unknown",
    )
    store.log_event("", f"生成出口 #{proxy_id} {endpoint.masked()}", "info")
    if payload.get("sync_config", True):
        proxy_config.write_config(store.all_settings())
    return {"ok": True, "id": proxy_id, "masked": endpoint.masked(),
            "username": endpoint.username, "host": endpoint.host, "port": endpoint.port}


@app.post("/api/proxies/{proxy_id}/check")
def api_proxy_check(proxy_id: int, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    row = store.get_proxy(proxy_id)
    if not row:
        raise HTTPException(status_code=404, detail="出口不存在")
    url = cipher.open(row.get("url_enc") or "")
    result = probe_proxy(url)
    store.update_proxy(
        proxy_id, status="healthy" if result.get("ok") else "dead",
        exit_ip=result.get("ip", ""), exit_country=result.get("country", ""),
        exit_org=result.get("org", ""), latency_ms=int(result.get("latency_ms") or 0),
        last_error=result.get("error", ""), checked_at=time.time(),
    )
    store.log_event("", f"出口 #{proxy_id} 测活: "
                        f"{'成功 ' + result.get('ip', '') if result.get('ok') else '失败 ' + result.get('error', '')}",
                    "info" if result.get("ok") else "warn")
    return {"ok": bool(result.get("ok")), "result": result, "proxy": _proxy_view(store.get_proxy(proxy_id))}


@app.post("/api/proxies/supply")
def api_proxy_supply(paycore_session: str | None = Cookie(default=None)) -> dict:
    """手动触发一次池补给（低于阈值时生成并测活一条出口）。"""
    require_session(paycore_session)
    return runner.supply_once()


@app.post("/api/proxies/check-all")
def api_proxy_check_all(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    results = []
    for row in store.list_proxies(limit=30):
        url = cipher.open(row.get("url_enc") or "")
        if not url:
            continue
        result = probe_proxy(url, timeout=15)
        store.update_proxy(
            row["id"], status="healthy" if result.get("ok") else "dead",
            exit_ip=result.get("ip", ""), exit_country=result.get("country", ""),
            exit_org=result.get("org", ""), latency_ms=int(result.get("latency_ms") or 0),
            last_error=result.get("error", ""), checked_at=time.time(),
        )
        results.append({"id": row["id"], "ok": bool(result.get("ok")),
                        "ip": result.get("ip", ""), "country": result.get("country", ""),
                        "latency_ms": result.get("latency_ms")})
    return {"ok": True, "results": results}


@app.post("/api/proxies/{proxy_id}/rotate")
def api_proxy_rotate(proxy_id: int, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    row = store.get_proxy(proxy_id)
    if not row:
        raise HTTPException(status_code=404, detail="出口不存在")
    client = client_for(store)
    country = (row.get("country") or "PH").upper()
    endpoint = client.endpoint(country=country, sticky_minutes=row.get("sticky_minutes") or 5,
                               label=row.get("label") or "")
    store.update_proxy(proxy_id, sid=endpoint.sid, username=endpoint.username,
                       url_enc=cipher.seal(endpoint.url), status="unknown",
                       exit_ip="", checked_at=None)
    return {"ok": True, "masked": endpoint.masked(), "username": endpoint.username}


@app.delete("/api/proxies/{proxy_id}")
def api_proxy_delete(proxy_id: int, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    store.delete_proxy(proxy_id)
    return {"ok": True}


@app.post("/api/pgw/selfcheck")
def api_gateway_check(paycore_session: str | None = Cookie(default=None)) -> dict:
    """一键自检：本机出口（白名单来源）+ 一条网关出口连通性 + 用量。"""
    require_session(paycore_session)
    client = client_for(store)
    direct = probe_direct()
    sample = None
    if client.username:
        endpoint = client.endpoint(country=store.get_setting("default_country", "ph").upper(),
                                   sticky_minutes=int(store.get_setting("default_sticky_minutes", "5") or 5),
                                   label="自检")
        sample = {"masked": endpoint.masked(), **probe_proxy(endpoint.url)}
    usage = client.usage() if client.dev_token else {"ok": False, "message": "未配置 Dev Token"}
    return {"ok": True, "direct": direct, "sample": sample, "usage": usage}


# ------------------------------------------------------------------ 供应商 API 面板
@app.get("/api/pgw/usage")
def api_pgw_usage(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return client_for(store).usage()


@app.get("/api/pgw/whitelist")
def api_pgw_whitelist(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return client_for(store).whitelist_list()


@app.post("/api/pgw/whitelist")
def api_pgw_whitelist_add(payload: dict = Body(...),
                          paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    ip = str(payload.get("ip") or "").strip()
    if not ip:
        direct = probe_direct()
        ip = direct.get("ip", "")
    if not ip:
        raise HTTPException(status_code=400, detail="无法确定要加入白名单的 IP")
    return client_for(store).whitelist_add(ip, str(payload.get("remark") or ""))


@app.delete("/api/pgw/whitelist/{record_id}")
def api_pgw_whitelist_delete(record_id: int, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return client_for(store).whitelist_delete(record_id)


@app.get("/api/pgw/userpass")
def api_pgw_userpass(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return client_for(store).userpass_list()


@app.post("/api/pgw/userpass/autoadd")
def api_pgw_userpass_add(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    return client_for(store).userpass_autoadd()


@app.get("/api/pgw/extract")
def api_pgw_extract(count: int = 1, country: str = "", paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    client = client_for(store)
    region = (country or store.get_setting("default_country", "ph")).upper()
    return client.gen_ips(count=count, country=region)


# ------------------------------------------------------------------ 账号
@app.get("/api/accounts")
def api_accounts(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    rows = store.list_accounts()
    out = []
    for row in rows:
        session = cipher.open_json(row["session_enc"], {})
        out.append({
            "id": row["id"], "name": row["name"], "email": row["email"],
            "plan_type": row["plan_type"], "note": row["note"],
            "has_session": bool(row["session_enc"]),
            "session_email": (session.get("user") or {}).get("email", ""),
            "account_id": (session.get("account") or {}).get("id", ""),
            "created_at": row["created_at"],
        })
    return {"accounts": out}


@app.post("/api/accounts")
def api_account_add(payload: dict = Body(...), paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    session_raw = str(payload.get("session_json") or "").strip()
    if session_raw:
        try:
            json.loads(session_raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"session JSON 无效: {exc}") from exc
    account_id = store.add_account(
        name=str(payload.get("name") or ""), email=str(payload.get("email") or ""),
        plan_type=str(payload.get("plan_type") or ""),
        session_enc=cipher.seal(session_raw) if session_raw else "",
        note=str(payload.get("note") or ""),
    )
    store.log_event("", f"新增账号 #{account_id}", "info")
    return {"ok": True, "id": account_id}


@app.put("/api/accounts/{account_id}")
def api_account_update(account_id: int, payload: dict = Body(...),
                       paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    fields: dict[str, Any] = {}
    for key in ("name", "email", "plan_type", "note"):
        if key in payload:
            fields[key] = str(payload[key] or "")
    if payload.get("session_json"):
        fields["session_enc"] = cipher.seal(str(payload["session_json"]))
    store.update_account(account_id, **fields)
    return {"ok": True}


@app.post("/api/accounts/{account_id}/password")
def api_account_set_password(account_id: int, payload: dict = Body(...),
                             paycore_session: str | None = Cookie(default=None)) -> dict:
    """给账号设置 / 修改登录密码。

    走 app.password_setter：浏览器打开设置页 → 点 Password 的 Add 触发 reauth
    → 邮箱池取 OTP → 在 reset-password 页填两次新密码。子进程执行，避免阻塞事件循环。
    """
    require_session(paycore_session)
    import subprocess as _sp
    import sys as _sys

    pwd = str(payload.get("password") or "")
    if len(pwd) < 8:
        raise HTTPException(status_code=400, detail="密码至少 8 位")
    row = next((a for a in store.list_accounts() if a.get("id") == account_id), None)
    if not row:
        raise HTTPException(status_code=404, detail="账号不存在")

    cmd = ["xvfb-run", "-a", _sys.executable, "-m", "app.password_setter",
           "--account-id", str(account_id), "--password", pwd]
    proxy = str(payload.get("proxy") or "").strip()
    if proxy:
        cmd += ["--proxy", proxy]
    try:
        proc = _sp.run(cmd, cwd="/opt/paycore", capture_output=True, text=True, timeout=420)
    except _sp.TimeoutExpired:
        raise HTTPException(status_code=504, detail="设置密码超时（>420s）")

    data: dict = {}
    for line in reversed((proc.stdout or "").strip().splitlines()):
        if line.startswith("{"):
            try:
                data = json.loads(line)
                break
            except Exception:  # noqa: BLE001
                continue
    if not data:
        data = {"ok": False, "error": "子进程没有返回 JSON",
                "stderr": (proc.stderr or "")[-400:]}
    data["stderr_tail"] = (proc.stderr or "")[-600:]
    return data


@app.delete("/api/accounts/{account_id}")
def api_account_delete(account_id: int, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    store.delete_account(account_id)
    return {"ok": True}


# ------------------------------------------------------------------ 卡
@app.get("/api/cards")
def api_cards(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    rows = store.list_cards()
    return {"cards": [{
        "id": row["id"], "label": row["label"], "masked": row["masked"],
        "exp_month": row["exp_month"], "exp_year": row["exp_year"],
        "holder": row["holder"], "note": row["note"], "created_at": row["created_at"],
    } for row in rows]}


@app.post("/api/cards")
def api_card_add(payload: dict = Body(...), paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    number = "".join(ch for ch in str(payload.get("number") or "") if ch.isdigit())
    if len(number) < 13:
        raise HTTPException(status_code=400, detail="卡号无效")
    cvv = str(payload.get("cvv") or "").strip()
    if not cvv:
        raise HTTPException(status_code=400, detail="缺少 CVV")
    try:
        month = int(payload.get("exp_month") or 0)
        year = int(payload.get("exp_year") or 0)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="有效期格式错误") from exc
    if year < 100:
        year += 2000
    card_id = store.add_card(
        label=str(payload.get("label") or ""), number_enc=cipher.seal(number),
        masked=mask_card(number), exp_month=month, exp_year=year,
        cvv_enc=cipher.seal(cvv),
        holder=str(payload.get("holder") or "").strip() or names.random_holder(),
        note=str(payload.get("note") or ""),
    )
    store.log_event("", f"新增支付卡 #{card_id} {mask_card(number)}", "info")
    return {"ok": True, "id": card_id, "masked": mask_card(number)}


@app.delete("/api/cards/{card_id}")
def api_card_delete(card_id: int, paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    store.delete_card(card_id)
    return {"ok": True}


# ------------------------------------------------------------------ 设置
SENSITIVE = {"pgw_password", "pgw_dev_token", "card_app_secret",
             "card_merchant_private_key", "card_notify_token"}


@app.get("/api/settings")
def api_settings(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    settings = store.all_settings()
    view = {}
    for key, value in settings.items():
        if key == "admin_password_hash":
            continue
        view[key] = "********" if (key in SENSITIVE and value) else value
    view["admin_password_initial"] = settings.get("admin_password_initial", "")
    return {"settings": view, "readonly": ["admin_password_hash"]}


@app.put("/api/settings")
def api_settings_update(payload: dict = Body(...),
                        paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    updated = []
    for key, value in (payload or {}).items():
        if key in ("admin_password_hash", "admin_password_initial"):
            continue
        if key in SENSITIVE and value == "********":
            continue
        store.set_setting(str(key), "" if value is None else str(value))
        updated.append(key)
    if any(key.startswith("pgw_") or key.startswith("default_") for key in updated):
        proxy_config.write_config(store.all_settings())
    store.log_event("", f"更新设置: {', '.join(updated)}", "info")
    return {"ok": True, "updated": updated}


# ------------------------------------------------------------------ 静态 socks5 池
@app.get("/api/static-ip")
def api_static_ip(paycore_session: str | None = Cookie(default=None)) -> dict:
    """池概况 + 账号绑定关系。密码一律不回传。"""
    require_session(paycore_session)
    settings = store.all_settings()
    usage = store.count_bindings_by_host()
    status = static_ip.pool_status(settings, usage)
    # 出口代理页手动添加的固定出口，同样算进静态池
    extra = _static_entries_from_proxies()
    status["from_proxy_page"] = [{"key": e.key, "masked": e.masked,
                                  "bound": usage.get(e.key, 0)} for e in extra]
    status["effective_total"] = status.get("total", 0) + len(extra)
    rows = store.list_account_ip(limit=200)
    status["bindings"] = [{
        "email": row["email"],
        "account_id": row["account_id"],
        "task_id": row["task_id"],
        "masked": f"{row['scheme']}://{row['username'] + ':***@' if row['username'] else ''}"
                  f"{row['host']}:{row['port']}",
        "host": row["host"],
        "port": row["port"],
        "created_at": row["created_at"],
    } for row in rows]
    return status


@app.post("/api/static-ip/test")
def api_static_ip_test(payload: dict = Body(default=None),
                       paycore_session: str | None = Cookie(default=None)) -> dict:
    """探测一条 socks5 是否可用，并回显它的出口 IP（注册前先验池子）。"""
    require_session(paycore_session)
    raw = str((payload or {}).get("proxy") or "").strip()
    entry = static_ip.parse_line(raw)
    if entry is None:
        return {"ok": False, "error": "无法解析这条代理，支持 socks5://u:p@host:port 或 host:port:user:pass"}
    try:
        resp = httpx.get("https://api.ipify.org", timeout=20,
                         proxy=entry.url, trust_env=False)
        ip = (resp.text or "").strip()
        return {"ok": resp.status_code == 200, "exit_ip": ip, "masked": entry.masked,
                "http_status": resp.status_code}
    except Exception as exc:  # noqa: BLE001 - 探测失败要原样告诉人
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "masked": entry.masked}


# ------------------------------------------------------------------ 卡台
def card_client() -> cardplatform.CardPlatformClient:
    return cardplatform.client_from_settings(store.all_settings())


@app.get("/api/card/config")
def api_card_config(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    cfg = cardplatform.config_from_settings(store.all_settings())
    return {"config": {
        "app_key": cfg.app_key,
        "base_url": cfg.base_url,
        "app_secret_set": bool(cfg.app_secret),
        "des_backend": cardplatform.DES_BACKEND,
        "card_type": cfg.card_type,
        "currency": cfg.card_currency,
        "bill_currency": cfg.bill_currency,
        "use_time": cfg.use_time,
        "mcc_group": cfg.mcc_group,
        "active_days": cfg.active_days,
        "configured": cfg.configured,
        **cardplatform.CardPlatformClient(cfg).sign_status(),
    }}


# ------------------------------------------------------------------ 卡台异步回调
# 平台约定：返回 code 数值非 0 会重试三次。处理成功必须回 000000，
# 只有鉴权没过才回非 0，避免伪造请求被当成本次通知已送达。
CARD_NOTIFY_ACK = {"code": "000000", "msg": "SUCCESS"}
CARD_NOTIFY_REJECT = {"code": "000001", "msg": "REJECT"}


def _notify_client_ip(request: Request) -> str:
    forwarded = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if forwarded:
        return forwarded
    real_ip = (request.headers.get("x-real-ip") or "").strip()
    if real_ip:
        return real_ip
    return request.client.host if request.client else ""


def _notify_ip_allowed(ip: str, allow: str) -> bool:
    """allow 支持逗号/分号分隔的 IP、CIDR、以及 * 放行；留空表示不限制。"""
    rules = [x.strip() for x in re.split(r"[,;]", allow or "") if x.strip()]
    if not rules:
        return True
    if "*" in rules:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for rule in rules:
        try:
            if addr in ipaddress.ip_network(rule, strict=False):
                return True
        except ValueError:
            continue
    return False


@app.post("/api/card/notify")
def api_card_notify(request: Request, payload: dict | None = Body(default=None),
                   token: str = Query(default="")) -> dict:
    """卡台异步通知：授权通知（AUTH/AUTH_FAIL/AUTH_REVERSE）与开卡通知（status=CARD）。

    只做留档与对账：回调不含 CVV 与有效期，进不了 cards 表，
    不据此改卡状态，也不触发任何资金动作。
    """
    settings = store.all_settings()
    ip = _notify_client_ip(request)
    expect_token = (settings.get("card_notify_token") or "").strip()
    given_token = token or (request.headers.get("x-card-token") or "")
    if expect_token and not hmac.compare_digest(given_token, expect_token):
        store.log_event("", f"卡台回调被拒：token 不匹配（来源 {ip or '未知'}）", "warn")
        return CARD_NOTIFY_REJECT
    if not _notify_ip_allowed(ip, settings.get("card_notify_allow_ips", "")):
        store.log_event("", f"卡台回调被拒：来源 IP 不在白名单（{ip}）", "warn")
        return CARD_NOTIFY_REJECT
    if (settings.get("card_notify_enabled", "1") or "1").strip() != "1":
        store.log_event("", f"卡台回调已关闭，丢弃一条通知（{ip or '未知'}）", "warn")
        return CARD_NOTIFY_ACK
    if not isinstance(payload, dict):
        store.log_event("", "卡台回调体不是 JSON 对象，已忽略", "warn")
        return CARD_NOTIFY_ACK

    body = payload
    data = payload.get("data")
    if isinstance(data, str):
        data = cardplatform._maybe_json(data)
    if not isinstance(data, dict):
        data = payload
    sign = str(payload.get("sign") or "")
    status = str(data.get("status") or "").strip().upper()
    order_no = str(data.get("orderNo") or "").strip()
    trade_no = str(data.get("tradeNo") or "").strip()
    card_no = str(data.get("cardNo") or "").strip()
    if status == "CARD":
        amount = str(data.get("cardAmount") or "")
        currency = str(data.get("cardCurrency") or "")
    else:
        amount = str(data.get("transCurrencyAmt") or "")
        currency = str(data.get("transCurrency") or "")

    # 文档给了 sign 字段但没给算法与待签名串；-1 表示「未验」而不是「验过且通过」
    new_id = store.add_card_notify(
        status=status, order_no=order_no, trade_no=trade_no,
        card_masked=mask_card(card_no), card_enc=cipher.seal(card_no) if card_no else "",
        amount=amount, currency=currency, sign=sign, sign_ok=-1,
        source_ip=ip, payload_enc=cipher.seal_json(body),
    )
    label = f"{status or '未标注'}/订单 {order_no or '-'}"
    if new_id:
        store.log_event("", f"卡台回调 {label} {mask_card(card_no) if card_no else '-'}"
                             f" {amount} {currency}".rstrip(), "info")
    else:
        store.log_event("", f"卡台回调重复送达已忽略 {label}", "info")
    return CARD_NOTIFY_ACK


@app.get("/api/card/notify")
def api_card_notify_list(limit: int = 100, order_no: str = "",
                        paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    rows = store.list_card_notify(limit=max(1, min(500, int(limit))), order_no=order_no)
    items = [{
        "id": row["id"],
        "status": row["status"],
        "order_no": row["order_no"],
        "trade_no": row["trade_no"],
        "card_masked": row["card_masked"],
        "amount": row["amount"],
        "currency": row["currency"],
        "sign_present": bool(row["sign"]),
        "sign_ok": row["sign_ok"],
        "source_ip": row["source_ip"],
        "created_at": row["created_at"],
    } for row in rows]
    return {"items": items, "count": len(items)}


@app.get("/api/card/balance")
def api_card_balance(paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    out = card_client().account_balance()
    store.log_event("", f"卡台余额查询：{out.get('code')} {out.get('msg')}", "info")
    return out


@app.get("/api/card/cards")
def api_card_cards(page: int = 1, size: int = 20, order_no: str = "",
                  paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    out = card_client().card_list(page=page, size=size, order_no=order_no)
    payload = out.get("data") or {}
    items = [cardplatform.card_view(x) for x in (payload.get("cardInfos") or [])]
    return {**{k: v for k, v in out.items() if k != "data"},
            "total": payload.get("total"), "cards": items}


@app.post("/api/card/create")
def api_card_create(payload: dict = Body(...),
                   paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    count = max(1, min(50, int(payload.get("count") or 1)))
    client = card_client()
    holder = str(payload.get("holder") or "").strip() or names.random_holder()
    results: list[dict] = []
    imported = 0
    for index in range(count):
        out = client.create_card(
            amount=str(payload.get("limit") or payload.get("card_amount") or "1000"),
            currency=str(payload.get("currency") or ""),
            bill_currency=str(payload.get("bill_currency") or ""),
            card_type=str(payload.get("product") or ""),
            use_time=payload.get("use_time"),
            active_date=str(payload.get("active_date") or ""),
            mcc_group=str(payload.get("mcc_group") or ""),
            remark=str(payload.get("remark") or ""),
            auth_count=payload.get("auth_count"),
            order_guest=holder,
        )
        record = {"index": index + 1, "code": out.get("code"), "msg": out.get("msg")}
        card_data = out.get("data") if isinstance(out.get("data"), dict) else None
        if card_data:
            record["card"] = cardplatform.card_view(card_data)
            if payload.get("import_to_vault", True) and card_data.get("cardNo"):
                month, year = cardplatform.parse_validity(card_data.get("validityDate") or "")
                card_id = store.add_card(
                    label=f"CARD {card_data.get('cardType') or ''} {card_data.get('billCurrency') or ''} "
                          f"{(card_data.get('orderNo') or '')[-6:]}".strip(),
                    number_enc=cipher.seal(str(card_data.get("cardNo") or "")),
                    masked=cardplatform._mask(str(card_data.get("cardNo") or "")),
                    exp_month=month, exp_year=year,
                    cvv_enc=cipher.seal(str(card_data.get("cvvPassword") or "")),
                    holder=holder,
                    note=f"card orderNo={card_data.get('orderNo')} billAmount="
                         f"{card_data.get('billAmount')} {card_data.get('billCurrency')}",
                )
                record["imported_card_id"] = card_id
                imported += 1
        results.append(record)
        if not out.get("ok") and index == 0 and count > 1:
            break
    store.log_event("", f"卡台开卡 {count} 张，成功导入 {imported} 张", "info")
    return {"ok": True, "results": results, "imported": imported}


@app.post("/api/card/query")
def api_card_query(payload: dict = Body(...),
                  paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    order_no = str(payload.get("order_no") or "").strip()
    if not order_no:
        raise HTTPException(status_code=400, detail="缺少 order_no")
    out = card_client().query_card(order_no)
    data = out.get("data") if isinstance(out.get("data"), dict) else None
    return {**{k: v for k, v in out.items() if k != "data"},
            "card": cardplatform.card_view(data) if data else None}


@app.post("/api/card/card-balance")
def api_card_card_balance(payload: dict = Body(...),
                         paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    order_no = str(payload.get("order_no") or "").strip()
    if not order_no:
        raise HTTPException(status_code=400, detail="缺少 order_no")
    return card_client().card_balance(order_no)


@app.post("/api/card/increase")
def api_card_increase(payload: dict = Body(...),
                     paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    order_no = str(payload.get("order_no") or "").strip()
    amount = str(payload.get("amount") or "").strip()
    if not order_no or not amount:
        raise HTTPException(status_code=400, detail="缺少 order_no 或 amount")
    return card_client().increase_limit(order_no, amount)


@app.post("/api/card/cancel")
def api_card_cancel(payload: dict = Body(...),
                   paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    order_no = str(payload.get("order_no") or "").strip()
    if not order_no:
        raise HTTPException(status_code=400, detail="缺少 order_no")
    out = card_client().cancel_card(order_no)
    store.log_event("", f"卡台销卡 {order_no}：{out.get('code')} {out.get('msg')}", "info")
    return out


@app.get("/api/card/trades")
def api_card_trades(start: str = "", end: str = "", page: int = 1, size: int = 20,
                   order_no: str = "", paycore_session: str | None = Cookie(default=None)) -> dict:
    require_session(paycore_session)
    default_start, default_end = cardplatform.today_range(30)
    out = card_client().trade_info(start_time=start or default_start, end_time=end or default_end,
                                  page=page, size=size, order_no=order_no)
    payload = out.get("data") or {}
    trades = []
    for item in (payload.get("tradeInfos") or []):
        row = dict(item)
        row["trade_type_text"] = cardplatform.TRADE_TYPE.get(str(item.get("tradeType")), "")
        row["masked"] = cardplatform._mask(str(item.get("cardNo") or ""))
        trades.append(row)
    return {**{k: v for k, v in out.items() if k != "data"},
            "total_size": payload.get("totalSize"), "trades": trades}


@app.post("/api/card/import")
def api_card_import(payload: dict = Body(...),
                   paycore_session: str | None = Cookie(default=None)) -> dict:
    """把卡台的卡导入本地卡库。

    两种来源：`order_nos` 指定单号（走开卡查询取全量字段）；或 `scan`
    直接扫卡列表（列表本身就带卡号/CVV/有效期，省掉 N 次查询）。
    默认跳过已销卡/冻结，并按 orderNo 去重，避免重复点击产生重复记录。
    """
    require_session(paycore_session)
    holder = str(payload.get("holder") or "").strip() or names.random_holder()
    include_closed = bool(payload.get("include_closed"))
    order_nos = [str(x) for x in (payload.get("order_nos") or [])]
    scan = payload.get("scan") or {}
    client = card_client()
    candidates: list[dict[str, Any]] = []

    if scan:
        pages = max(1, min(10, int(scan.get("pages") or 1)))
        size = max(1, min(100, int(scan.get("size") or 50)))
        for page in range(1, pages + 1):
            out = client.card_list(page=page, size=size)
            data = out.get("data") if isinstance(out.get("data"), dict) else {}
            items = data.get("cardInfos") or []
            candidates.extend(items)
            if len(items) < size:
                break
    for order_no in order_nos:
        out = client.query_card(order_no)
        data = out.get("data") if isinstance(out.get("data"), dict) else None
        if data:
            candidates.append(data)

    # 去重：note 里写入的是 "card orderNo=xxx billAmount=..."，必须按前缀比对，
    # 另外再按卡号（masked）兜一层，避免同号卡被重复导入。
    existing_rows = store.list_cards()
    seen_notes = [str(r.get("note") or "") for r in existing_rows]
    seen_masked = {str(r.get("masked") or "") for r in existing_rows}
    imported, skipped = 0, 0
    for item in candidates:
        order_no = str(item.get("orderNo") or "")
        card_no = str(item.get("cardNo") or "")
        status = str(item.get("status") or "")
        marker = f"card orderNo={order_no}"
        masked = cardplatform._mask(card_no)
        if not card_no or any(n.startswith(marker) for n in seen_notes) or masked in seen_masked:
            skipped += 1
            continue
        if not include_closed and status in {"2", "5", "6", "7"}:
            skipped += 1
            continue
        month, year = cardplatform.parse_validity(item.get("validityDate") or "")
        if not month:
            skipped += 1
            continue
        store.add_card(
            label=f"CARD {item.get('cardType') or ''} {str(order_no)[-6:]}".strip(),
            number_enc=cipher.seal(card_no),
            masked=masked,
            exp_month=month, exp_year=year,
            cvv_enc=cipher.seal(str(item.get("cvvPassword") or "")),
            holder=holder,
            note=f"{marker} billAmount={item.get('billAmount')} {item.get('billCurrency')}",
        )
        seen_notes.append(marker)
        seen_masked.add(masked)
        imported += 1
    store.log_event("", f"卡台导入卡库：新增 {imported} 张，跳过 {skipped} 张", "info")
    return {"ok": True, "imported": imported, "skipped": skipped,
            "scanned": len(candidates)}


# ------------------------------------------------------------------ 就绪自检
_READINESS_CACHE: dict[str, Any] = {"at": 0.0, "data": None}


def _session_capability(rows: list[dict]) -> tuple[dict[str, int], list[str]]:
    """按三个域各自的要求清点账号 session 的可用数量。"""
    import base64 as _b64

    usable = {"payment": 0, "codex": 0, "upgrade": 0}
    problems: list[str] = []
    for row in rows:
        session = cipher.open_json(row.get("session_enc") or "", {})
        if not isinstance(session, dict) or not session:
            problems.append(f"#{row['id']} 没有 session")
            continue
        access = str(session.get("accessToken") or "")
        session_token = str(session.get("sessionToken") or "")
        email = str((session.get("user") or {}).get("email") or "")
        account_id = str((session.get("account") or {}).get("id") or "")
        jwt_ok = False
        try:
            part = access.split(".")[1]
            claims = json.loads(_b64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
            jwt_ok = bool((claims.get("https://api.openai.com/auth") or {}).get("chatgpt_account_id"))
        except Exception:  # noqa: BLE001 - 不是合法 JWT 就等于不合格
            jwt_ok = False
        if access and email:
            usable["payment"] += 1
        else:
            problems.append(f"#{row['id']} 缺 accessToken 或 user.email（business 链需要）")
        if access and session_token and account_id and email:
            usable["codex"] += 1
        if session_token and jwt_ok:
            usable["upgrade"] += 1
        elif not jwt_ok:
            problems.append(f"#{row['id']} 的 accessToken 不是可解析的 JWT（升级链需要）")
    return usable, problems[:6]


@app.get("/api/readiness")
def api_readiness(force: int = 0, paycore_session: str | None = Cookie(default=None)) -> dict:
    """把"能不能真跑"拆成可执行的检查项：缺什么 + 怎么补。"""
    require_session(paycore_session)
    now = time.time()
    if not force and _READINESS_CACHE["data"] and now - _READINESS_CACHE["at"] < 60:
        return _READINESS_CACHE["data"]

    items: list[dict[str, Any]] = []

    # 1. 处理器模块
    missing = module_status()["missing"]
    items.append({
        "key": "modules", "title": "协议模块",
        "level": "fail" if missing else "ok",
        "detail": f"{len(config.PROCESSORS)} 个处理器缺失 {len(missing)} 个" if missing else "8 个模块目录就绪",
        "fix": "重跑 tools/deploy.py 同步 modules/" if missing else "",
    })

    # 2. 出口
    settings = store.all_settings()
    row = store.conn.execute(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN status='healthy' THEN 1 ELSE 0 END) AS healthy "
        "FROM proxies").fetchone()
    total, healthy = int(row["total"] or 0), int(row["healthy"] or 0)
    has_gateway = bool(settings.get("pgw_username") and settings.get("pgw_password"))
    proxy_level = "ok"
    if not healthy:
        proxy_level = "warn"
    proxy_detail = f"池内 {total} 条，健康 {healthy} 条"
    if not has_gateway:
        proxy_level = "fail"
        proxy_detail = "账密网关凭据缺失"
    items.append({
        "key": "proxy", "title": "动态出口", "level": proxy_level, "detail": proxy_detail,
        "fix": "" if has_gateway else "到「设置 → ProxyGateway」填基础用户名与密码",
    })

    # 3. 账号 session（按域区分）
    accounts = store.list_accounts()
    usable, problems = _session_capability(accounts) if accounts else ({}, [])
    if not accounts:
        account_level, account_detail = "fail", "账号库为空，没有任何 session"
    elif usable.get("codex") or usable.get("upgrade") or usable.get("payment"):
        account_level = "ok"
        account_detail = (f"付款链 {usable['payment']} 个 · 额度链 {usable['codex']} 个 · 升级链 {usable['upgrade']} 个"
                          + ("（部分账号结构不完整）" if problems else ""))
    else:
        account_level = "fail"
        account_detail = "有账号但没有一个满足域要求"
    items.append({
        "key": "accounts", "title": "ChatGPT 账号", "level": account_level, "detail": account_detail,
        "fix": "「账号 session」页粘贴 /api/auth/session 全文（codex 需 sessionToken+account.id，升级需合法 JWT）",
        "problems": problems,
    })

    # 4. 卡库
    cards_row = store.conn.execute("SELECT COUNT(*) AS c FROM cards").fetchone()
    card_count = int(cards_row["c"] or 0)
    auto_open = settings.get("auto_open_card") == "1"
    items.append({
        "key": "cards", "title": "支付卡",
        "level": "ok" if (card_count or auto_open) else "fail",
        "detail": (f"卡库 {card_count} 张" + ("，未选卡时按汇率自动开卡" if auto_open else "，且自动开卡已关闭")),
        "fix": "" if (card_count or auto_open) else "卡库加卡，或打开 auto_open_card",
    })

    # 5. 卡台凭据与余额
    card_cfg = cardplatform.config_from_settings(settings)
    if not card_cfg.configured:
        items.append({"key": "card", "title": "卡台", "level": "fail",
                      "detail": "appKey / appSecret 未配置",
                      "fix": "「设置 → 卡台」填凭据"})
    else:
        balance = card_client().account_balance()
        balances = []
        if balance.get("ok"):
            payload = balance.get("data") if isinstance(balance.get("data"), dict) else {}
            for entry in (payload.get("abroadList") or []):
                balances.append(f"{entry.get('currency')} {entry.get('balance')}")
            level = "ok" if balances else "warn"
            detail = "账户余额：" + ("、".join(balances) or "无可用外币账户")
            fix = "" if balances else "到卡台充值后再开卡"
        else:
            level, detail = "fail", f"卡台调用失败：{balance.get('code')} {balance.get('msg')}"
            fix = "检查 appKey/appSecret 与卡台服务状态"
        items.append({"key": "card", "title": "卡台", "level": level,
                      "detail": detail, "fix": fix})

    # 6. 汇率
    rate, source = fx.usd_rate_for("PHP", settings=settings)
    items.append({
        "key": "fx", "title": "汇率（开卡额度）",
        "level": "ok" if rate > 0 else "warn",
        "detail": f"1 USD = {rate} PHP（{source}）" if rate > 0 else "拿不到汇率",
        "fix": "" if source != "manual" else "自动汇率不可用时用手动值，可在设置里调整 fx_manual_php",
    })

    # 7. 打码
    captcha = (settings.get("captcha_api_key") or "").strip()
    config_pool = proxy_config.read_config().get("captcha") or {}
    items.append({
        "key": "captcha", "title": "打码（2captcha）",
        "level": "ok" if (captcha or config_pool.get("api_key")) else "warn",
        "detail": "已配置" if (captcha or config_pool.get("api_key")) else "未配置：遇到 Radar / hCaptcha 会转人工",
        "fix": "" if (captcha or config_pool.get("api_key")) else "「设置 → 判据与预算」填 captcha_api_key",
    })

    # 8. 供应商开放 API
    token = (settings.get("pgw_dev_token") or "").strip()
    if not token:
        items.append({"key": "pgw_api", "title": "供应商开放 API", "level": "warn",
                      "detail": "未配置 Dev Token（只影响余量/白名单面板）",
                      "fix": "ProxyGateway 控制台生成 Dev Token 后填入设置"})
    else:
        usage = client_for(store).usage()
        items.append({
            "key": "pgw_api", "title": "供应商开放 API",
            "level": "ok" if usage.get("ok") else "warn",
            "detail": (f"余量 {bytes_human(usage.get('remaining_bytes'))}" if usage.get("ok")
                       else f"调用失败：{str(usage.get('message'))[:60]}"),
            "fix": "" if usage.get("ok") else "换一个有效的 Dev Token；白名单模式还需把服务器 IP 加白",
        })

    # 9. 控制台口令
    initial = store.get_setting("admin_password_initial") or ""
    items.append({
        "key": "password", "title": "控制台口令", "level": "warn" if initial else "ok",
        "detail": "仍是首次生成的初始口令" if initial else "已自定义",
        "fix": "「设置 → 修改控制台口令」改掉，改完此提示自动消失" if initial else "",
    })

    data = {
        "ok": not any(i["level"] == "fail" for i in items),
        "blocking": [i for i in items if i["level"] == "fail"],
        "items": items,
        "checked_at": now,
    }
    _READINESS_CACHE.update({"at": now, "data": data})
    return data


def bytes_human(value: Any) -> str:
    try:
        n = float(value or 0)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# ------------------------------------------------------------------ 汇率
@app.get("/api/fx")
def api_fx(paycore_session: str | None = Cookie(default=None)) -> dict:
    """当前汇率与开卡额度预估（把 task_amount_minor 传进来就按真实任务算）。"""
    require_session(paycore_session)
    settings = store.all_settings()
    rates = {}
    for code in ("PHP", "EGP", "CLP", "USD"):
        rate, source = fx.usd_rate_for(code, settings=settings)
        rates[code] = {"usd_rate": str(rate), "source": source}
    return {"ok": True, "mode": settings.get("fx_rate_mode", "auto"),
            "card_charge_currency_mode": settings.get("card_charge_currency_mode", "usd"),
            "card_currency": (
                "按账单币种"
                if (settings.get("card_charge_currency_mode") or "usd").strip().lower() == "billing"
                else settings.get("card_currency", "USD")),
            "extra_usd": settings.get("open_card_extra_usd", "10"),
            "buffer": settings.get("auto_open_card_buffer", "1"),
            "rates": rates}


# ------------------------------------------------------------------ 静态资源
app.mount("/static", StaticFiles(directory=str(config.STATIC_DIR)), name="static")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(str(config.STATIC_DIR / "index.html"))


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": config.VERSION, "time": time.time()}


bootstrap()
runner.start()


# ══════════════ 向导式支付 API（dsh） ══════════════
try:
    from app.pay_wizard_api import router as _pw_router
    app.include_router(_pw_router)
except Exception as _pw_exc:
    import logging as _pw_log
    _pw_log.getLogger("pay_wizard").warning("pay_wizard mount failed: %s", _pw_exc)


# ══════════════ 邮箱库管理 API（dsh） ══════════════
try:
    from app.mailbox_api import router as _mb_router
    app.include_router(_mb_router)
except Exception as _mb_exc:
    import logging as _mb_log
    _mb_log.getLogger("mailbox").warning("mailbox mount failed: %s", _mb_exc)


# ══════════════ 账号 session 维护 API（dsh） ══════════════
try:
    from app.accounts_ext_api import router as _ax_router
    app.include_router(_ax_router)
except Exception as _ax_exc:
    import logging as _ax_log
    _ax_log.getLogger("accounts_ext").warning("accounts_ext mount failed: %s", _ax_exc)

# ══════════════ 账号池维护 API（dsh） ══════════════
try:
    from app.pool_maintainer import router as _pool_router
    app.include_router(_pool_router)
except Exception as _pool_exc:
    import logging as _pool_log
    _pool_log.getLogger("pool").warning("pool maintainer mount failed: %s", _pool_exc)

# ══════════════ 批量支付 API（dsh） ══════════════
try:
    from app.batch_pay_api import router as _bpay_router
    app.include_router(_bpay_router)
except Exception as _bpay_exc:
    import logging as _bpay_log
    _bpay_log.getLogger("batch_pay").warning("batch pay mount failed: %s", _bpay_exc)


# ══════════════ 账号套餐检测 API（dsh） ══════════════
try:
    from app.plan_check_api import router as _pc_router
    app.include_router(_pc_router)
except Exception as _pc_exc:
    import logging as _pc_log
    _pc_log.getLogger("plan_check").warning("plan_check mount failed: %s", _pc_exc)

# ---- 对外 OpenAPI v1（X-API-Key 认证，与控制台会话隔离）----
try:
    from .api_v1 import router as _v1_router

    app.include_router(_v1_router)

    @app.get("/v1/openapi.json", include_in_schema=False)
    def _v1_openapi() -> dict:
        spec = app.openapi()
        spec["info"] = {
            "title": "paycore OpenAPI v1",
            "version": "1.0",
            "description": "第三方对接接口，认证头 X-API-Key",
        }
        return spec
except Exception as _v1_exc:
    import logging as _v1_log

    _v1_log.getLogger("api_v1").warning("api_v1 mount failed: %s", _v1_exc)
