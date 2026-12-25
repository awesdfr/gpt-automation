"""paycore 通道 API：/api/paycore/*。

这条通道和 partner 的语义不同：
  * 账号用对方号池的 account_id（不是我方注册结果）；
  * 付款走对方卡台（我方不传卡号）；
  * 出口用对方 proxies 池的 proxy_id。
所以它不产生「我方账号的凭证」，只产生「对方池里某个号被充成了某套餐」。

订单统一落 recharge_orders，用 channel='paycore' 区分。
"""
from __future__ import annotations

import json
import logging
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from . import db
from . import paycore_keys as keymgr
from .paycore import (
    BUSINESS_COUNTRIES,
    COUNTRY_META,
    DEFAULT_BASE,
    SUBSCRIBE_COUNTRIES,
    SUBSCRIBE_PLANS,
    PaycoreClient,
    PaycoreError,
    normalize,
    price_display,
)

logger = logging.getLogger("paycore.api")
router = APIRouter(prefix="/api/paycore", tags=["paycore"])


# ──────────────────────── 配置 ────────────────────────


class PaycoreConfigReq(BaseModel):
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    default_plan: Optional[str] = None
    default_country: Optional[str] = None
    auto_start: Optional[bool] = None


def _config() -> dict:
    key = db.get_setting("paycore_api_key", "")
    masked = (key[:10] + "…" + key[-4:]) if len(key) > 18 else ("***" if key else "")
    return {
        "configured": bool(key),
        "api_key_masked": masked,
        "base_url": db.get_setting("paycore_base_url", DEFAULT_BASE),
        "default_plan": db.get_setting("paycore_default_plan", "plus"),
        "default_country": db.get_setting("paycore_default_country", "ph"),
        "auto_start": db.get_setting("paycore_auto_start", "1") == "1",
    }


@router.get("/settings")
def api_get_settings():
    return {"ok": True, "config": _config()}


@router.post("/settings")
def api_save_settings(req: PaycoreConfigReq):
    if req.api_key is not None:
        raw = str(req.api_key).strip()
        if raw and "…" not in raw and raw != "***":
            db.set_setting("paycore_api_key", raw)
    for src, dst in (("base_url", "paycore_base_url"),
                     ("default_plan", "paycore_default_plan"),
                     ("default_country", "paycore_default_country")):
        value = getattr(req, src)
        if value is not None:
            db.set_setting(dst, str(value).strip())
    if req.auto_start is not None:
        db.set_setting("paycore_auto_start", "1" if req.auto_start else "0")
    return {"ok": True, "config": _config()}


def _client() -> PaycoreClient:
    key = db.get_setting("paycore_api_key", "")
    if not key:
        raise HTTPException(400, "还没配置 paycore API Key")
    base = db.get_setting("paycore_base_url", DEFAULT_BASE)
    try:
        return PaycoreClient(key, base)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def _wrap(exc: Exception) -> HTTPException:
    if isinstance(exc, PaycoreError):
        status = exc.status if 400 <= exc.status < 600 else 502
        label = exc.message or exc.code
        if exc.code == "EMPTY_REPLY":
            label = f"{label}（对方服务未就绪或端口映射异常）"
        return HTTPException(status, f"{exc.code}: {label}" if exc.code else label)
    return HTTPException(502, f"{type(exc).__name__}: {exc}")


# ──────────────────────── 只读 ────────────────────────


@router.post("/test")
def api_test():
    client = _client()
    try:
        ping = client.ping()
        balance = client.balance()
        plans = client.plans()
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc
    balances = []
    for row in balance.get("balances") or []:
        balances.append({
            "currency": row.get("currency"),
            "balance": row.get("balance"),
            "name": row.get("currency_name"),
        })
    return {
        "ok": True,
        "ping": {k: ping.get(k) for k in ("service", "version", "ts")},
        "balances": balances,
        "domains": [d.get("domain") for d in (plans.get("domains") or [])],
    }


@router.get("/plans")
def api_plans():
    client = _client()
    try:
        return {"ok": True, **client.plans()}
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc


@router.get("/balance")
def api_balance():
    client = _client()
    try:
        return {"ok": True, **client.balance()}
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc


@router.get("/accounts")
def api_accounts(status: str = "", limit: int = Query(200, ge=1, le=500)):
    client = _client()
    try:
        data = client.accounts(status=status, limit=limit)
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc
    return {"ok": True, "count": data.get("count"), "accounts": data.get("accounts") or []}


@router.get("/proxies")
def api_proxies(country: str = ""):
    client = _client()
    try:
        data = client.proxies(country=country)
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc
    return {"ok": True, "count": data.get("count"), "proxies": data.get("proxies") or []}


@router.get("/price")
def api_price(domain: str = "subscribe", plan: str = "", country: str = "",
              standard: int = 0, premium: int = 0, quantity: int = 0):
    client = _client()
    try:
        data = client.price(domain=domain, plan=plan, country=country,
                            standard=standard, premium=premium, quantity=quantity)
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc
    return {"ok": True, "price": data, "display": price_display(data)}


@router.get("/catalog")
def api_catalog():
    """本地静态目录：可用国家/套餐 + 中国标签，方便前端一次渲染。"""
    return {
        "ok": True,
        "subscribe": {
            "countries": [{"code": c, "name": COUNTRY_META.get(c, {}).get("name", c),
                           "currency": COUNTRY_META.get(c, {}).get("currency", "")}
                          for c in SUBSCRIBE_COUNTRIES],
            "plans": list(SUBSCRIBE_PLANS),
        },
        "business": {
            "countries": [{"code": c, "name": COUNTRY_META.get(c, {}).get("name", c),
                           "currency": COUNTRY_META.get(c, {}).get("currency", "")}
                          for c in BUSINESS_COUNTRIES],
        },
        "note": "subscribe 支持 ph/eg/cl/jp/ca；business 只 ph/eg/cl（文档 §2）",
    }


# ──────────────────────── 下单 ────────────────────────


class PaycoreOrderReq(BaseModel):
    domain: str = Field("subscribe", description="业务域，见 /v1/plans")
    plan: str = "plus"                 # subscribe_plan
    country: str = "ph"                # billing_country
    account_id: int = 0
    proxy_id: int = 0
    proxy_url: str = Field("", description="自定义出口，如 socks5h://user:pass@host:port；填了就优先于出口池与账号注册绑定")
    standard: int = 0                  # business 席位数
    premium: int = 0
    quantity: int = 0                  # codex_credit
    auto_start: bool = True
    session_json: str = Field("", description="可选：直接粘贴账号 Session JSON")
    note: str = ""


def _build_params(req: PaycoreOrderReq) -> dict:
    domain = str(req.domain or "subscribe").strip().lower()
    params: dict = {}
    if domain == "subscribe":
        plan = str(req.plan or "").strip().lower()
        country = str(req.country or "").strip().lower()
        if plan not in SUBSCRIBE_PLANS:
            raise ValueError(f"subscribe 的 plan 只能是 {'/'.join(SUBSCRIBE_PLANS)}")
        if country not in SUBSCRIBE_COUNTRIES:
            raise ValueError(f"subscribe 的国家只能是 {'/'.join(SUBSCRIBE_COUNTRIES)}")
        params.update(subscribe_plan=plan, billing_country=country)
    elif domain == "business":
        country = str(req.country or "").strip().lower()
        if country not in BUSINESS_COUNTRIES:
            raise ValueError(f"business 的国家只能是 {'/'.join(BUSINESS_COUNTRIES)}")
        params.update(billing_country=country)
        # 对方 build_business 读的是 business_standard_seats / business_premium_seats。
        # 早先这里发 standard_seats / premium_seats，对方收不到就按默认 2 席下单，
        # 4 席会静默变成 2 席（价格与开卡额度都跟着错）。
        if req.standard:
            params["business_standard_seats"] = int(req.standard)
        if req.premium:
            params["business_premium_seats"] = int(req.premium)
    elif domain in {"codex_credit", "codex_credits"}:
        params["quantity"] = int(req.quantity or 250)
    else:
        # 其余域（upgrade_pro20 等）按原样透传，只带通用参数
        if req.plan:
            params["plan"] = req.plan
    if req.account_id:
        params["account_id"] = int(req.account_id)
    if req.proxy_id:
        params["proxy_id"] = int(req.proxy_id)
    if req.proxy_url.strip():
        # 对方 _build_payload 认 proxy_url 并打上 __proxy_url_force，
        # 优先级高于出口池与账号注册期绑定（_bound_proxy_for 会从 session 的
        # user.email 回溯 account_ip，手动粘 Session 也会命中）。
        params["proxy_url"] = req.proxy_url.strip()
    if req.session_json.strip():
        # 对方 /v1/orders 已支持对象或字符串两种写法（文档「用 session_json 直接吃
        # 你自己注册的号」），这里统一成对象发过去。account_id 同时存在时对方以
        # 账号池那份为准，所以两个都想用时别把 account_id 一起带上。
        params["session_json"] = _parse_session_json(req.session_json)
    return params


def _parse_session_json(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    text = str(raw or "").strip()
    if not text:
        raise ValueError("Session JSON 为空")
    try:
        data = json.loads(text)
    except ValueError:
        raise ValueError("粘贴的 Session JSON 解析失败") from None
    if not isinstance(data, dict):
        raise ValueError("Session JSON 必须是一个对象")
    return data


class OpenAICreditReq(BaseModel):
    email: str = Field(..., description="我方「注册结果」里的邮箱")
    amount_usd: float = Field(5.0, description="充值金额（美元）")
    proxy: str = Field("", description="自定义出口，留空用对方默认")
    proxy_url: str = Field("", description="兼容 WebUI 的自定义出口字段，非空时优先于 proxy")
    key_name: str = Field("paycore-auto", description="新建 API key 的名字")
    password: str = Field("", description="可选：手填覆盖库里的密码")
    totp_secret: str = Field("", description="可选：手填覆盖库里的 2FA")


@router.post("/openai-credit")
def api_openai_credit(req: OpenAICreditReq):
    """从账号池取邮箱对应的密码与 2FA，调对方 /v1/openai/credit 完成一条龙。

    返回里 api_key 是 sk-...，只出现这一次，务必落库或展示给用户。
    """
    email = str(req.email or "").strip().lower()
    if not email:
        raise HTTPException(400, "缺少邮箱")
    cred = db.get_registered(email, include_pending_password=True)
    if not cred:
        raise HTTPException(404, f"{email} 不在已注册列表")

    password = str(req.password or cred.get("password") or "").strip()
    totp = str(req.totp_secret or cred.get("totp_secret") or "").strip()
    if not password:
        raise HTTPException(400, "该账号没有保存密码，请手填")
    if not totp:
        raise HTTPException(400, "该账号没有 2FA secret，OpenAI 平台登录必须走 TOTP")

    client = _client()
    try:
        data = client.openai_credit(email=email, password=password,
                                    totp_secret=totp,
                                    amount_usd=float(req.amount_usd or 5),
                                    proxy=(str(req.proxy_url or "").strip()
                                           or str(req.proxy or "").strip()),
                                    key_name=str(req.key_name or "paycore-auto"))
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc

    flat = normalize(data)
    order_id = db.create_recharge_order({
        "email": email,
        "channel": "paycore",
        "product": "openai_credit",
        "plan": "api_credit",
        "country": "us",
        "request_id": str((data.get("card") or {}).get("order_no") or ""),
        "status": "completed" if data.get("ok") else "failed",
        "card_label": str((data.get("card") or {}).get("pan") or ""),
    })
    try:
        db.update_recharge_order(order_id, {
            "status": "completed" if data.get("ok") else "failed",
            "payment_amount": str(req.amount_usd),
            "payment_currency": "USD",
            "error_code": "" if data.get("ok") else "OPENAI_CREDIT_FAILED",
            "error_message": str(data.get("error") or "")[:400],
            "order_json": json.dumps(data, ensure_ascii=False, default=str)[:60000],
        })
    except Exception:  # noqa: BLE001
        pass

    logger.info("[paycore] openai credit %s amount=%s ok=%s",
                email, req.amount_usd, data.get("ok"))
    api_key = str(data.get("api_key") or "")
    if api_key:
        try:
            keymgr.save_key(
                email=email, api_key=api_key,
                key_name=str(req.key_name or "paycore-auto"),
                project_id=str(data.get("project") or ""),
                org_id=str(data.get("org") or ""),
                amount_usd=float(req.amount_usd or 0),
                invoice=str(data.get("invoice") or ""),
                card_order_no=str((data.get("card") or {}).get("order_no") or ""))
        except Exception:
            logger.exception("[paycore] 保存 API key 失败")

    return {"ok": bool(data.get("ok")), "order": db.get_recharge_order(order_id),
            "api_key": api_key, "raw": data}


@router.post("/orders")
def api_create_order(req: PaycoreOrderReq):
    try:
        params = _build_params(req)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not params.get("account_id") and not params.get("session_json"):
        raise HTTPException(400, "需要 account_id 或直接粘贴 Session JSON")
    client = _client()
    try:
        data = client.create_order(domain=req.domain, params=params, auto_start=req.auto_start)
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc

    flat = normalize(data)
    # _build_params 存的键名是 session_json（不是 session），这里取错了会把手填
    # Session 的订单邮箱记成 paycore#?，事后对不上账。
    _sess = params.get("session_json") if isinstance(params.get("session_json"), dict) else {}
    target = str(((_sess.get("user") or {}).get("email")) or "") \
        or f"paycore#{params.get('account_id') or '?'}"
    order_id = db.create_recharge_order({
        "email": target,
        "channel": "paycore",
        "product": "business" if req.domain == "business" else "subscription",
        "plan": req.plan if req.domain == "subscribe" else req.domain,
        "country": req.country,
        "request_id": str(data.get("task_id") or ""),
        "status": flat["status"] or "queued",
        "card_label": str(data.get("card_masked") or ""),
    })
    db.update_recharge_order(order_id, flat)
    logger.info("[paycore] 已下单 %s domain=%s plan=%s country=%s", data.get("task_id"), req.domain, req.plan, req.country)
    return {"ok": True, "order": db.get_recharge_order(order_id), "raw": data}


class FromRegisteredReq(BaseModel):
    email: str = Field(..., description="我方「注册结果」里的邮箱")
    plan: str = "plus"
    country: str = "ph"
    proxy_id: int = 0
    proxy_url: str = Field("", description="自定义出口，填了就优先于出口池与账号注册绑定")
    auto_start: bool = True


@router.post("/orders/from-registered")
def api_order_from_registered(req: FromRegisteredReq):
    """用我自己注册的号下单：库里的凭证 → 组装 Session → 塞 session_json。

    这条是 paycore 真正的价值点：不经过对方账号池，直接用我方号池的号开套餐。
    """
    from .partner import build_session

    email = str(req.email or "").strip().lower()
    if not email:
        raise HTTPException(400, "缺少邮箱")
    row = db.get_registered(email, include_pending_password=True)
    if not row:
        raise HTTPException(404, f"{email} 不在已注册列表")
    try:
        session = build_session(row)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    try:
        params = _build_params(PaycoreOrderReq(
            domain="subscribe",
            plan=req.plan,
            country=req.country,
            proxy_id=req.proxy_id,
            proxy_url=req.proxy_url,
            auto_start=req.auto_start,
            session_json=json.dumps(session, ensure_ascii=False),
        ))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    client = _client()
    try:
        data = client.create_order(domain="subscribe", params=params, auto_start=req.auto_start)
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc

    flat = normalize(data)
    order_id = db.create_recharge_order({
        "email": email,
        "channel": "paycore",
        "product": "subscription",
        "plan": req.plan,
        "country": req.country,
        "request_id": str(data.get("task_id") or ""),
        "status": flat["status"] or "queued",
        "card_label": str(data.get("card_masked") or ""),
    })
    db.update_recharge_order(order_id, flat)
    logger.info("[paycore] 自有号下单 %s %s plan=%s country=%s auto_start=%s",
                data.get("task_id"), email, req.plan, req.country, req.auto_start)
    return {"ok": True, "order": db.get_recharge_order(order_id), "raw": data}


@router.get("/orders")
def api_list_orders(limit: int = Query(100, ge=1, le=500), offset: int = 0, status: str = ""):
    return {
        "ok": True,
        "items": db.list_recharge_orders(limit=limit, offset=offset, status=status, channel="paycore"),
        "stats": db.recharge_order_stats(),
    }


@router.post("/orders/{order_id}/sync")
def api_sync_order(order_id: int):
    row = db.get_recharge_order(order_id)
    if not row or row.get("channel") != "paycore":
        raise HTTPException(404, "订单不存在或不属于 paycore 通道")
    task_id = str(row.get("task_id") or "")
    if not task_id:
        raise HTTPException(400, "订单没有 task_id")
    client = _client()
    try:
        data = client.get_order(task_id)
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc
    db.update_recharge_order(order_id, normalize(data))
    return {"ok": True, "order": db.get_recharge_order(order_id)}


@router.post("/orders/{order_id}/cancel")
def api_cancel_order(order_id: int):
    row = db.get_recharge_order(order_id)
    if not row or row.get("channel") != "paycore":
        raise HTTPException(404, "订单不存在或不属于 paycore 通道")
    task_id = str(row.get("task_id") or "")
    if not task_id:
        raise HTTPException(400, "订单没有 task_id")
    client = _client()
    try:
        data = client.cancel_order(task_id)
    except Exception as exc:  # noqa: BLE001
        raise _wrap(exc) from exc
    db.update_recharge_order(order_id, {
        "status": "cancelled",
        "recharge_result": "failed",
        "settlement": "NO_CHARGE",
        "polling_required": 0,
        "message": "已取消",
    })
    return {"ok": True, "raw": data, "order": db.get_recharge_order(order_id)}


@router.post("/orders/sync-active")
def api_sync_active():
    rows = [
        r for r in db.list_recharge_orders(limit=100, channel="paycore")
        if int(r.get("polling_required") or 0) == 1 and r.get("task_id")
    ]
    if not rows:
        return {"ok": True, "synced": 0, "items": []}
    client = _client()
    updated = []
    for row in rows:
        try:
            data = client.get_order(str(row["task_id"]))
        except Exception as exc:  # noqa: BLE001 - 单条失败不影响其它
            logger.warning("[paycore] 同步失败 %s: %s", row.get("task_id"), exc)
            continue
        flat = normalize(data)
        db.update_recharge_order(int(row["id"]), flat)
        updated.append({"id": row["id"], "status": flat["status"], "message": flat["message"]})
    return {"ok": True, "synced": len(updated), "items": updated}


# ──────────────────── API Key 管理与额度 ────────────────────


class QuotaReq(BaseModel):
    password: Optional[str] = None
    totp_secret: Optional[str] = None
    proxy: str = ""


@router.get("/keys")
def api_list_keys(limit: int = Query(200, le=500)):
    """已充值生成的 sk- key 列表（key 本体打码）。"""
    return {"ok": True, "keys": keymgr.list_keys(limit)}


@router.get("/keys/{key_id}")
def api_get_key(key_id: int, reveal: bool = False):
    row = keymgr.get_key_row(key_id, reveal=reveal)
    if not row:
        raise HTTPException(404, "key 不存在")
    return {"ok": True, "key": row}


@router.post("/keys/{key_id}/quota")
def api_refresh_quota(key_id: int, req: QuotaReq):
    """重新登录该账号拉取额度（约 40-90 秒）。"""
    row = keymgr.get_key_row(key_id, reveal=True)
    if not row:
        raise HTTPException(404, "key 不存在")
    cred = db.get_registered(row["email"], include_pending_password=True) or {}
    pwd = str(req.password or cred.get("password") or "").strip()
    totp = str(req.totp_secret or cred.get("totp_secret") or "").strip()
    if not pwd or not totp:
        raise HTTPException(400, "该账号缺少密码或 2FA，请手填")
    return keymgr.refresh_quota(key_id, password=pwd, totp_secret=totp,
                                proxy=req.proxy or "")


@router.delete("/keys/{key_id}")
def api_delete_key(key_id: int):
    if not keymgr.delete_key(key_id):
        raise HTTPException(404, "key 不存在")
    return {"ok": True}
