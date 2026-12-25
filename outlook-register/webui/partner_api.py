"""Partner 代充 API：卡池 + 订单，挂在 /api/partner。

分工：
  * partner.py   —— 纯协议客户端（无 db 依赖）
  * 本文件      —— 编排：读号 → 组装 Session → 取卡 → 下单 → 落库 → 同步
  * registrar   —— 注册成功后按 settings 调 submit_order 做自动代充
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from . import db
from .partner import (
    AcceptanceUnknown,
    PartnerClient,
    PartnerError,
    build_session,
    is_terminal,
    new_request_id,
    normalize_order,
    order_error_hint,
    session_plan_type,
)

logger = logging.getLogger("partner.api")
router = APIRouter(prefix="/api/partner", tags=["partner"])

_SUBMIT_LOCK = threading.Lock()


# ──────────────────────── 配置 ────────────────────────


class PartnerConfigReq(BaseModel):
    api_key: Optional[str] = Field(None, description="传空或掩码表示不修改")
    base_url: Optional[str] = None
    default_plan: Optional[str] = None
    default_country: Optional[str] = None
    auto_cancel_renew: Optional[bool] = None
    auto_recharge: Optional[bool] = None
    max_price_usd: Optional[str] = None


@router.get("/settings")
def api_get_settings():
    return {"ok": True, "config": db.get_partner_config()}


@router.post("/settings")
def api_save_settings(req: PartnerConfigReq):
    db.save_partner_config(req.model_dump(exclude_none=True))
    return {"ok": True, "config": db.get_partner_config()}


def _client() -> PartnerClient:
    key = db.get_partner_key()
    if not key:
        raise HTTPException(400, "还没配置 Partner API Key")
    base = db.get_setting("partner_base_url", "https://api.example.com/v1")
    try:
        return PartnerClient(key, base)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/test")
def api_test():
    client = _client()
    try:
        me = client.me()
        products = client.products()
    except PartnerError as exc:
        raise HTTPException(400, f"{exc.code}: {exc.message or '鉴权失败'}") from exc
    except AcceptanceUnknown as exc:
        raise HTTPException(502, str(exc)) from exc
    subscription = next(
        (p for p in (products.get("products") or []) if p.get("product") == "subscription"),
        None,
    )
    return {
        "ok": True,
        "me": {
            "name": me.get("name"),
            "key_prefix": me.get("key_prefix"),
            "rate_limit_per_minute": me.get("rate_limit_per_minute"),
            "max_in_flight": me.get("max_in_flight"),
            "in_flight": me.get("in_flight"),
            "products": me.get("products"),
        },
        "subscription": {
            "accepting": bool(subscription and subscription.get("accepting")),
            "enabled_for_key": bool(subscription and subscription.get("enabled_for_key")),
            "plans": [
                {
                    "plan": p.get("plan"),
                    "title": p.get("title"),
                    "countries": {
                        k: v.get("display_amount") for k, v in (p.get("countries") or {}).items()
                    },
                }
                for p in ((subscription or {}).get("plans") or [])
            ],
        },
        "recommended_poll_interval_seconds": products.get("recommended_poll_interval_seconds"),
    }


@router.get("/products")
def api_products():
    client = _client()
    try:
        data = client.products()
    except PartnerError as exc:
        raise HTTPException(exc.status, f"{exc.code}: {exc.message}") from exc
    return {"ok": True, "products": data}


# ──────────────────────── 卡池 ────────────────────────


class CardImportReq(BaseModel):
    text: str = Field("", description="每行：卡号----月----年----CVV[----账单名][----标签]")
    rows: list[dict] = Field(default_factory=list, description="结构化导入（可选）")


class CardBulkDeleteReq(BaseModel):
    ids: list[int] = Field(default_factory=list)
    status: str = ""


def _parse_card_line(line: str) -> Optional[dict]:
    raw = (line or "").strip()
    if not raw or raw.startswith("#"):
        return None
    parts = [p.strip() for p in raw.replace("----", "|").split("|")]
    if len(parts) < 4:
        return None
    number = "".join(ch for ch in parts[0] if ch.isdigit())
    if not (12 <= len(number) <= 19):
        return None
    try:
        month = int(parts[1])
        year = int(parts[2])
    except ValueError:
        return None
    if year < 100:
        year += 2000
    if not (1 <= month <= 12) or not (2000 <= year <= 2100):
        return None
    cvv = "".join(ch for ch in parts[3] if ch.isdigit())
    if not (3 <= len(cvv) <= 4):
        return None
    return {
        "card_number": number,
        "exp_month": month,
        "exp_year": year,
        "cvv": cvv,
        "bill_name": parts[4] if len(parts) > 4 else "",
        "label": parts[5] if len(parts) > 5 else "",
    }


@router.get("/cards")
def api_list_cards(limit: int = Query(100, ge=1, le=500), offset: int = 0, status: str = ""):
    return {
        "ok": True,
        "items": db.list_recharge_cards(limit=limit, offset=offset, status=status),
        "stats": db.recharge_card_stats(),
    }


@router.post("/cards/import")
def api_import_cards(req: CardImportReq):
    rows = list(req.rows or [])
    parsed = [_parse_card_line(line) for line in (req.text or "").splitlines()]
    rows.extend([r for r in parsed if r])
    if not rows:
        raise HTTPException(400, "没有解析出有效卡；格式：卡号----月----年----CVV")
    added = db.add_recharge_cards(rows)
    return {"ok": True, "added": added, "parsed": len(rows), "stats": db.recharge_card_stats()}


@router.post("/cards/bulk_delete")
def api_delete_cards(req: CardBulkDeleteReq):
    if req.ids:
        deleted = db.delete_recharge_cards(req.ids)
        return {"ok": True, "deleted": deleted, "stats": db.recharge_card_stats()}
    if req.status:
        deleted = db.delete_recharge_cards_by_status(req.status)
        return {"ok": True, "deleted": deleted, "stats": db.recharge_card_stats()}
    raise HTTPException(400, "需要 ids 或 status")


@router.delete("/cards/{card_id}")
def api_delete_card(card_id: int):
    deleted = db.delete_recharge_cards([card_id])
    if not deleted:
        raise HTTPException(404, "卡不存在")
    return {"ok": True, "deleted": deleted}


# ──────────────────────── 下单 ────────────────────────


class RechargeOrderReq(BaseModel):
    email: str
    product: str = Field("subscription", description="subscription 订阅兑换 / business 团队版")
    plan: str = "plus"                    # 仅 subscription 用
    country: str = "us"
    standard_seats: int = 0               # 仅 business 用
    premium_seats: int = 0                # 仅 business 用
    auto_cancel_renew: bool = True        # 仅 subscription 用
    card_number: str = ""
    exp_month: int = 0
    exp_year: int = 0
    cvv: str = ""
    bill_name: str = ""
    expected_amount_minor: Optional[int] = None
    expected_currency: str = ""
    request_id: str = ""


class RechargeBatchReq(BaseModel):
    emails: list[str] = Field(default_factory=list)
    product: str = "subscription"
    plan: str = "plus"
    country: str = "us"
    standard_seats: int = 0
    premium_seats: int = 0
    auto_cancel_renew: bool = True
    reuse_card: bool = False
    card_number: str = ""
    exp_month: int = 0
    exp_year: int = 0
    cvv: str = ""
    bill_name: str = ""


class QuoteReq(BaseModel):
    product: str = "subscription"
    plan: str = "plus"
    country: str = "us"
    standard_seats: int = 0
    premium_seats: int = 0
    email: str = ""


# Business 只在这三个国家开放（文档 §5.3，美国固定 COUNTRY_NOT_OFFERED）
BUSINESS_COUNTRIES = {"ph", "eg", "cl"}

# 国家代码 → 展示名 / 结算币种。只用于界面展示，**不参与可用性判断**：
# 能不能下单一律看远端 /products 的 countries + country_status。
COUNTRY_META = {
    "ph": {"name": "菲律宾", "currency": "PHP"},
    "eg": {"name": "埃及", "currency": "EGP"},
    "cl": {"name": "智利", "currency": "CLP"},
    "us": {"name": "美国", "currency": "USD"},
    "jp": {"name": "日本", "currency": "JPY"},
    "gb": {"name": "英国", "currency": "GBP"},
    "ca": {"name": "加拿大", "currency": "CAD"},
    "id": {"name": "印度尼西亚", "currency": "IDR"},
    "au": {"name": "澳大利亚", "currency": "AUD"},
    "de": {"name": "德国", "currency": "EUR"},
    "fr": {"name": "法国", "currency": "EUR"},
    "sg": {"name": "新加坡", "currency": "SGD"},
    "my": {"name": "马来西亚", "currency": "MYR"},
    "th": {"name": "泰国", "currency": "THB"},
    "vn": {"name": "越南", "currency": "VND"},
    "in": {"name": "印度", "currency": "INR"},
    "br": {"name": "巴西", "currency": "BRL"},
    "tr": {"name": "土耳其", "currency": "TRY"},
    "ng": {"name": "尼日利亚", "currency": "NGN"},
    "za": {"name": "南非", "currency": "ZAR"},
}

# 运营常点名、但远端当前没开的国家 —— 只在 /countries 里作为提示回显
REQUESTED_EXTRA_COUNTRIES = ("jp", "gb", "ca", "id")

# 标准席位单价（最小币种单位），仅用于前端预估；真实金额以 /quotes 或 /products 为准
BUSINESS_SEAT_MINOR = {"ph": 145000, "eg": 115000, "cl": 21600}
BUSINESS_CURRENCY = {"ph": "PHP", "eg": "EGP", "cl": "CLP"}


def _normalize_business(country: str, standard: int, premium: int) -> tuple[str, int, int]:
    country_key = str(country or "ph").strip().lower()
    if country_key not in BUSINESS_COUNTRIES:
        raise ValueError("Business 只支持 ph / eg / cl（美国不提供）")
    try:
        std = int(standard or 0)
        prem = int(premium or 0)
    except (TypeError, ValueError):
        raise ValueError("席位数必须是整数") from None
    if std < 0 or prem < 0:
        raise ValueError("席位数不能为负")
    total = std + prem
    if total < 2 or total > 200:
        raise ValueError(f"席位总数必须在 2–200 之间（当前 {total}）")
    return country_key, std, prem


def estimate_business_amount(country: str, standard: int, premium: int) -> Optional[dict]:
    """本地预估 Business 月费（标准位数 × 单价 + 高级位数 × 单价 × 5）。"""
    unit = BUSINESS_SEAT_MINOR.get(str(country or "").lower())
    if not unit:
        return None
    amount = int(standard or 0) * unit + int(premium or 0) * unit * 5
    currency = BUSINESS_CURRENCY.get(str(country).lower(), "")
    decimals = 0 if currency == "CLP" else 2
    return {
        "amount_minor": amount,
        "currency": currency,
        "currency_decimals": decimals,
        "display_amount": f"{amount / (10 ** decimals):,.{decimals}f} {currency}",
        "estimated": True,
    }


def _resolve_card(payload: dict) -> tuple[dict, Optional[int], str]:
    """返回 (卡信息, card_id, label)。手填卡优先，否则从卡池 claim。"""
    number = "".join(ch for ch in str(payload.get("card_number") or "") if ch.isdigit())
    if number:
        month = int(payload.get("exp_month") or 0)
        year = int(payload.get("exp_year") or 0)
        if year and year < 100:
            year += 2000
        cvv = "".join(ch for ch in str(payload.get("cvv") or "") if ch.isdigit())
        if not (12 <= len(number) <= 19):
            raise ValueError("卡号位数不对（12–19 位）")
        if not (1 <= month <= 12):
            raise ValueError("有效期月份不对")
        if not (2000 <= year <= 2100):
            raise ValueError("有效期年份不对")
        if not (3 <= len(cvv) <= 4):
            raise ValueError("CVV 不对（3–4 位）")
        return (
            {
                "card_number": number,
                "exp_month": month,
                "exp_year": year,
                "cvv": cvv,
                "bill_name": str(payload.get("bill_name") or ""),
            },
            None,
            f"****{number[-4:]}",
        )
    claimed = db.claim_recharge_card()
    if not claimed:
        raise ValueError("卡池里没有 available 的卡；先导入或手填一张")
    return (
        {
            "card_number": str(claimed["card_number"]),
            "exp_month": int(claimed["exp_month"]),
            "exp_year": int(claimed["exp_year"]),
            "cvv": str(claimed["cvv"]),
            "bill_name": str(claimed.get("bill_name") or ""),
        },
        int(claimed["id"]),
        str(claimed.get("label") or f"****{str(claimed['card_number'])[-4:]}"),
    )


def _check_price_guard(country: str, amount_minor: Optional[int], currency: str) -> None:
    """金额护栏：只在美国（USD）下与 partner_max_price_usd 比较。"""
    if str(country).lower() != "us" or not amount_minor or str(currency).upper() != "USD":
        return
    cap = str(db.get_setting("partner_max_price_usd", "") or "").strip()
    if not cap:
        return
    try:
        cap_minor = int(float(cap) * 100)
    except ValueError:
        return
    if cap_minor > 0 and int(amount_minor) > cap_minor:
        raise ValueError(
            f"报价 {amount_minor / 100:.2f} USD 超过上限 {cap} USD，已拦截"
        )


def submit_order(
    email: str,
    *,
    product: str = "subscription",
    plan: str = "plus",
    country: str = "us",
    standard_seats: int = 0,
    premium_seats: int = 0,
    auto_cancel_renew: bool = True,
    card: Optional[dict] = None,
    card_id: Optional[int] = None,
    card_label: str = "",
    expected_amount_minor: Optional[int] = None,
    expected_currency: str = "",
    request_id: str = "",
    client: Optional[PartnerClient] = None,
    raise_errors: bool = True,
) -> dict:
    """提交一单（订阅兑换 或 团队版 Business）。返回落库后的订单行。

    card 为 None 时自动从卡池 claim 一张（自动代充走这条路）。
    """
    normalized_email = str(email or "").strip().lower()
    if not normalized_email:
        raise ValueError("缺少邮箱")
    registered = db.get_registered(normalized_email, include_pending_password=True)
    if not registered:
        raise ValueError(f"{normalized_email} 不在已注册列表里")

    session = build_session(registered)
    product_key = str(product or "subscription").strip().lower()
    if product_key not in {"subscription", "business"}:
        raise ValueError(f"不支持的业务: {product_key}")
    plan_key = str(plan or "plus").strip().lower()
    country_key = str(country or "us").strip().lower()
    seat_standard, seat_premium = 0, 0
    if product_key == "business":
        country_key, seat_standard, seat_premium = _normalize_business(
            country_key, standard_seats, premium_seats
        )

    claimed_card_id = card_id
    claimed_label = card_label
    if card is None:
        card, claimed_card_id, claimed_label = _resolve_card({})

    rid = str(request_id or "").strip() or new_request_id(
        "biz" if product_key == "business" else "sub"
    )
    existing = db.find_recharge_order_by_request_id(rid)
    if existing:
        return existing

    order_id = db.create_recharge_order({
        "email": normalized_email,
        "product": product_key,
        "plan": plan_key if product_key == "subscription" else "business",
        "country": country_key,
        "request_id": rid,
        "status": "created",
        "card_id": claimed_card_id,
        "card_label": claimed_label,
    })

    payload = {
        "request_id": rid,
        "product": product_key,
        "session": session,
        "card_number": card["card_number"],
        "exp_month": int(card["exp_month"]),
        "exp_year": int(card["exp_year"]),
        "cvv": str(card["cvv"]),
    }
    if product_key == "business":
        # Business 不提供「自动关闭续费」——续费在工作空间账单里管（文档 §5.3）
        payload["country"] = country_key
        payload["standard_seats"] = seat_standard
        payload["premium_seats"] = seat_premium
    else:
        payload["plan"] = plan_key
        payload["country"] = country_key
        payload["auto_cancel_renew"] = bool(auto_cancel_renew)
    if card.get("bill_name"):
        payload["bill_name"] = str(card["bill_name"])
    if expected_amount_minor:
        payload["expected_amount_minor"] = int(expected_amount_minor)
        payload["expected_currency"] = str(expected_currency or "").upper()

    _check_price_guard(country_key, expected_amount_minor, expected_currency)

    api = client or _client()
    try:
        order = api.create(payload, fast=True)
    except PartnerError as exc:
        db.update_recharge_order(order_id, {
            "status": "failed",
            "recharge_result": "failed",
            "settlement": "NO_CHARGE" if exc.status in (400, 409, 422, 424) else "UNKNOWN",
            "error_code": exc.code,
            "error_message": exc.message or order_error_hint(exc.code),
            "polling_required": 0,
        })
        if claimed_card_id:
            # 明确未扣款的业务错误才回退卡；未知结果保持 used，等人工核对。
            if exc.status in (400, 409, 422, 424):
                db.mark_recharge_card(claimed_card_id, "available", f"{exc.code} 未扣款")
        if not raise_errors:
            return db.get_recharge_order(order_id) or {}
        raise HTTPException(
            exc.status if 400 <= exc.status < 600 else 502,
            f"{exc.code}: {exc.message or order_error_hint(exc.code) or '下单失败'}",
        ) from exc
    except AcceptanceUnknown as exc:
        db.update_recharge_order(order_id, {
            "status": "unknown",
            "recharge_result": "pending",
            "settlement": "UNKNOWN",
            "error_message": str(exc),
            "polling_required": 1,
        })
        if not raise_errors:
            return db.get_recharge_order(order_id) or {}
        raise HTTPException(502, f"下单结果未确认：{exc}；保留原请求号，稍后同步") from exc

    db.update_recharge_order(order_id, normalize_order(order))
    return db.get_recharge_order(order_id) or {}


@router.post("/orders")
def api_create_order(req: RechargeOrderReq):
    payload = req.model_dump()
    if str(req.product or "").strip().lower() == "business":
        try:
            _normalize_business(req.country, req.standard_seats, req.premium_seats)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    try:
        card, card_id, label = _resolve_card(payload)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    with _SUBMIT_LOCK:
        try:
            row = submit_order(
                req.email,
                product=req.product,
                plan=req.plan,
                country=req.country,
                standard_seats=req.standard_seats,
                premium_seats=req.premium_seats,
                auto_cancel_renew=req.auto_cancel_renew,
                card=card,
                card_id=card_id,
                card_label=label,
                expected_amount_minor=req.expected_amount_minor,
                expected_currency=req.expected_currency,
                request_id=req.request_id,
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    return {"ok": True, "order": row, "stats": db.recharge_order_stats()}


@router.post("/quote")
def api_quote(req: QuoteReq):
    """报价。订阅/Business 可直接按国家算；真实金额以这次返回为准。"""
    product = str(req.product or "subscription").strip().lower()
    country = str(req.country or "us").strip().lower()
    if product == "business":
        try:
            country, std, prem = _normalize_business(country, req.standard_seats, req.premium_seats)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        local = estimate_business_amount(country, std, prem)
        payload = {
            "product": "business",
            "country": country,
            "standard_seats": std,
            "premium_seats": prem,
        }
    elif product == "subscription":
        payload = {"product": "subscription", "plan": str(req.plan or "plus").lower(), "country": country}
        local = None
    else:
        raise HTTPException(400, f"报价只支持 subscription / business（{product} 需在远端先报价）")
    client = _client()
    try:
        data = client.quote(payload)
    except PartnerError as exc:
        raise HTTPException(exc.status, f"{exc.code}: {exc.message}") from exc
    return {"ok": True, "quote": data.get("quote") or data, "estimated": local}


@router.get("/business")
def api_business_reference():
    """Business 本地参考价（真实金额以 /quote 与 /products 为准）。"""
    plans = []
    for country, unit in BUSINESS_SEAT_MINOR.items():
        currency = BUSINESS_CURRENCY.get(country, "")
        decimals = 0 if currency == "CLP" else 2
        plans.append({
            "country": country,
            "currency": currency,
            "currency_decimals": decimals,
            "standard_seat_minor": unit,
            "premium_seat_multiplier": 5,
            "display_unit": f"{unit / (10 ** decimals):,.{decimals}f} {currency}",
            "min_seats": 2,
            "max_seats": 200,
        })
    return {"ok": True, "countries": plans, "auto_cancel_renew_supported": False}


@router.get("/countries")
def api_countries():
    """实时国家目录：远端开着哪些国家、每个国家支持哪些套餐。

    国家是**服务端的业务开关**（文档 §5.2）：远端 countries 里没有的代码，
    提交时 schema 层就直接 422。所以这里一律以远端返回为准，不硬编码，
    对方一旦开通新国家，界面自动出现，不用改代码。
    """
    client = _client()
    try:
        data = client.products()
    except PartnerError as exc:
        raise HTTPException(exc.status, f"{exc.code}: {exc.message}") from exc
    remote_names = data.get("countries") or {}
    subscription = next(
        (p for p in (data.get("products") or []) if p.get("product") == "subscription"),
        None,
    )
    status = (subscription or {}).get("country_status") or {}
    plan_countries: dict[str, list[str]] = {}
    for plan in (subscription or {}).get("plans") or []:
        for code in (plan.get("countries") or {}):
            plan_countries.setdefault(code, []).append(str(plan.get("plan") or ""))
    rows = []
    for code in remote_names:
        meta = COUNTRY_META.get(code, {})
        rows.append({
            "code": code,
            "name": meta.get("name") or remote_names.get(code) or code,
            "currency": (meta.get("currency") or ""),
            "accepting": bool((status.get(code) or {}).get("accepting")),
            "reason": (status.get(code) or {}).get("reason"),
            "plans": sorted(plan_countries.get(code, [])),
        })
    return {
        "ok": True,
        "countries": rows,
        "planned_countries": data.get("planned_countries") or [],
        "business_countries": sorted(BUSINESS_COUNTRIES),
        "requested_but_unsupported": [
            {"code": c, "name": COUNTRY_META.get(c, {}).get("name", c)}
            for c in REQUESTED_EXTRA_COUNTRIES
            if c not in remote_names
        ],
    }


@router.post("/orders/batch")
def api_create_batch(req: RechargeBatchReq):
    emails = [str(e).strip().lower() for e in (req.emails or []) if str(e).strip()]
    if not emails:
        raise HTTPException(400, "没有选中账号")
    if len(emails) > 50:
        raise HTTPException(400, "单次最多 50 个号")
    if str(req.product or "").strip().lower() == "business":
        try:
            _normalize_business(req.country, req.standard_seats, req.premium_seats)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    manual_card = None
    if str(req.card_number or "").strip():
        try:
            manual_card, _, _ = _resolve_card(req.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    results = []
    for email in emails:
        try:
            with _SUBMIT_LOCK:
                card = manual_card
                card_id = None
                label = ""
                if card is None:
                    card, card_id, label = _resolve_card({})
                row = submit_order(
                    email,
                    product=req.product,
                    plan=req.plan,
                    country=req.country,
                    standard_seats=req.standard_seats,
                    premium_seats=req.premium_seats,
                    auto_cancel_renew=req.auto_cancel_renew,
                    card=card,
                    card_id=card_id,
                    card_label=label,
                    raise_errors=False,
                )
            results.append({"email": email, "ok": True, "order": row})
        except ValueError as exc:
            results.append({"email": email, "ok": False, "error": str(exc)})
        except HTTPException as exc:
            results.append({"email": email, "ok": False, "error": str(exc.detail)})
        except Exception as exc:  # noqa: BLE001 - 单个号失败不影响批次
            logger.exception("批量代充单号失败: %s", email)
            results.append({"email": email, "ok": False, "error": type(exc).__name__})
    ok_count = sum(1 for r in results if r.get("ok"))
    return {
        "ok": True,
        "submitted": ok_count,
        "failed": len(results) - ok_count,
        "items": results,
        "stats": db.recharge_order_stats(),
    }


# ──────────────────────── 订单查询与同步 ────────────────────────


@router.get("/orders")
def api_list_orders(limit: int = Query(100, ge=1, le=500), offset: int = 0, status: str = "", email: str = ""):
    return {
        "ok": True,
        "items": db.list_recharge_orders(limit=limit, offset=offset, status=status, email=email),
        "stats": db.recharge_order_stats(),
    }


def _apply_remote(order_row: dict, remote: dict) -> dict:
    flat = normalize_order(remote)
    db.update_recharge_order(int(order_row["id"]), flat)
    if flat.get("status") in {"failed", "completed", "cancelled"} or flat.get("recharge_result") in {"success", "failed"}:
        card_id = order_row.get("card_id")
        if card_id:
            if flat.get("recharge_result") == "failed":
                db.mark_recharge_card(int(card_id), "failed", flat.get("error_code") or "失败")
            elif flat.get("recharge_result") == "success" and flat.get("settlement") == "PAID":
                db.mark_recharge_card(int(card_id), "used", "")
    return flat


@router.post("/orders/{order_id}/sync")
def api_sync_order(order_id: int):
    row = db.get_recharge_order(order_id)
    if not row:
        raise HTTPException(404, "订单不存在")
    client = _client()
    try:
        if row.get("task_id"):
            remote = client.status(str(row["task_id"]))
        else:
            remote = client.recover(str(row["request_id"]))
    except PartnerError as exc:
        raise HTTPException(exc.status, f"{exc.code}: {exc.message}") from exc
    except AcceptanceUnknown as exc:
        raise HTTPException(502, str(exc)) from exc
    flat = _apply_remote(row, remote)
    return {"ok": True, "order": db.get_recharge_order(order_id), "remote": flat}


@router.post("/orders/{order_id}/verification")
def api_order_verification(order_id: int):
    row = db.get_recharge_order(order_id)
    if not row:
        raise HTTPException(404, "订单不存在")
    if not row.get("task_id"):
        raise HTTPException(400, "订单还没有 task_id，先同步")
    if not int(row.get("requires_user_action") or 0):
        raise HTTPException(400, "该订单当前不需要人工验证")
    client = _client()
    try:
        data = client.verification_session(str(row["task_id"]))
    except PartnerError as exc:
        raise HTTPException(exc.status, f"{exc.code}: {exc.message}") from exc
    url = str(data.get("verification_url") or "")
    if url:
        db.update_recharge_order(order_id, {"verification_url": url})
    return {"ok": True, "verification_url": url, "expires_in_seconds": data.get("expires_in_seconds")}


@router.post("/orders/sync-active")
def api_sync_active():
    rows = db.list_active_recharge_orders(limit=100)
    with_task = [r for r in rows if r.get("task_id")]
    if not with_task:
        return {"ok": True, "synced": 0, "items": [], "stats": db.recharge_order_stats()}
    client = _client()
    updated = []
    try:
        remotes = client.status_batch([str(r["task_id"]) for r in with_task])
    except PartnerError as exc:
        raise HTTPException(exc.status, f"{exc.code}: {exc.message}") from exc
    by_task = {str(o.get("task_id")): o for o in remotes if isinstance(o, dict)}
    for row in with_task:
        remote = by_task.get(str(row["task_id"]))
        if not remote:
            continue
        flat = _apply_remote(row, remote)
        updated.append({
            "id": row["id"],
            "email": row["email"],
            "status": flat.get("status"),
            "recharge_result": flat.get("recharge_result"),
            "settlement": flat.get("settlement"),
            "message": flat.get("message"),
            "requires_user_action": flat.get("requires_user_action"),
        })
    return {"ok": True, "synced": len(updated), "items": updated, "stats": db.recharge_order_stats()}


@router.get("/stats")
def api_stats():
    return {
        "ok": True,
        "orders": db.recharge_order_stats(),
        "cards": db.recharge_card_stats(),
        "config": db.get_partner_config(),
    }


@router.get("/session-check")
def api_session_check(email: str):
    """预览某号能否组装出合法 Session（不消耗额度、不下单）。"""
    row = db.get_registered(email.strip().lower(), include_pending_password=True)
    if not row:
        raise HTTPException(404, "该邮箱不在已注册列表")
    try:
        session = build_session(row)
    except ValueError as exc:
        return {"ok": False, "email": email, "error": str(exc)}
    return {
        "ok": True,
        "email": email,
        "plan_type": session_plan_type(row),
        "expires": session["expires"],
        "account_id_tail": session["account"]["id"][-6:],
        "access_token_len": len(session["accessToken"]),
        "session_token_len": len(session["sessionToken"]),
    }


# ──────────────────────── 自动代充（注册成功后调用） ────────────────────────


def auto_recharge_for_registered(email: str) -> Optional[dict]:
    """注册成功后按配置自动下单。任何失败都只记日志，不影响注册结果。"""
    try:
        if db.get_setting("partner_auto_recharge", "0") != "1":
            return None
        if not db.get_partner_key():
            return None
        product = db.get_setting("partner_default_product", "subscription") or "subscription"
        plan = db.get_setting("partner_default_plan", "plus")
        country = db.get_setting("partner_default_country", "us")
        auto_cancel = db.get_setting("partner_auto_cancel_renew", "1") == "1"
        std = db.get_setting("partner_default_standard_seats", "0")
        prem = db.get_setting("partner_default_premium_seats", "0")
        row = submit_order(
            email,
            product=product,
            plan=plan,
            country=country,
            standard_seats=int(std or 0),
            premium_seats=int(prem or 0),
            auto_cancel_renew=auto_cancel,
            raise_errors=False,
        )
        logger.info(
            "[partner] 自动代充已提交: %s product=%s plan=%s country=%s task=%s status=%s",
            email, product, plan, country, (row or {}).get("task_id"), (row or {}).get("status"),
        )
        return row
    except Exception:  # noqa: BLE001 - 代充绝不能影响注册
        logger.exception("[partner] 自动代充失败: %s", email)
        return None
