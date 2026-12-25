"""向导式支付 API：报价（不扣款）→ 提交 → 跟踪。

设计要点（参考成熟代充站的做法）：
  1. 报价与扣款严格分离 —— 用户先看到金额，确认后才提交
  2. 提交时二次校验金额，不一致就拒绝（对应今天的 TAX_PRESENT / preview drift）
  3. 提交即返回 task_id，之后只靠 task_id 跟踪，不需要重填
  4. 金额、卡号全程脱敏返回
"""
from __future__ import annotations

import json
import re
import sys
import time
import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/api/pay", tags=["pay-wizard"])

GPT = Path("/opt/paycore")
if str(GPT / "modules") not in sys.path:
    sys.path.insert(0, str(GPT / "modules"))

PLANS = {
    "go":       {"name": "GO",         "api": "chatgptgoplan",   "php": 26786,   "usd": 4.3},
    "plus":     {"name": "Plus",       "api": "chatgptplusplan", "php": 98214,   "usd": 15.6},
    "pro5":     {"name": "PRO 5x",     "api": "chatgptprolite",  "php": 579464,  "usd": 92.5},
    "pro20":    {"name": "PRO 20x",    "api": "chatgptpro",      "php": 891964,  "usd": 142.5},
    "promax":   {"name": "PRO MAX",    "api": "chatgptpromax",   "php": 2900893, "usd": 463.0},
    "business": {"name": "BUSINESS",   "api": "chatgptteamplan", "php": 290000,  "usd": 46.0},
}
# 升级链（需要账号已有订阅）
UPGRADE_PLANS = ("pro5", "pro20", "promax")
FREE_ONLY = ("go", "plus", "business")


def _mask_email(e: str) -> str:
    if not e or "@" not in e:
        return e or "—"
    n, d = e.split("@", 1)
    return (n[:2] + "***" + n[-1] if len(n) > 3 else n[:1] + "***") + "@" + d


def _mask_card(no: str) -> str:
    s = re.sub(r"\D", "", no or "")
    return ("**** **** **** " + s[-4:]) if len(s) >= 4 else "—"


def _parse_session(raw: str) -> dict:
    raw = (raw or "").strip()
    if not raw:
        raise HTTPException(status_code=400, detail="Session 为空")
    try:
        d = json.loads(raw)
    except Exception:
        raise HTTPException(status_code=400, detail="Session 不是合法 JSON")
    if not isinstance(d, dict):
        raise HTTPException(status_code=400, detail="Session 必须是 JSON 对象")
    # 官网新版 /api/auth/session 结构更宽，核心两 token 仍在顶层；但来源不同键名
    # 会变（注册链库存下划线 session_token/access_token），两种都接受。
    if not (d.get("sessionToken") or d.get("session_token")
            or d.get("accessToken") or d.get("access_token")):
        raise HTTPException(status_code=400,
                            detail="Session 缺少 sessionToken/accessToken，请重新获取")
    return d


def _card_dict(payload) -> dict:
    no = re.sub(r"\D", "", payload.card_number or "")
    if not (12 <= len(no) <= 19):
        raise HTTPException(status_code=400, detail="卡号位数不正确")
    mon = re.sub(r"\D", "", payload.exp_month or "")
    yr = re.sub(r"\D", "", payload.exp_year or "")
    if not (1 <= len(mon) <= 2 and len(yr) in (2, 4)):
        raise HTTPException(status_code=400, detail="有效期格式不正确")
    if not (3 <= len(payload.cvv or "") <= 4):
        raise HTTPException(status_code=400, detail="安全码格式不正确")
    y = int(yr)
    if y < 100:
        y += 2000
    return {"card_no": no, "cvv": payload.cvv, "exp_month": int(mon),
            "exp_year": y, "masked": _mask_card(no)}


def _settings_map() -> dict:
    """读全量设置（卡台凭据、卡币种、汇率兜底值都在这里）。"""
    import sqlite3
    conn = sqlite3.connect(str(GPT / "data" / "paycore.db"), timeout=15)
    try:
        return dict(conn.execute("select key, value from settings").fetchall())
    finally:
        conn.close()


def _php_rate() -> float:
    """PHP→USD 实时汇率。原先走 provider.card.pricing 拿不到时硬编码 62.83，
    汇率一漂报价就错，这里改用 fx.usd_rate_for（带缓存与手动兜底）。"""
    try:
        from app import fx
        rate, _src = fx.usd_rate_for("PHP", settings=_settings_map())
        rate = float(rate)
        if rate > 0:
            return rate
    except Exception:
        pass
    return 62.83


def _quote_codex(req, sess: dict) -> dict:
    """Codex 额度报价。

    授权额 = 数量 × 单价（CODEX_CREDIT_UNIT_MINOR，PHP 为 226 分/credit，
    即 250 credits = ₱565），与 domains.codex_authorized 同一口径。
    """
    from app.domains import (CODEX_CREDIT_UNIT_MINOR, CODEX_QUANTITY_MAX,
                             CODEX_QUANTITY_MIN, CODEX_QUANTITY_STEP)

    qty = int(req.quantity or 0)
    if qty < CODEX_QUANTITY_MIN or qty > CODEX_QUANTITY_MAX:
        raise HTTPException(status_code=400,
                            detail="Credits 数量须在 %d–%d 之间"
                                   % (CODEX_QUANTITY_MIN, CODEX_QUANTITY_MAX))
    if qty % CODEX_QUANTITY_STEP:
        raise HTTPException(status_code=400,
                            detail="Credits 数量须是 %d 的整数倍" % CODEX_QUANTITY_STEP)

    unit = int(CODEX_CREDIT_UNIT_MINOR["PHP"])
    amount = qty * unit
    rate = _php_rate()
    email = ((sess.get("user") or {}).get("email") or "").strip()
    plan_now = ((sess.get("account") or {}).get("planType") or "free").lower()

    return {
        "ok": True,
        "plan": "codex",
        "plan_name": "Codex 额度",
        "mode": "credits",
        "quantity": qty,
        "unit_php_minor": unit,
        "email": email,
        "email_masked": _mask_email(email),
        "account_id": ((sess.get("account") or {}).get("id") or ""),
        "current_plan": plan_now,
        "billing_country": "ph",
        "rate_php_per_usd": round(rate, 4),
        "amount_php": amount,
        "amount_php_major": amount / 100.0,
        "amount_usd": round(amount / 100.0 / rate, 2),
        "requires_subscription": False,
        "eligible": True,
        "warnings": [],
        "quoted_at": int(time.time()),
    }


def _rate_for(currency: str) -> float:
    """任意币种 → USD 汇率（带兜底）。"""
    cur = (currency or "PHP").upper()
    try:
        from app import fx
        rate, _src = fx.usd_rate_for(cur, settings=_settings_map())
        rate = float(rate)
        if rate > 0:
            return rate
    except Exception:
        pass
    return 62.83 if cur == "PHP" else 1.0


def _quote_business(req, sess: dict) -> dict:
    """Business 席位报价。

    授权额 = 标准席位 × 单价 + 高级席位 × 5 × 单价
    （PH 标准席位 ₱1450；高级席位按 5 倍计）
    规则与 domains.guard_business 完全一致：总数 2–200，且至少 1 个标准席位。
    """
    from app.domains import (BUSINESS_CURRENCY, BUSINESS_PREMIUM_MULTIPLIER,
                             BUSINESS_STANDARD_UNIT_MINOR)

    country = (getattr(req, "billing_country", "") or "ph").lower()
    if country not in BUSINESS_STANDARD_UNIT_MINOR:
        raise HTTPException(status_code=400,
                            detail="Business 目前仅支持 PH / EG / CL")

    std = int(getattr(req, "standard_seats", 0) or 0)
    prem = int(getattr(req, "premium_seats", 0) or 0)
    total = std + prem
    if total < 2 or total > 200:
        raise HTTPException(status_code=400,
                            detail="席位总数须在 2–200，当前 %d" % total)
    if std < 1:
        raise HTTPException(status_code=400, detail="至少需要 1 个标准席位")

    unit = int(BUSINESS_STANDARD_UNIT_MINOR[country])
    currency = BUSINESS_CURRENCY[country]
    amount = std * unit + prem * BUSINESS_PREMIUM_MULTIPLIER * unit
    rate = _rate_for(currency)

    email = ((sess.get("user") or {}).get("email") or "").strip()
    plan_now = ((sess.get("account") or {}).get("planType") or "free").lower()
    decimals = 0 if currency in ("CLP", "JPY", "KRW", "VND") else 2
    major = amount if decimals == 0 else amount / 100.0

    return {
        "ok": True,
        "plan": "business",
        "plan_name": "Business",
        "mode": "business",
        "standard_seats": std,
        "premium_seats": prem,
        "seat_total": total,
        "unit_minor": unit,
        "premium_multiplier": BUSINESS_PREMIUM_MULTIPLIER,
        "email": email,
        "email_masked": _mask_email(email),
        "account_id": ((sess.get("account") or {}).get("id") or ""),
        "current_plan": plan_now,
        "billing_country": country,
        "billing_currency": currency,
        "rate_php_per_usd": round(rate, 4),
        "amount_php": amount,
        "amount_php_major": major,
        "amount_usd": round(major / rate, 2),
        "requires_subscription": False,
        "eligible": True,
        "warnings": ["Business 的自动续费需在目标账号工作空间的「账单」页自行关闭"]
                    if prem == 0 else [],
        "quoted_at": int(time.time()),
    }


def _issue_card_from_cardplatform(plan: str, amount_minor: int, *, bill_name: str = "") -> dict:
    """用内部卡台（卡台）开一张卡 —— 对应前端「系统自动配卡」。

    开卡额度按 fx.card_amount 的公式：`目标金额 ÷ 汇率 × 缓冲 + 固定余量(U)`，
    币种取 settings.card_currency（默认 USD）。

    返回结构与 _card_dict 同构（含 card_no / cvv，仅供后端执行支付用，
    对外一律只给 masked），额外带 order_no 供成功后销卡追溯。
    """
    from app import fx, names
    from app.cardplatform import client_from_settings, parse_validity

    settings = _settings_map()
    if not (settings.get("card_app_key") or "").strip():
        raise RuntimeError("卡台未配置：请在「设置」页填写卡台 appKey / appSecret")

    amt = fx.card_amount(int(amount_minor), "PHP", settings=settings)
    if not amt.get("ok"):
        raise RuntimeError(amt.get("error") or "开卡额度计算失败")

    holder = bill_name or names.random_name(country="ph", upper=True)
    client = client_from_settings(settings)
    res = client.create_card(
        amount=amt["amount"],
        currency=amt["currency"],
        remark=("wizard:%s" % plan)[:100],
        order_title=("ChatGPT %s" % plan.upper())[:60],
        order_guest=holder,
    )
    if not res.get("ok"):
        raise RuntimeError("卡台开卡失败 [%s] %s"
                           % (res.get("code"), str(res.get("msg"))[:120]))

    data = res.get("data") or {}
    if not isinstance(data, dict):
        raise RuntimeError("卡台返回结构异常")
    no = str(data.get("cardNo") or data.get("card_no") or "").strip()
    cvv = str(data.get("cvvPassword") or data.get("cvv") or "").strip()
    validity = str(data.get("validityDate") or data.get("validity") or "").strip()
    if not (no and cvv and validity):
        raise RuntimeError("卡台返回缺少卡号/CVV/有效期：%s"
                           % json.dumps(data, ensure_ascii=False)[:160])

    exp_month, exp_year = parse_validity(validity)
    return {
        "card_no": no,
        "cvv": cvv,
        "exp_month": exp_month,
        "exp_year": exp_year,
        "masked": _mask_card(no),
        "order_no": str(data.get("orderNo") or ""),
        "holder": holder,
        "amount": amt.get("amount"),
        "amount_currency": amt.get("currency"),
        "rate": amt.get("rate"),
    }


class QuoteReq(BaseModel):
    session: str = ""
    plan: str = "plus"
    mode: str = "subscribe"        # subscribe | upgrade | credits | business
    quantity: int = 1
    standard_seats: int = 0        # Business 标准席位
    premium_seats: int = 0         # Business 高级席位
    billing_country: str = "ph"


@router.post("/quote")
def quote(req: QuoteReq):
    """算价：只查实时金额，不创建订单、不提交卡。"""
    plan = (req.plan or "").lower()
    if plan == "codex":
        return _quote_codex(req, _parse_session(req.session))
    if plan == "business":
        return _quote_business(req, _parse_session(req.session))
    if plan not in PLANS:
        raise HTTPException(status_code=400, detail="未知套餐: %s" % plan)
    sess = _parse_session(req.session)
    email = ((sess.get("user") or {}).get("email") or "").strip()
    acc_id = (sess.get("account") or {}).get("id") or ""
    plan_now = ((sess.get("account") or {}).get("planType") or "free").lower()

    # 本地推算（基于套餐表 + 实时汇率）
    p = PLANS[plan]
    rate = _php_rate()
    base_usd = p["php"] / 100.0 / rate

    out = {
        "ok": True,
        "plan": plan,
        "plan_name": p["name"],
        "mode": req.mode,
        "email": email,
        "email_masked": _mask_email(email),
        "account_id": acc_id,
        "current_plan": plan_now,
        "rate_php_per_usd": round(rate, 4),
        "amount_php": p["php"],
        "amount_php_major": p["php"] / 100.0,
        "amount_usd": round(base_usd, 2),
        "requires_subscription": plan in UPGRADE_PLANS,
        "eligible": True,
        "warnings": [],
        "quoted_at": int(time.time()),
    }

    # 资格校验
    if req.mode == "upgrade" or plan in UPGRADE_PLANS:
        if plan_now == "free":
            out["eligible"] = False
            out["warnings"].append(
                "当前账号是 free，升级链要求已有 Plus/GO。请改用「订阅充值」。")
        else:
            # 差价 = 目标 - 当前
            cur = PLANS.get(plan_now, {}).get("php", 0)
            diff = max(0, p["php"] - cur)
            out["diff_php"] = diff
            out["diff_usd"] = round(diff / 100.0 / rate, 2)
            out["amount_php"] = diff
            out["amount_usd"] = out["diff_usd"]
            out["current_plan_php"] = cur
    else:
        if plan_now not in ("free", ""):
            out["warnings"].append(
                "该账号当前已是 %s，直接买 %s 可能被拒（ACCOUNT_SUBSCRIPTION_ACTIVE）。"
                "如需更高档位请用「订阅升级」。" % (plan_now, p["name"]))

    # 建议卡额：按「目标金额 ÷ 汇率 × 缓冲 + 固定余量」算，与自动开卡同源
    from app import fx
    _amt = fx.card_amount(p["php"], "PHP", settings=_settings_map())
    out["suggested_card_usd"] = (_amt.get("amount") if _amt.get("ok")
                                 else round(out["amount_usd"] + 20))
    return out


class CardInfo(BaseModel):
    card_number: str = ""
    exp_month: str = ""
    exp_year: str = ""
    cvv: str = ""
    bill_name: str = ""


class SubmitReq(BaseModel):
    session: str = ""
    plan: str = "plus"
    mode: str = "subscribe"
    card: CardInfo = CardInfo()
    auto_issue_card: bool = True          # 系统自动配卡
    quoted_amount_minor: int | None = None  # 核对页上的金额（用于二次校验）
    close_auto_renew: bool = True
    billing_country: str = "ph"
    task_id: str = ""
    quantity: int = 0                     # Codex 额度数量
    standard_seats: int = 0               # Business 标准席位
    premium_seats: int = 0                # Business 高级席位


@router.post("/submit")
def submit(req: SubmitReq):
    """提交支付。会做金额二次校验；通过后进入处理队列。"""
    plan = (req.plan or "").lower()
    if plan not in PLANS and plan not in ("codex", "business"):
        raise HTTPException(status_code=400, detail="未知套餐: %s" % plan)
    sess = _parse_session(req.session)

    country = str(req.billing_country or "ph").lower()
    std_seats = int(req.standard_seats or 0)
    prem_seats = int(req.premium_seats or 0)

    # 二次金额校验（对应成熟站点的「金额保护」）
    if plan == "codex":
        from app.domains import codex_authorized
        expected = codex_authorized(int(req.quantity or 0), "PHP")
    elif plan == "business":
        from app.domains import BUSINESS_STANDARD_UNIT_MINOR, business_authorized
        if country not in BUSINESS_STANDARD_UNIT_MINOR:
            raise HTTPException(status_code=400,
                                detail="Business 目前仅支持 PH / EG / CL")
        expected = business_authorized(country, std_seats, prem_seats)
    else:
        expected = PLANS[plan]["php"]
        if req.mode == "upgrade":
            plan_now = ((sess.get("account") or {}).get("planType") or "free").lower()
            cur = PLANS.get(plan_now, {}).get("php", 0)
            expected = max(0, expected - cur)
    if req.quoted_amount_minor is not None and abs(int(req.quoted_amount_minor) - expected) > 1:
        raise HTTPException(
            status_code=409,
            detail="金额已变动（核对时 %s，当前 %s），已阻止提交，请重新核对。"
                   % (req.quoted_amount_minor, expected))

    tid = req.task_id or ("TASK-%s-%s" % (
        time.strftime("%Y%m%d"), uuid.uuid4().hex[:12].upper()))

    # 卡：二选一 —— 用户自带卡，或用内部卡台开卡（对应前端「系统自动配卡」）
    card = {}
    card_note = ""
    if req.auto_issue_card or not req.card.card_number:
        try:
            card = _issue_card_from_cardplatform(
                plan, expected,
                bill_name=str(getattr(req, "bill_name", "") or ""))
            card_note = "auto_issued"
        except Exception as exc:
            raise HTTPException(status_code=502,
                                detail="自动配卡失败：%s" % str(exc)[:150])
    else:
        card = _card_dict(req.card)
        card_note = "user_provided"

    # 记录任务（复用工作台的任务表，便于统一跟踪）
    payload = {
        "plan": plan, "mode": req.mode, "email": ((sess.get("user") or {}).get("email")),
        "task_id": tid, "amount_php": expected, "card": card.get("masked"),
        "card_note": card_note, "billing_country": req.billing_country,
        "close_auto_renew": req.close_auto_renew,
        "submitted_at": time.time(),
    }
    # 持卡人姓名不留空（上游对空 bill_name 会直接报错）
    holder = str(card.get("holder") or "").strip()
    if not holder:
        try:
            from app import names
            holder = names.random_name(country)
        except Exception:
            holder = "cardholder"
    card["holder"] = holder

    # 接入真实执行链：真实域 + 加密 payload + runner.enqueue()
    dispatch: dict = {}
    try:
        dispatch = _dispatch_to_runner(
            tid=tid, plan=plan, mode=req.mode, sess=sess, card=card,
            holder=holder, amount_minor=expected, country=country,
            quantity=int(req.quantity or 0),
            std_seats=std_seats, prem_seats=prem_seats,
        )
    except Exception as exc:
        dispatch = {"enqueued": False, "error": str(exc)[:200]}
        try:
            _log_task(tid, plan, req.mode, payload)
        except Exception:
            pass

    return {
        "ok": True,
        "task_id": tid,
        "plan": plan,
        "plan_name": PLANS[plan]["name"],
        "mode": req.mode,
        "email_masked": _mask_email((sess.get("user") or {}).get("email") or ""),
        "amount_php": expected,
        "amount_usd": round(expected / 100.0 / 62.83, 2),
        "card_masked": card.get("masked"),
        "card_source": card_note,
        "status": "queued",
        "dispatch": dispatch,
        "steps": [
            {"key": "queued",   "label": "排队",     "state": "active"},
            {"key": "running",  "label": "开始充值", "state": "pending"},
            {"key": "done",     "label": "充值完成", "state": "pending"},
        ],
    }


def _dispatch_to_runner(*, tid: str, plan: str, mode: str, sess: dict, card: dict,
                        holder: str, amount_minor: int, country: str = "ph",
                        quantity: int = 0, std_seats: int = 0,
                        prem_seats: int = 0) -> dict:
    """把向导提交接入真实执行链（真实域 + 加密 payload + 入队）。

    域映射：
      订阅充值（go/plus/pro5/pro20/promax/business）→ business 域
          （oaics_processor 的 PLAN_API 覆盖全部套餐，靠 payload.plan_type 派发）
      订阅升级（目标 pro5/pro20/promax）            → upgrade_pro5/pro20/promax
      额度兑换                                      → codex_credit

    payload 走 tasks.payload_enc 加密落库，执行器经 stdin 一行 JSON 交给处理器。
    出口在任务创建时绑定，缺失时执行器会直接判 CONSOLE_NO_PROXY。
    """
    from app import domains as dm
    from app.server import cipher, runner, store

    plan = (plan or "").lower()
    mode = (mode or "subscribe").lower()

    if mode == "upgrade":
        domain_key = "upgrade_" + plan
    elif mode in ("credits", "codex"):
        domain_key = "codex_credit"
    else:
        domain_key = "business"

    spec = dm.DOMAINS.get(domain_key)
    if spec is None:
        raise RuntimeError("执行域不存在: %s" % domain_key)

    if domain_key == "codex_credit":
        payload_plan = "codex_credit"
    elif mode == "upgrade":
        payload_plan = domain_key
    else:
        payload_plan = plan          # plus / go / pro5 / promax / business …

    payload: dict = {
        "task_id": tid,
        "plan_type": payload_plan,
        "session_json": json.dumps(sess, ensure_ascii=False),
        "bill_name": holder or "",
        "billing_country": country,
        "authorized_amount_minor": int(amount_minor),
        "authorized_currency": "PHP",
    }
    if domain_key == "codex_credit":
        payload["credit_quantity"] = int(quantity)
    if domain_key == "business" and mode != "upgrade":
        payload["business_standard_seats"] = int(std_seats or 2)
        payload["business_premium_seats"] = int(prem_seats or 0)

    # 卡字段用驼峰名（处理器契约），cvv 缺失会被执行器拒绝
    payload.update({
        "cardNumber": str(card.get("card_no") or ""),
        "expMonth": int(card.get("exp_month") or 0),
        "expYear": int(card.get("exp_year") or 0),
        "cvv": str(card.get("cvv") or ""),
    })
    if not payload["cvv"]:
        raise RuntimeError("缺少 CVV，无法提交执行")

    payload.update({
        "queue": spec.queue,
        "processor_type": {"payment": "dpr_worker_byoc",
                           "codex": "dpr_worker_codex",
                           "upgrade": "dpr_worker_upgrade"}.get(spec.queue, "dpr_worker_byoc"),
        "task_status": "submitted",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "__queue": spec.queue,
    })

    # 出口：任务创建即绑定，列表里立刻能看到匹配到的 IP
    proxy_meta = {"proxy_id": None, "proxy_label": "", "proxy_masked": "",
                  "proxy_exit_ip": ""}
    proxy_error = ""
    try:
        if store.get_setting("auto_proxy", "1") == "1":
            assigned = runner.assign_proxy(country.upper())
            if assigned and assigned.get("proxy_id"):
                proxy_meta.update({
                    "proxy_id": assigned.get("proxy_id"),
                    "proxy_label": assigned.get("label") or "",
                    "proxy_masked": assigned.get("masked") or "",
                    "proxy_exit_ip": assigned.get("exit_ip") or "",
                })
                payload["__proxy_id"] = int(assigned["proxy_id"])
            else:
                proxy_error = "未能分配出口（代理池为空）"
        else:
            proxy_error = "auto_proxy 已关闭，且未指定出口"
    except Exception as exc:
        proxy_error = "出口分配异常: %s" % str(exc)[:120]

    summary = " · ".join([p for p in (
        spec.title, country.upper(),
        ("%d标准+%d高级" % (payload["business_standard_seats"],
                            payload["business_premium_seats"]))
        if domain_key == "business" and mode != "upgrade" else "",
        ("%d credits" % quantity) if domain_key == "codex_credit" else "",
        "%s %s" % (payload["authorized_amount_minor"], payload["authorized_currency"]),
    ) if p])

    store.create_task(
        task_id=tid, queue=spec.queue, domain=domain_key,
        plan_type=payload_plan, payload_enc=cipher.seal_json(payload),
        summary=summary, status="queued",
        proxy_id=proxy_meta["proxy_id"],
        proxy_label=proxy_meta["proxy_label"],
        proxy_masked=proxy_meta["proxy_masked"],
        proxy_exit_ip=proxy_meta["proxy_exit_ip"],
        card_id=None,
        card_order_no=str(card.get("order_no") or ""),
        card_masked=str(card.get("masked") or ""),
    )
    store.log_event(tid, "任务已创建：%s%s"
                    % (summary, ("｜出口 " + proxy_meta["proxy_exit_ip"])
                       if proxy_meta["proxy_id"] else "｜未绑定出口"), "info")

    runner.enqueue(tid)
    return {"domain": domain_key, "queue": spec.queue, "summary": summary,
            "enqueued": True, "proxy": proxy_meta, "proxy_error": proxy_error}


def _log_task(tid: str, plan: str, mode: str, payload: dict) -> None:
    import sqlite3
    db = GPT / "data" / "paycore.db"
    conn = sqlite3.connect(str(db), timeout=10)
    try:
        conn.execute(
            "insert into tasks (task_id, queue, domain, plan_type, summary, status, "
            "created_at, started_at) values (?,?,?,?,?,?,?,?)",
            (tid, "wizard", "wizard_%s" % mode, plan,
             "%s · %s · %s" % (payload.get("email"), plan, payload.get("card")),
             "pending", time.time(), time.time()))
        conn.commit()
    finally:
        conn.close()


@router.get("/task/{tid}")
def task_state(tid: str):
    """按任务编号查询状态（前端轮询用）。"""
    import sqlite3
    db = GPT / "data" / "paycore.db"
    conn = sqlite3.connect(str(db), timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        r = conn.execute(
            "select task_id, domain, plan_type, status, error_code, outcome_step, "
            "outcome_detail, created_at, finished_at from tasks where task_id=?",
            (tid,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="任务不存在")
        st = (r["status"] or "").lower()
        step = 0
        if st in ("running", "pending"):
            step = 1
        elif st in ("completed", "success", "done"):
            step = 3
        elif st in ("failed", "error", "manual_review"):
            step = 2
        return {
            "task_id": r["task_id"], "status": r["status"],
            "plan_type": r["plan_type"], "domain": r["domain"],
            "error_code": r["error_code"], "outcome_step": r["outcome_step"],
            "created_at": r["created_at"], "finished_at": r["finished_at"],
            "progress_step": step,
            "needs_action": st in ("manual_review",) or
                            (r["error_code"] or "") in ("UPGRADE_BINDING_CHALLENGE",
                                                        "requires_action"),
            "result": _safe_json(r["outcome_detail"]),
        }
    finally:
        conn.close()


def _safe_json(s):
    if not s:
        return None
    try:
        return json.loads(s)
    except Exception:
        return str(s)[:300]


class BatchQuery(BaseModel):
    ids: str = ""


@router.post("/query")
def batch_query(req: BatchQuery):
    """批量查询（编号/卡密，换行或逗号分隔，最多 100 条）。"""
    raw = re.split(r"[\s,;]+", (req.ids or "").strip())
    ids = [x for x in raw if x][:100]
    if not ids:
        raise HTTPException(status_code=400, detail="请输入任务编号")
    import sqlite3
    db = GPT / "data" / "paycore.db"
    conn = sqlite3.connect(str(db), timeout=10)
    conn.row_factory = sqlite3.Row
    out = []
    try:
        for i in ids:
            r = conn.execute(
                "select task_id, domain, plan_type, status, error_code, outcome_step, "
                "created_at from tasks where task_id=? or task_id like ?",
                (i, "%" + i + "%")).fetchone()
            if not r:
                out.append({"query": i, "found": False})
                continue
            out.append({"query": i, "found": True, "task_id": r["task_id"],
                        "status": r["status"], "plan_type": r["plan_type"],
                        "error_code": r["error_code"],
                        "outcome_step": r["outcome_step"],
                        "created_at": r["created_at"]})
    finally:
        conn.close()
    ok = sum(1 for x in out if x.get("found") and
             str(x.get("status")).lower() in ("completed", "success", "done"))
    return {"requested": len(ids), "found": sum(1 for x in out if x.get("found")),
            "succeeded": ok, "items": out}
