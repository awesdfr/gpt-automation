# -*- coding: utf-8 -*-
"""DPR 纯协议支付 · 公共库（2026-08-18 整理版）。

协议细节与当前入口见仓库 DOC/OPERATIONS.md：
- confirm 必须用完整页面模板（内嵌 payment_method_data + passive_captcha_token=P1_ +
  js_checksum/rv_timestamp + version=37af286416 + elements_session_client）
- approve：POST /backend-api/payments/checkout/approve + Bearer + CF cookie → {"result":"approved"}
- P1_ 两种获取方式：2captcha（dpr_pay_captcha.py）/ 浏览器 hcaptcha.execute（dpr_pay_nocaptcha.py）

依赖：v2rayN 10808（MY，1024 白名单前置）在线；cf_cookies.json 有效（过期用 AdsPower 刷新）。
"""
from __future__ import annotations

import json
import os
import random
import string
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

try:  # Chrome (curl_cffi) transport while a task runtime is active; urllib otherwise.
    from payment_runtime import open_request as _runtime_open_request
except Exception:  # pragma: no cover - standalone copy without payment_runtime
    _runtime_open_request = None

HERE = os.path.dirname(os.path.abspath(__file__))
PARENT = os.path.dirname(HERE)

FRONT = os.environ.get("DPR_FRONT", "http://127.0.0.1:10808")  # 本地前置（1024 白名单代理）
SV = "2025-03-31.basil; checkout_server_update_beta=v1; checkout_manual_approval_preview=v1"
SV_NOSPACE = "2025-03-31.basil;checkout_server_update_beta=v1;checkout_manual_approval_preview=v1"
VERSION = "01fea00c60"  # 2026-11-25 真实抓包（stripe.js/01fea00c60）；旧值 6581801a04 已过期，会导致 Radar 预拦截 generic_decline
STRIPE = "https://api.stripe.com/v1"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")

# 从真实浏览器 confirm 捕获的部署校验值（2026-08-24 页面真实支付抓包，observe-1787568426.json；
# ⚠️ 旧值（8/17）会导致 Stripe Radar 预拦截 generic_decline——必须用最新捕获值）
JS_CHECKSUM = "qto~d^n0=QU>a<eRUrbu]\\XyY[\\`d&m_]}q`U|_Oena>DWa>]#lNo?U^`w"
RV_TS = ("qto>n<Q=U&CyY&`>X^r<YNr<YN`<Y_C<Y_C<Y^`zY_`<Y^n{U>o&U&Cyd_T$Y&n;e=d>eO;&d&`C[OdCX_;>X&;>YOX<X&P;e&T$dRQud_\\#d%n{U>e&U&CyX=QyXud%Xun<X&;;XOL%XxnDe&#$dOT#[OLDeResdRL>XxL>eOLCe&eyeuordOX<XOX<XRXDYuT%dO$xe=\\#X%o?U^`w")

PLAN_NAMES = {
    "go": "chatgptgoplan", "plus": "chatgptplusplan",
    "pro5": "chatgptprolite", "pro20": "chatgptpro",
}
BILLING_MX = {
    "name": "skill",
    "line1": "Calle Vicente García Torres 235",
    "line2": "El Rosedal",
    "city": "Ciudad de México",
    "state": "CDMX",
    "postal_code": "04330",
    "country": "MX",
}
BILLING_US = {
    "name": "skill",
    "line1": "120 4th St",
    "city": "Juneau",
    "state": "AK",
    "postal_code": "99801",
    "country": "US",
}


def random_bill_name() -> str:
    """随机账单名字（与固定 'skill' 同风格的小写字母串，每次支付不同）。
    Stripe 不校验 billing name 格式（实测 'skill' 可用），纯随机字母安全。
    账单 email 固定取账号 JSON 的 user.email（被指定，不随机）。"""
    return "".join(random.choices(string.ascii_lowercase, k=random.randint(6, 10)))


class PayError(RuntimeError):
    pass


def cf_cookie_header() -> str:
    try:
        d = json.load(open(os.path.join(PARENT, "cf_cookies.json"), encoding="utf-8"))
        ck = d.get("cookies") or {}
        return "; ".join(f"{k}={v}" for k, v in ck.items())
    except Exception:
        return ""


def opener(proxy: str | None = None):
    """构造 urlopen。proxy 为空/None → 直连；否则走该代理（默认 FRONT）。"""
    p = proxy or FRONT
    handlers = {} if not p else {"http": p, "https": p}
    return urllib.request.build_opener(urllib.request.ProxyHandler(handlers))


def _open(req, proxy: str | None, timeout: float):
    """Prefer the task runtime transport (Chrome when enabled), else urllib."""
    if _runtime_open_request is not None:
        return _runtime_open_request(req, proxy or FRONT, timeout=timeout)
    return opener(proxy).open(req, timeout=timeout)


def http_json(url, *, token=None, payload=None, method=None, timeout=45, cookies=True,
              proxy: str | None = None):
    """平台 API（chatgpt.com/backend-api）请求。proxy 覆盖全局 FRONT（按账号指定出口）。"""
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if cookies:
        headers["Cookie"] = cf_cookie_header()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method or "POST")
    else:
        req = urllib.request.Request(url, headers=headers, method=method or "GET")
    try:
        with _open(req, proxy, timeout) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:2000]
        return {"_http_error": exc.code, "_body": detail}
    except Exception as exc:
        return {"_http_error": "net", "_body": str(exc)[:300]}


def stripe_form(url, data: dict, method="POST", proxy: str | None = None):
    """Stripe API（api.stripe.com/v1）表单请求。"""
    body = urllib.parse.urlencode(data).encode()
    headers = {"User-Agent": UA, "Accept": "application/json",
               "Content-Type": "application/x-www-form-urlencoded",
               "Origin": "https://js.stripe.com", "Referer": "https://js.stripe.com/",
               "Accept-Language": "en-US,en;q=0.9"}
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _open(req, proxy, 45) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:2000]
        return {"_http_error": exc.code, "_body": detail}
    except Exception as exc:
        return {"_http_error": "net", "_body": str(exc)[:300]}


def stripe_form_origin(url, data: dict, origin: str = "https://checkout.stripe.com", referer: str = "",
                       proxy: str | None = None):
    """Stripe API 表单请求（自定义 Origin/Referer——verify_challenge 由结账页发）。"""
    body = urllib.parse.urlencode(data).encode()
    headers = {"User-Agent": UA, "Accept": "application/json",
               "Content-Type": "application/x-www-form-urlencoded",
               "Origin": origin,
               "Referer": referer or origin + "/",
               "Accept-Language": "en-US,en;q=0.9"}
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with _open(req, proxy, 45) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:2000]
        return {"_http_error": exc.code, "_body": detail}
    except Exception as exc:
        return {"_http_error": "net", "_body": str(exc)[:300]}


def create_checkout(at: str, plan: str, proxy: str | None = None,
                    billing_country: str = "") -> tuple[str, str]:
    """建单（direct_purchase_redirect，PHP，无促销）。返回 (cs_id, pk)。
    billing_country 必须与出口 IP 国家一致：本机经 10808 用 MY；VPS 一次性模式出口 PH 用 PH。
    默认取环境变量 DPR_BILLING_COUNTRY（未设则 MY）。

    ⚠️ 2026-08-24 起：纯协议(urllib)建单返回假单（Stripe 侧 resource_missing），
    必须由浏览器页面真实发出（SentinelSDK 证明 + 页面 route 改写 body 指定 billing）。
    运行证据不随源码保存。"""
    billing_country = billing_country or os.environ.get("DPR_BILLING_COUNTRY") or "MY"
    created = http_json("https://chatgpt.com/backend-api/payments/checkout", token=at, cookies=True,
                       proxy=proxy, payload={
        "entry_point": "direct_purchase_redirect",
        "plan_name": plan,
        "billing_details": {"country": billing_country, "currency": "PHP",
                            "shouldUsePaidSubscriptionBillingCurrency": True},
        "checkout_ui_mode": "custom",
        "promo_code": "",
    })
    cs = created.get("checkout_session_id") or created.get("checkout", {}).get("checkout_session_id")
    if not cs:
        raise PayError(f"建单失败: {json.dumps(created, ensure_ascii=False)[:300]}")
    pk = created.get("publishable_key") or created.get("checkout", {}).get("publishable_key") or ""
    return cs, pk


def init_payment_page(cs: str, pk: str, stripe_js_id: str, proxy: str | None = None) -> dict:
    """payment_pages init。返回 {config_id, init_checksum, site_key, rqdata}。"""
    init = stripe_form(f"{STRIPE}/payment_pages/{cs}/init", {
        "browser_locale": "ms", "browser_timezone": "Asia/Kuala_Lumpur",
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[stripe_js_id]": stripe_js_id,
        "elements_session_client[locale]": "ms",
        "elements_session_client[is_aggregation_expected]": "false",
        "elements_options_client[saved_payment_method][enable_save]": "auto",
        "elements_options_client[saved_payment_method][enable_redisplay]": "auto",
        "key": pk, "_stripe_version": SV,
    }, proxy=proxy)
    return {
        "config_id": init.get("config_id") or "",
        "init_checksum": init.get("init_checksum") or "",
        "site_key": init.get("site_key") or "",
        "rqdata": init.get("rqdata") or "",
        "raw": init,
    }


def tax_region_mx(cs: str, pk: str, stripe_js_id: str, proxy: str | None = None,
                   billing: dict | None = None) -> int:
    """提交免税账单（tax_region）。返回应付金额（分）。billing 默认 MX，可传 US 免税州。"""
    b = billing or BILLING_MX
    tax = stripe_form(f"{STRIPE}/payment_pages/{cs}", {
        "eid": "NA", "key": pk,
        "tax_region[country]": b["country"], "tax_region[state]": b["state"],
        "tax_region[postal_code]": b["postal_code"],
        "tax_region[line1]": b["line1"], "tax_region[city]": b["city"],
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": "elements_session_placeholder",
        "elements_session_client[stripe_js_id]": stripe_js_id,
        "elements_session_client[locale]": "ms",
    }, proxy=proxy)
    ts = tax.get("total_summary") or {}
    due = ts.get("due")
    if due is None:
        due = tax.get("amount_total")
    if due is None:
        raise PayError(f"tax_region 无应付金额: {json.dumps(tax, ensure_ascii=False)[:300]}")
    return int(due)


def build_confirm(cs: str, pk: str, card: dict, email: str, stripe_js_id: str,
                  config_id: str, init_checksum: str, due: int, p1: str,
                  billing: dict | None = None, bill_name: str | None = None) -> dict:
    """构造 confirm 完整页面模板（内嵌 payment_method_data + P1_）。billing 默认 MX。
    bill_name: 账单名字覆盖（None → 用 billing 里的 name；传入则覆盖）。"""
    b = billing or BILLING_MX
    if bill_name:
        b = {**b, "name": bill_name}
    guid = uuid.uuid4().hex + "48c01e"
    muid = uuid.uuid4().hex + "67ffd5"
    sid = uuid.uuid4().hex + "0a845b"
    es_session = "elements_session_placeholder"
    es_config = str(uuid.uuid4())
    conf = {
        "guid": guid, "muid": muid, "sid": sid,
        "payment_method_data[billing_details][name]": b["name"],
        "payment_method_data[billing_details][email]": email,
        "payment_method_data[billing_details][address][line1]": b["line1"],
        "payment_method_data[billing_details][address][city]": b["city"],
        "payment_method_data[billing_details][address][postal_code]": b["postal_code"],
        "payment_method_data[billing_details][address][state]": b["state"],
        "payment_method_data[billing_details][address][country]": b["country"],
        "payment_method_data[type]": "card",
        "payment_method_data[card][number]": card["number"],
        "payment_method_data[card][cvc]": str(card["cvc"]),
        "payment_method_data[card][exp_year]": str(card["exp_year"] % 100),
        "payment_method_data[card][exp_month]": f"{card['exp_month']:02d}",
        "payment_method_data[allow_redisplay]": "limited",
        "payment_method_data[payment_user_agent]": f"stripe.js/{VERSION}; stripe-js-v3/{VERSION}; payment-element; deferred-intent",
        "payment_method_data[referrer]": "https://chatgpt.com",
        "payment_method_data[time_on_page]": str(random.randint(10000, 240000)),
        "payment_method_data[client_attribution_metadata][client_session_id]": stripe_js_id,
        "payment_method_data[client_attribution_metadata][checkout_session_id]": cs,
        "payment_method_data[client_attribution_metadata][merchant_integration_source]": "elements",
        "payment_method_data[client_attribution_metadata][merchant_integration_subtype]": "payment-element",
        "payment_method_data[client_attribution_metadata][merchant_integration_version]": "2021",
        "payment_method_data[client_attribution_metadata][payment_intent_creation_flow]": "deferred",
        "payment_method_data[client_attribution_metadata][payment_method_selection_flow]": "automatic",
        "payment_method_data[client_attribution_metadata][elements_session_id]": es_session,
        "payment_method_data[client_attribution_metadata][elements_session_config_id]": es_config,
        "payment_method_data[client_attribution_metadata][checkout_config_id]": config_id,
        "payment_method_data[client_attribution_metadata][merchant_integration_additional_elements][0]": "expressCheckout",
        "payment_method_data[client_attribution_metadata][merchant_integration_additional_elements][1]": "payment",
        "payment_method_data[client_attribution_metadata][merchant_integration_additional_elements][2]": "address",
        "init_checksum": init_checksum,
        "version": VERSION,
        "expected_amount": str(due),
        "js_checksum": JS_CHECKSUM,
        "rv_timestamp": RV_TS,
        "key": pk,
        "_stripe_version": SV_NOSPACE,
        "link_brand": "link",
        "expected_payment_method_type": "card",
        "return_url": f"https://checkout.stripe.com/c/pay/{cs}",
        "client_attribution_metadata[client_session_id]": stripe_js_id,
        "client_attribution_metadata[checkout_session_id]": cs,
        "client_attribution_metadata[merchant_integration_source]": "checkout",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_version]": "custom",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "automatic",
        "client_attribution_metadata[elements_session_id]": es_session,
        "client_attribution_metadata[elements_session_config_id]": es_config,
        "client_attribution_metadata[checkout_config_id]": config_id,
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": es_session,
        "elements_session_client[stripe_js_id]": stripe_js_id,
        "elements_session_client[locale]": "ms",
        "elements_session_client[is_aggregation_expected]": "false",
        "elements_options_client[saved_payment_method][enable_save]": "auto",
        "elements_options_client[saved_payment_method][enable_redisplay]": "auto",
        "passive_captcha_token": p1,
        "passive_captcha_ekey": "",
    }
    return conf


def do_confirm(cs: str, pk: str, conf: dict, proxy: str | None = None) -> dict:
    """confirm → 期望 submission_attempt.state=requires_approval。"""
    return stripe_form(f"{STRIPE}/payment_pages/{cs}/confirm", conf, proxy=proxy)


def do_approve(at: str, cs: str, proxy: str | None = None) -> dict:
    """approve（进程外 + CF cookie）。期望 {"result": "approved"}。"""
    return http_json("https://chatgpt.com/backend-api/payments/checkout/approve",
                     token=at, cookies=True, proxy=proxy,
                     payload={"checkout_session_id": cs, "processor_entity": "openai_llc"})


def payment_page_snapshot(cs: str, pk: str, proxy: str | None = None) -> dict:
    """Retrieve one Checkout Payment Page snapshot without mutating payment.

    This is deliberately separate from ``poll_payment_page`` so a
    ``requires_action`` hand-off can retain the original Intent's client
    secret and action type without confirming, approving, or creating again.
    """
    value = stripe_form(
        f"{STRIPE}/payment_pages/{cs}?key={pk}", {}, "GET", proxy=proxy
    )
    return value if isinstance(value, dict) else {}


def poll_payment_page(cs: str, pk: str, seconds: int = 120, quiet: bool = False,
                      proxy: str | None = None):
    """轮询 PI 状态。返回 (pi_status, decline_code, last_payment_error)。
    quiet=True 时不打印每轮状态（调度器批量场景用）。"""
    for i in range(max(1, seconds // 5)):
        time.sleep(5)
        st = payment_page_snapshot(cs, pk, proxy=proxy)
        if st.get("error"):
            return "error", "", json.dumps(st["error"], ensure_ascii=False)[:200]
        p2 = st.get("payment_intent") or {}
        pi_st = p2.get("status") if isinstance(p2, dict) else ""
        lpe = (p2.get("last_payment_error") or {}) if isinstance(p2, dict) else {}
        if not quiet:
            print(f"  [{i}] PI={pi_st} err={lpe.get('code','')} decline={lpe.get('decline_code','')}")
        if pi_st in ("succeeded", "requires_payment_method", "requires_action"):
            return pi_st, lpe.get("decline_code", ""), lpe
    return "timeout", "", {}


def parse_card(spec: str) -> dict:
    """卡号|月/年|cvc → {number, exp_month, exp_year, cvc}"""
    parts = [p.strip() for p in (spec or "").split("|")]
    if len(parts) != 3:
        raise PayError("卡号格式应为 卡号|月/年|cvc")
    cc, exp, cvc = parts
    mm, yy = exp.split("/")
    year = int(yy) + 2000 if int(yy) < 100 else int(yy)
    return {"number": cc.replace(" ", ""), "exp_month": int(mm), "exp_year": year, "cvc": cvc}


# ══════════════════════════════════════════════════════════════════════════
# NEWFLOW-2026-11：下面是 OpenAI 当前的真实支付链路（2026-11-25 抓包实测）
#
# 本文件上半部分（init_payment_page / tax_region_mx / build_confirm / do_confirm）
# 是 **旧链路**（payment_pages/init + payment_pages/confirm），现已失效，保留仅供
# 历史对照。新链路在 openai_checkout.py：
#
#   ① POST /backend-api/payments/checkout            → oaics_* 内部单
#   ② GET  api.stripe.com/v1/elements/sessions       ← 取代 payment_pages/init
#   ③ POST /backend-api/payments/checkout/taxes      → 免税金额
#   ④ POST api.stripe.com/v1/confirmation_tokens     ← 刷卡，拿 ctoken_*
#   ⑤ POST /backend-api/payments/checkout/confirm    {confirm_token}
#   ⑥ POST api.stripe.com/v1/payment_intents/{pi}/confirm
#   ⑦ POST api.stripe.com/v1/3ds2/authenticate
#   ⑧ GET  api.stripe.com/v1/payment_intents/{pi}    → 终态
#   ⑨ POST /backend-api/payments/checkout_session
#
# 关键差异：js_checksum / rv_timestamp 不再需要；改成
#   payment_method_data[radar_options][hcaptcha_token] = "P1_..."
# 且 Stripe.js 版本必须用 01fea00c60。
# ══════════════════════════════════════════════════════════════════════════

try:
    from . import openai_checkout as _oc  # 同目录（modules/shared）
except Exception:  # pragma: no cover - 单独运行时
    try:
        import openai_checkout as _oc  # type: ignore
    except Exception:
        _oc = None

if _oc is not None:
    # 新链路的统一入口（推荐用这些）
    create_checkout_v2 = _oc.create_checkout
    read_checkout_v2 = _oc.read_checkout
    elements_session = _oc.elements_session
    checkout_taxes = _oc.checkout_taxes
    extract_due = _oc.extract_due
    confirmation_token = _oc.confirmation_token
    openai_confirm = _oc.openai_confirm
    extract_payment_intent = _oc.extract_payment_intent
    stripe_confirm_pi = _oc.stripe_confirm_pi
    tds2_authenticate = _oc.tds2_authenticate
    poll_pi = _oc.poll_pi
    finish_session = _oc.finish_session
    BILLING_DE = _oc.BILLING_DE
    BILLING_AK = _oc.BILLING_AK
    NEWFLOW_OK = True
else:  # pragma: no cover
    NEWFLOW_OK = False


def pay_plus_v2(at, card, email, *, plan="pro20", billing=None, proxy=None,
                stripe_js_id="", hcaptcha_p1="", stop_at="taxes", log=print):
    """新链路的一站式封装。

    stop_at:
        "taxes"   —— 只到算税，返回 due（不刷卡，安全）
        "ctoken"  —— 到刷卡拿 ctoken（会真实向 Stripe 提交卡号，但不扣款）
        "confirm" —— 到 OpenAI confirm + Stripe payment_intents/confirm（**会扣款**）
    """
    if _oc is None:
        raise RuntimeError("openai_checkout 未加载")
    b = billing or BILLING_AK
    res = {"plan": plan, "billing": b.get("state"), "steps": []}

    co = _oc.create_checkout(at, plan, b["country"],
                             "USD" if b["country"] == "US" else "PHP", proxy=proxy)
    sid, pk = co["session_id"], co["publishable_key"]
    res.update(session_id=sid, publishable_key=pk)
    res["steps"].append({"checkout": sid[:30]})
    log(f"[1] 建单 {sid[:30]}")

    es = _oc.elements_session(sid, pk, amount=int(_expected(plan, b)), proxy=proxy,
                              stripe_js_id=stripe_js_id)
    res["steps"].append({"elements": es.get("elements_session_id")})
    log(f"[2] elements_session {es.get('elements_session_id')}")
    if stop_at == "checkout":
        return res

    tst, tj = _oc.checkout_taxes(at, sid, email, b, proxy=proxy)
    due = _oc.extract_due(tj)
    res.update(taxes_http=tst, due=due)
    res["steps"].append({"taxes": due})
    log(f"[3] taxes due={due} (HTTP {tst})")
    if stop_at == "taxes":
        return res

    ct = _oc.confirmation_token(pk, card, email, b,
                                elements_session_id=es.get("elements_session_id", ""),
                                config_id=es.get("config_id", ""),
                                stripe_js_id=es.get("stripe_js_id", ""),
                                hcaptcha_p1=hcaptcha_p1, proxy=proxy,
                                customer=es.get("customer", ""),
                                amount=due or 0)
    res["ctoken"] = ct["ctoken"]
    res["steps"].append({"ctoken": ct["ctoken"][:16]})
    log(f"[4] ctoken {ct['ctoken'][:16]}…")
    if stop_at == "ctoken":
        return res

    cst, cj = _oc.openai_confirm(at, sid, ct["ctoken"], proxy=proxy)
    pi = _oc.extract_payment_intent(cj)
    res.update(confirm_http=cst, payment_intent=pi.get("id"),
               client_secret=pi.get("client_secret"))
    res["steps"].append({"openai_confirm": cst, "pi": pi.get("id")})
    log(f"[5] openai confirm HTTP {cst} pi={pi.get('id')}")
    if not pi.get("id") or not pi.get("client_secret"):
        res["error"] = f"confirm 未返回 payment_intent: {str(cj)[:300]}"
        return res

    pst, pj = _oc.stripe_confirm_pi(pk, pi["id"], pi["client_secret"], ct["ctoken"],
                                    sid=sid, plan_type=_plan_tag(plan), proxy=proxy)
    res.update(stripe_confirm_http=pst)
    res["steps"].append({"stripe_confirm": pst})
    log(f"[6] stripe pi/confirm HTTP {pst}")

    if isinstance(pj, dict) and pj.get("status") == "requires_action":
        nra = (pj.get("next_action") or {}).get("type", "")
        res["requires_action"] = nra
        log(f"[7] requires_action: {nra}")

    status, err = _oc.poll_pi(pk, pi["id"], pi["client_secret"], proxy=proxy)
    res.update(final_status=status, last_error=err)
    log(f"[8] 终态 {status} {err.get('decline_code','')}")
    if status == "succeeded":
        try:
            _oc.finish_session(at, sid, proxy=proxy)
            log("[9] checkout_session 收尾完成")
        except Exception as exc:  # noqa: BLE001
            res["finish_error"] = str(exc)[:120]
    return res


def _expected(plan: str, billing: dict) -> int:
    key = (billing.get("country", "US"), PLAN_NAMES.get(plan, plan))
    return int(DUEC_V2.get(key, 0))


def _plan_tag(plan: str) -> str:
    return {"pro20": "pro", "pro5": "pro", "plus": "plus",
            "go": "go", "promax": "pro"}.get(plan, "pro")


# 新链路的免税应付表（抓到的是 US：20000）
DUEC_V2 = {}
if _oc is not None:
    DUEC_V2 = dict(_oc.DUEC)
