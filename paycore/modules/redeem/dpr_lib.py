# -*- coding: utf-8 -*-
"""Stripe 支付页纯协议库（ChatGPT 兑换：GO / PLUS / PRO 外部 cs_live_* 单）。

流程：init → tax_region（免税账单）→ build_confirm（内嵌 payment_method_data）
      → confirm → approve → poll。

- confirm 使用完整页面模板：js_checksum / rv_timestamp / version / elements_session_client
  （passive_captcha_token 可留空）。
- 仅使用标准库；代理通过函数参数或 REDEEM_PROXY 环境变量指定。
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

HERE = os.path.dirname(os.path.abspath(__file__))
PARENT = os.path.dirname(HERE)

FRONT = os.environ.get("REDEEM_PROXY", "")  # 代理出口；也可每次调用显式传 proxy
SV = "2025-03-31.basil; checkout_server_update_beta=v1; checkout_manual_approval_preview=v1"
SV_NOSPACE = "2025-03-31.basil;checkout_server_update_beta=v1;checkout_manual_approval_preview=v1"
VERSION = "6581801a04"  # 当前 stripe.js 版本（2026-08-30 从 js.stripe.com/v3/.deploy_status.json mainRevision 取前10位；旧值 d74221bc2a 在 8/29 stripe.js 更新后触发 generic_decline 预拦截）
STRIPE = "https://api.stripe.com/v1"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36")

# 从真实浏览器 confirm 捕获的部署校验值（2026-08-24 页面真实支付抓包，observe-1787568426.json；
# ⚠️ 旧值（8/17）会导致 Stripe Radar 预拦截 generic_decline——必须用最新捕获值）
JS_CHECKSUM = "qto~d^n0=QU>a<eRUrbu]\\XyY[\\`d&m_]}q`U|_Oena>DWa>]#lNo?U^`w"
RV_TS = ("qto>n<Q=U&CyY&`>X^r<YNr<YN`<Y_C<Y_C<Y^`zY_`<Y^n{U>o&U&Cyd_T$Y&n;e=d>eO;&d&`C[OdCX_;>X&;>YOX<X&P;e&T$dRQud_\\#d%n{U>e&U&CyX=QyXud%Xun<X&;;XOL%XxnDe&#$dOT#[OLDeResdRL>XxL>eOLCe&eyeuordOX<XOX<XRXDYuT%dO$xe=\\#X%o?U^`w")

PLAN_NAMES = {
    "go": "chatgptgoplan", "plus": "chatgptplusplan",
    "pro5": "chatgptprolite", "pro20": "chatgptpro",
    "promax": "chatgptpromax",
}
BILLING_MX = {
    "name": "cardholder",
    "line1": "Calle Vicente García Torres 235",
    "line2": "El Rosedal",
    "city": "Ciudad de México",
    "state": "CDMX",
    "postal_code": "04330",
    "country": "MX",
}
# 美国免税州账单地址（2026-08 实测；2026-10-04 US 单复测 AK/OR/DE/MT/NH 均 0 税）
BILLING_US_TAXFREE = {
    "AK": {"name": "cardholder", "line1": "120 4th St", "city": "Juneau",
           "state": "AK", "postal_code": "99801", "country": "US"},
    "OR": {"name": "cardholder", "line1": "832 SW 12th Ave", "city": "Portland",
           "state": "OR", "postal_code": "97205", "country": "US"},
    "DE": {"name": "cardholder", "line1": "1 Test Ave", "city": "Wilmington",
           "state": "DE", "postal_code": "19801", "country": "US"},
    "MT": {"name": "cardholder", "line1": "823 Eddy Ave", "city": "Missoula",
           "state": "MT", "postal_code": "59801", "country": "US"},
    "NH": {"name": "cardholder", "line1": "889 Elm St", "city": "Manchester",
           "state": "NH", "postal_code": "03101", "country": "US"},
}
BILLING_US = BILLING_US_TAXFREE["AK"]


def random_bill_name() -> str:
    """随机账单名字（小写字母串，每次支付不同）。
    Stripe 不校验 billing name 格式，纯随机字母安全。
    账单 email 取账号 JSON 的 user.email。"""
    return "".join(random.choices(string.ascii_lowercase, k=random.randint(6, 10)))


class PayError(RuntimeError):
    pass


def cf_cookie_header() -> str:
    """可选：Cloudflare cookie（从 CF_COOKIES_FILE 指向的 JSON 读取）。"""
    path = os.environ.get("CF_COOKIES_FILE", "")
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        ck = d.get("cookies") or d
        return "; ".join(f"{k}={v}" for k, v in ck.items())
    except Exception:
        return ""


def opener(proxy: str | None = None):
    """构造 urlopen。proxy 为空/None → 直连；否则走该代理（默认 FRONT）。"""
    p = proxy or FRONT
    handlers = {} if not p else {"http": p, "https": p}
    return urllib.request.build_opener(urllib.request.ProxyHandler(handlers))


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
        with opener(proxy).open(req, timeout=timeout) as resp:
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
        with opener(proxy).open(req, timeout=45) as resp:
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
        with opener(proxy).open(req, timeout=45) as resp:
            text = resp.read().decode("utf-8")
            return json.loads(text) if text else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:2000]
        return {"_http_error": exc.code, "_body": detail}
    except Exception as exc:
        return {"_http_error": "net", "_body": str(exc)[:300]}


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
