# -*- coding: utf-8 -*-
"""OpenAI 订阅支付（2026-11 新链路）—— 完全按真实抓包实现。

抓包来源：chatgpt.comxinde.har（2026-11-25，Pro $200，DE 免税）

    ​① GET  /backend-api/checkout_pricing_config/configs/{CC}      取该国的价格表
    ② POST /backend-api/payments/checkout                          建单 → oaics_* 内部单
    ③ GET  /backend-api/payments/checkout/openai_llc/{oaics}       读会话
    ④ GET  api.stripe.com/v1/elements/sessions                     ← 取代旧的 payment_pages/init
    ⑤ POST /backend-api/payments/checkout/taxes                    账单地址 → 金额（DE = 0 税）
    ⑥ POST api.stripe.com/v1/confirmation_tokens                   ← 刷卡，拿 ctoken_*（含 P1_ 验证码）
    ⑦ POST /backend-api/payments/checkout/confirm                  {confirm_token}
    ⑧ POST api.stripe.com/v1/payment_intents/{pi}/confirm          Stripe 扣款
    ⑨ POST api.stripe.com/v1/3ds2/authenticate                     3DS 指纹
    ⑩ GET  api.stripe.com/v1/payment_intents/{pi}                  查终态
    ⑪ POST /backend-api/payments/checkout_session                  收尾

与旧 dpr_lib 的关键差异（旧实现已失效）：
    · Stripe.js 版本 6581801a04 → **01fea00c60**（旧值会被 Radar 预拦截）
    · 不再走 payment_pages/init / payment_pages.confirm，改走 elements/sessions + confirmation_tokens
    · confirm 只传 confirm_token，卡信息在 confirmation_tokens 阶段就提交了
    · `payment_method_data[radar_options][hcaptcha_token]` 需要 P1_ 开头的 hCaptcha token
    · 建单 body 增加 checkout_source / entry_point / purchase_attempt_id
"""
from __future__ import annotations

import json
import os
import random
import re
import string
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

STRIPE_JS_ID = "409dbefc85"          # 2026-12-24 支付成功抓包（支付gpt抓包.har.com）
STRIPE_VERSION = "2025-03-31.basil"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")

# 免税账单（DE 与 AK 都实测 0 税）
BILLING_DE = {"name": "cardholder", "line1": "2200 Lake Floyd Circle", "line2": "",
              "city": "Wilmington", "state": "DE", "postal_code": "19801", "country": "US"}
BILLING_AK = {"name": "cardholder", "line1": "120 4th St", "line2": "",
              "city": "Juneau", "state": "AK", "postal_code": "99801", "country": "US"}
BILLING_MX = {"name": "cardholder", "line1": "Calle Vicente García Torres 235",
              "line2": "El Rosedal", "city": "Ciudad de México", "state": "CDMX",
              "postal_code": "04330", "country": "MX"}

PLAN_NAMES = {"go": "chatgptgoplan", "plus": "chatgptplusplan",
              "pro5": "chatgptprolite", "pro20": "chatgptpro",
              "promax": "chatgptpromax", "business": "chatgptteamplan",
              "pro": "chatgptpro"}

# 免税应付（最小货币单位）—— 与线上常量一致
DUEC = {
    ("PH", "chatgptgoplan"): 26786, ("PH", "chatgptplusplan"): 98214,
    ("PH", "chatgptprolite"): 579464, ("PH", "chatgptpro"): 891964,
    ("PH", "chatgptpromax"): 2900893, ("PH", "chatgptteamplan"): 290000,
    ("EG", "chatgptgoplan"): 19298, ("EG", "chatgptprolite"): 473684,
    ("EG", "chatgptteamplan"): 230000,
    ("CL", "chatgptprolite"): 86365, ("CL", "chatgptpromax"): 428563,
    ("CL", "chatgptteamplan"): 43200,
    ("US", "chatgptgoplan"): 800, ("US", "chatgptplusplan"): 2000,
    ("US", "chatgptpro"): 20000, ("US", "chatgptpromax"): 50000,
}


# ---- 按出口国家匹配账单（建单硬要求：billing country == 出口 IP 国家） ----
BILLING_CA = {"name": "Jason Miller", "line1": "100 King St W", "line2": "",
              "city": "Toronto", "state": "ON", "postal_code": "M5X 1A9", "country": "CA"}
BILLING_GB = {"name": "James Wilson", "line1": "10 Downing Street", "line2": "",
              "city": "London", "state": "England", "postal_code": "SW1A 2AA",
              "country": "GB"}
BILLING_JP = {"name": "Taro Yamada", "line1": "1-1 Chiyoda", "line2": "",
              "city": "Chiyoda", "state": "Tokyo", "postal_code": "100-0001",
              "country": "JP"}

COUNTRY_CURRENCY = {"US": "USD", "CA": "CAD", "GB": "GBP", "JP": "JPY",
                    "PH": "PHP", "EG": "EGP", "CL": "CLP", "AU": "AUD",
                    "DE": "EUR", "FR": "EUR", "SG": "SGD"}

BILLING_BY_COUNTRY = {"US": BILLING_AK, "CA": BILLING_CA, "GB": BILLING_GB,
                      "JP": BILLING_JP, "PH": BILLING_MX, "EG": BILLING_AK,
                      "CL": BILLING_AK}


def detect_exit_country(proxy=None, timeout=12):
    """探测代理出口国家（不消耗 OpenAI 配额）。"""
    try:
        st, j = http_json("http://ip-api.com/json/?fields=countryCode,country,query",
                          method="GET", proxy=proxy)
        if isinstance(j, dict) and j.get("countryCode"):
            return j["countryCode"].upper(), j.get("query", "")
    except Exception:
        pass
    try:
        import subprocess  # noqa: PLC0415
        p = subprocess.run(["curl", "-s", "-m", str(timeout)] +
                           (["-x", proxy] if proxy else []) +
                           ["http://ip-api.com/json/?fields=countryCode,query"],
                           capture_output=True, text=True)
        j = json.loads(p.stdout or "{}")
        return (j.get("countryCode") or "").upper(), j.get("query", "")
    except Exception:
        return "", ""


def billing_for(country: str) -> dict:
    return dict(BILLING_BY_COUNTRY.get(country, BILLING_AK))


def currency_for(country: str) -> str:
    return COUNTRY_CURRENCY.get(country, "USD")


class PayError(RuntimeError):
    pass


def _open(req, proxy=None, timeout=45):
    handlers = {"http": proxy, "https": proxy} if proxy else {}
    return urllib.request.build_opener(urllib.request.ProxyHandler(handlers)).open(req, timeout=timeout)


def browser_headers(account_id="", device_id="", language="en-US",
                    checkout_source="chatgpt_web_merged", path="/"):
    """真实浏览器（Chrome 147/Windows）在 chatgpt.com 上的请求头。

    2026-11-25 抓包实测：成功的建单请求带全套，缺 chatgpt-account-id 直接被风控。
    """
    h = {
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://chatgpt.com",
        "Referer": "https://chatgpt.com/",
        "Sec-Ch-Ua": '"Not;A=Brand";v="8", "Chromium";v="152", "Google Chrome";v="152"',
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": '"macOS"',
        "Sec-Ch-Ua-Platform-Version": '"15.7.0"',
        "Sec-Ch-Ua-Arch": '"arm"',
        "Sec-Ch-Ua-Bitness": '"64"',
        "Sec-Ch-Ua-Model": '""',
        "Sec-Ch-Ua-Full-Version-List": '"Not;A=Brand";v="8.0.0.0", "Chromium";v="152.0.0.0", "Google Chrome";v="152.0.0.0"',
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "Priority": "u=1, i",
        "oai-language": language,
        "oai-telemetry": "[1,null]",
        "Originator": "Codex Browser",
        "x-openai-codex-window-type": "browser",
        "x-openai-web-frontend": "codex_webview",
        "x-openai-rate-limit-join-workspace": "1",
        "x-openai-rejoin-pro-cta": "1",
    }
    h["oai-client-session"] = json.dumps({"client_session_id": str(uuid.uuid4()),
                                          "client_session_start_ts": int(time.time() * 1000)},
                                         separators=(",", ":"))
    if account_id:
        h["chatgpt-account-id"] = account_id
    if device_id:
        h["oai-device-id"] = device_id
        h["oai-did"] = device_id
    if checkout_source:
        h["x-openai-checkout-source"] = checkout_source
    return h


def session_cookie_header(session_token: str, chunk: int = 3933) -> str:
    """NextAuth session cookie 超 4KB 时按块拆成 .0/.1/.2… 浏览器正是这么存的。"""
    if not session_token:
        return ""
    parts = []
    for i in range(0, len(session_token), chunk):
        v = session_token[i:i + chunk]
        if i == 0:
            parts.append(f"__Secure-next-auth.session-token={v}")
        else:
            parts.append(f"__Secure-next-auth.session-token.{i // chunk}={v}")
    return "; ".join(parts)


def http_json(url, *, token="", cookie="", payload=None, method=None, extra=None, proxy=None,
              account_id="", device_id="", session_token="", language="en-US",
              checkout_source=""):
    h = browser_headers(account_id=account_id, device_id=device_id, language=language,
                         checkout_source=checkout_source)
    h["User-Agent"] = UA
    h["Accept"] = "application/json"
    if session_token:
        sc = session_cookie_header(session_token)
        cookie = f"{sc}; {cookie}" if cookie else sc
    if cookie:
        h["Cookie"] = cookie
    if token:
        h["Authorization"] = f"Bearer {token}"
    h.update(extra or {})
    data = None
    if payload is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers=h,
                                 method=method or ("POST" if data else "GET"))
    try:
        with _open(req, proxy) as r:
            body = r.read().decode()
            return r.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:800]
    except Exception as e:  # noqa: BLE001
        return 0, f"{type(e).__name__}: {e}"


def stripe_form(url, data, *, method="POST", proxy=None, key="", origin="https://js.stripe.com"):
    body = urllib.parse.urlencode(data, doseq=True).encode() if method != "GET" else None
    h = {"User-Agent": UA, "Accept": "application/json",
         "Origin": origin, "Referer": origin + "/",
         "Accept-Language": "en-US,en;q=0.9"}
    if body:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=h, method=method)
    try:
        with _open(req, proxy) as r:
            text = r.read().decode()
            return r.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw[:800]
    except Exception as e:  # noqa: BLE001
        return 0, f"{type(e).__name__}: {e}"


# ══════════════════════════════════════════════════════════════════════════
# Sentinel token（建单/confirm 都必需）
#   抓包实测头结构：
#     {"p":<PoW 答案>, "t":<prepare 返回的 token>, "c":<req 返回的 token>,
#      "id":<device_id>, "flow":"chatgpt_checkout"}
#   同时发 oai-device-id 头，值与 id 相同。
# ══════════════════════════════════════════════════════════════════════════

def _sentinel_pow():
    """尽量复用仓库里的纯 Python PoW 实现。"""
    import importlib
    for mod in ("modules.redeem.sentinel_pow", "sentinel_pow"):
        try:
            return importlib.import_module(mod)
        except Exception:
            continue
    return None


def make_sentinel(at, *, device_id="", flow="chatgpt_checkout", ua=UA,
                  cookie="", proxy=None, referer_frame=""
                  "https://chatgpt.com/backend-api/sentinel/frame.html?sv=20260810913b"):
    """prepare → PoW → req，返回 (headers_dict, info)。

    headers_dict 里已含 openai-sentinel-token 与 oai-device-id，直接 update 到请求头即可。
    """
    dev = device_id or str(uuid.uuid4())
    ph = {"User-Agent": ua, "Referer": "https://chatgpt.com/",
          "oai-device-id": dev, "Accept": "application/json"}
    if cookie:
        ph["Cookie"] = cookie
    if at:
        ph["Authorization"] = f"Bearer {at}"

    st, j = http_json(
        "https://chatgpt.com/backend-api/sentinel/chat-requirements/prepare",
        token=at, cookie=cookie, payload={}, proxy=proxy,
        extra={"oai-device-id": dev, "Referer": "https://chatgpt.com/"})
    if st != 200 or not isinstance(j, dict):
        return {}, {"error": f"prepare HTTP {st}: {str(j)[:200]}"}

    t_tok = j.get("token") or ""
    diff = str((j.get("proofofwork") or {}).get("difficulty") or "")
    info = {"device_id": dev, "t_len": len(t_tok), "difficulty": diff,
            "prepare_keys": list(j)}

    sp = _sentinel_pow()
    if not sp:
        return {}, {**info, "error": "找不到 sentinel_pow 模块，无法解 PoW"}
    cfg = sp.new_cfg_from_template(sp.default_cfg(ua, dev))
    p, attempt, h = sp.build_p(cfg, diff, 500000) if diff else ("", -1, "")
    if not p:
        return {}, {**info, "error": f"PoW 未解出（difficulty={diff!r}）"}
    info.update(attempt=attempt, pow_hash=h, p_len=len(p))

    req_headers = {"User-Agent": ua, "Referer": referer_frame,
                   "Content-Type": "text/plain;charset=UTF-8",
                   "Origin": "https://chatgpt.com", "oai-device-id": dev}
    if cookie:
        req_headers["Cookie"] = cookie
    st2, j2 = http_json("https://chatgpt.com/backend-api/sentinel/req",
                        token="", cookie=cookie, proxy=proxy,
                        payload={"p": p, "id": dev, "flow": flow},
                        extra=req_headers)
    if st2 != 200 or not isinstance(j2, dict):
        return {}, {**info, "error": f"sentinel/req HTTP {st2}: {str(j2)[:200]}"}
    c_tok = j2.get("token") or ""
    if not c_tok:
        return {}, {**info, "error": "sentinel/req 未返回 token"}
    info["c_len"] = len(c_tok)

    header = json.dumps({"p": p, "t": t_tok, "c": c_tok, "id": dev, "flow": flow},
                        separators=(",", ":"))
    return {"openai-sentinel-token": header, "oai-device-id": dev}, info


def _with_sentinel(extra, sentinel_headers):
    """把 sentinel 头合并进 extra。"""
    out = dict(extra or {})
    out.update(sentinel_headers or {})
    return out


# ---------------------------------------------------------------- ① 建单

def create_checkout(at, plan="pro20", country="US", currency="USD", proxy=None,
                    cancel_url="https://chatgpt.com/?codex_upgrade_location=sidebar+profile#pricing",
                    cookie="", sentinel_headers=None, device_id="",
                    account_id="", session_token="", language="en-US"):
    """建单。返回 dict：session_id / publishable_key / raw。"""
    plan_name = PLAN_NAMES.get(plan, plan)
    body = {
        "plan_name": plan_name,
        "checkout_source": "chatgpt_web_merged",
        "entry_point": "all_plans_pricing_modal",
        "billing_details": {"country": country, "currency": currency},
        "supports_saved_payment_link": True,
        "checkout_ui_mode": "custom",
        "checkout_appearance": "light",
        "cancel_url": cancel_url,
        "purchase_attempt_id": str(uuid.uuid4()),
    }
    if sentinel_headers is None:
        sentinel_headers, sinfo = make_sentinel(at, device_id=device_id, cookie=cookie,
                                                proxy=proxy)
        if not sentinel_headers:
            raise PayError(f"sentinel 生成失败: {sinfo.get('error')}")
    st, j = http_json("https://chatgpt.com/backend-api/payments/checkout",
                      token=at, cookie=cookie, payload=body, proxy=proxy,
                      extra=sentinel_headers, account_id=account_id,
                      device_id=device_id, session_token=session_token,
                      language=language, checkout_source="chatgpt_web_merged")
    if st != 200 or not isinstance(j, dict):
        raise PayError(f"建单失败 HTTP {st}: {j if isinstance(j, str) else json.dumps(j, ensure_ascii=False)[:300]}")
    sid = (j.get("checkout_session_id") or j.get("session_id")
           or (j.get("checkout") or {}).get("checkout_session_id"))
    pk = (j.get("publishable_key") or (j.get("checkout") or {}).get("publishable_key") or "")
    if not sid:
        raise PayError(f"建单未返回 session: {json.dumps(j, ensure_ascii=False)[:400]}")
    return {"session_id": sid, "publishable_key": pk, "raw": j}


def read_checkout(at, sid, processor="openai_llc", proxy=None, cookie=""):
    st, j = http_json(
        f"https://chatgpt.com/backend-api/payments/checkout/{processor}/{sid}"
        "?supports_business_seat_offer=true",
        token=at, cookie=cookie, proxy=proxy, method="GET")
    return st, j


# ---------------------------------------------------------------- ② elements/sessions

def elements_session(sid, pk, *, amount, currency="usd", proxy=None,
                     customer_secret="", stripe_js_id="", tz="America/Los_Angeles"):
    """取代旧的 payment_pages/init。返回 elements_session_id / config_id / customer 等。"""
    if not stripe_js_id:
        stripe_js_id = str(uuid.uuid4())
    q = {
        "client_betas[0]": "elements_link_signup_beta_1",
        "deferred_intent[mode]": "subscription",
        "deferred_intent[amount]": str(amount),
        "deferred_intent[currency]": currency,
        "deferred_intent[setup_future_usage]": "off_session",
        "deferred_intent[payment_method_types][0]": "link",
        "deferred_intent[payment_method_types][1]": "card",
        "deferred_intent[payment_method_types][2]": "paypal",
        "deferred_intent[payment_method_creation_manual]": "false",
        "currency": currency,
        "key": pk,
        "_stripe_version": STRIPE_VERSION,
        "elements_init_source": "stripe.elements",
        "referrer_host": "chatgpt.com",
        "stripe_js_id": stripe_js_id,
        "locale": "en",
        "browser_timezone": tz,
        "type": "deferred_intent",
    }
    if customer_secret:
        q["customer_session_client_secret"] = customer_secret
    url = "https://api.stripe.com/v1/elements/sessions?" + urllib.parse.urlencode(q)
    st, j = stripe_form(url, {}, method="GET", proxy=proxy, key=pk)
    out = {"http": st, "raw": j if not isinstance(j, dict) else None}
    if isinstance(j, dict):
        out["elements_session_id"] = j.get("session_id") or j.get("elements_session_id") or ""
        cfg = j.get("config_id") or (j.get("config") or {}).get("id") or ""
        out["config_id"] = cfg
        out["customer"] = (j.get("customer") or {}).get("id", "")
        out["customer_secret"] = (j.get("customer") or {}).get("customer_session_client_secret", "")
        out["amount"] = (j.get("deferred_intent") or {}).get("amount")
    out["stripe_js_id"] = stripe_js_id
    return out


# ---------------------------------------------------------------- ③ taxes

def checkout_taxes(at, sid, email, billing, *, currency="usd", processor="openai_llc",
                   proxy=None, cookie="", account_id="", device_id="",
                   session_token="", language="en-US"):
    """按账单地址算税。DE/AK = 0 税。返回 (status, 应答 JSON)。"""
    body = {
        "checkout_session_id": sid,
        "processor_entity": processor,
        "billing_country": billing["country"],
        "billing_name": billing.get("name") or "cardholder",
        "billing_address": {
            "line1": billing["line1"], "line2": billing.get("line2", ""),
            "city": billing["city"], "country": billing["country"],
            "postal_code": billing["postal_code"], "state": billing["state"],
        },
        "currency": currency,
        "checkout_email": email,
        "tax_id": None,
    }
    st, j = http_json("https://chatgpt.com/backend-api/payments/checkout/taxes",
                      token=at, cookie=cookie, payload=body, proxy=proxy,
                      account_id=account_id, device_id=device_id,
                      session_token=session_token, language=language)
    return st, j


def extract_due(taxes_resp):
    """从 taxes 应答里取应付金额（兼容三种结构）。"""
    if not isinstance(taxes_resp, dict):
        return None
    cs = taxes_resp.get("checkout_session") or {}
    if isinstance(cs, str):
        try:
            cs = json.loads(cs)
        except Exception:
            cs = {}
    for src in (cs, taxes_resp):
        for path in (("amount_total",), ("checkout_state", "total", "total", "minorUnitsAmount"),
                     ("checkout_state", "total", "subtotal", "minorUnitsAmount")):
            cur = src
            ok = True
            for k in path:
                if isinstance(cur, dict) and k in cur:
                    cur = cur[k]
                else:
                    ok = False
                    break
            if ok and cur not in (None, ""):
                try:
                    return int(cur)
                except Exception:
                    pass
    return None


def update_tax_id(at, sid, *, proxy=None, cookie="", account_id="", device_id="",
                  session_token="", language="en-US"):
    """2026-12-24 抓包：算税后更新 tax_id（无税号传 null）。"""
    body = {"checkout_session_id": sid, "tax_id_info": None}
    return http_json("https://chatgpt.com/backend-api/payments/checkout/update_tax_id",
                     token=at, cookie=cookie, payload=body, proxy=proxy,
                     account_id=account_id, device_id=device_id,
                     session_token=session_token, language=language)


# ---------------------------------------------------------------- ④ confirmation_tokens

def _hex6():
    return "".join(random.choices("0123456789abcdef", k=6))


def _hex8():
    return "".join(random.choices("0123456789abcdef", k=8))


def confirmation_token(pk, card, email, billing, *, elements_session_id, config_id,
                       stripe_js_id, client_session_id=None, hcaptcha_p1="",
                       time_on_page=None, proxy=None, customer="", currency="usd",
                       amount=None):
    """刷卡拿 ctoken_*。卡号只在此函数的请求体里出现，不落盘。"""
    client_session_id = client_session_id or stripe_js_id or str(uuid.uuid4())
    loc = {"CLP": 0, "JPY": 0, "KRW": 0, "VND": 0}.get((currency or "").upper(), 2)
    amount_minor = amount if amount is not None else 0
    common_attr = {
        "client_session_id": client_session_id,
        "merchant_integration_source": "elements",
        "merchant_integration_subtype": "payment-element",
        "merchant_integration_version": "2021",
        "payment_intent_creation_flow": "deferred",
        "payment_method_selection_flow": "merchant_specified",
        "elements_session_id": elements_session_id,
        "elements_session_config_id": config_id,
        "merchant_integration_additional_elements[0]": "expressCheckout",
        "merchant_integration_additional_elements[1]": "payment",
        "merchant_integration_additional_elements[2]": "linkSignup",
        "merchant_integration_additional_elements[3]": "address",
    }
    data = {
        "payment_method_data[billing_details][email]": email,
        "payment_method_data[billing_details][address][line1]": billing["line1"],
        "payment_method_data[billing_details][address][city]": billing["city"],
        "payment_method_data[billing_details][address][country]": billing["country"],
        "payment_method_data[billing_details][address][postal_code]": billing["postal_code"],
        "payment_method_data[billing_details][address][state]": billing["state"],
        "payment_method_data[billing_details][name]": billing.get("name") or "cardholder",
        "payment_method_data[billing_details][phone]": "",
        "payment_method_data[allow_redisplay]": "always",
        "payment_method_data[type]": "card",
        "payment_method_data[card][number]": card["number"],
        "payment_method_data[card][cvc]": str(card["cvc"]),
        "payment_method_data[card][exp_year]": str(card["exp_year"])[-2:],
        "payment_method_data[card][exp_month]": f"{int(card['exp_month']):02d}" if str(card["exp_month"]).isdigit() else str(card["exp_month"]),
        "payment_method_data[pasted_fields]": "number",
        "payment_method_data[guid]": str(uuid.uuid4()).replace("-", "") + _hex8(),
        "payment_method_data[muid]": str(uuid.uuid4()).replace("-", "") + _hex8(),
        "payment_method_data[sid]": str(uuid.uuid4()).replace("-", "") + _hex8(),
        "payment_method_data[payment_user_agent]":
            f"stripe.js/{STRIPE_JS_ID}; stripe-js-v3/{STRIPE_JS_ID}; payment-element; deferred-intent",
        "payment_method_data[referrer]": "https://chatgpt.com",
        "payment_method_data[time_on_page]": str(time_on_page or random.randint(300000, 900000)),
        "setup_future_usage": "off_session",
        "client_context[currency]": currency,
        "client_context[mode]": "subscription",
        "client_context[payment_method_types][0]": "link",
        "client_context[payment_method_types][1]": "card",
        "client_context[payment_method_types][2]": "paypal",
        "set_as_default_payment_method": "false",
        "key": pk,
        "_stripe_version": STRIPE_VERSION,
    }
    if customer:
        data["client_context[customer]"] = customer
    if hcaptcha_p1:
        data["payment_method_data[radar_options][hcaptcha_token]"] = hcaptcha_p1
    for k, v in common_attr.items():
        data[f"payment_method_data[client_attribution_metadata][{k}]"] = v
        data[f"client_attribution_metadata[{k}]"] = v

    st, j = stripe_form("https://api.stripe.com/v1/confirmation_tokens", data, proxy=proxy)
    if not isinstance(j, dict):
        raise PayError(f"confirmation_tokens HTTP {st}: {j}")
    err = j.get("error") or {}
    if err:
        raise PayError(f"confirmation_tokens 被拒: {err.get('code')} / {err.get('decline_code')} / {err.get('message')}")
    token = j.get("id") or ""
    if not token.startswith("ctoken_"):
        raise PayError(f"confirmation_tokens 未返回 ctoken: {json.dumps(j, ensure_ascii=False)[:300]}")
    return {"ctoken": token, "raw": j}


# ---------------------------------------------------------------- ⑤ OpenAI confirm

def openai_confirm(at, sid, ctoken, *, save_for_reuse=True, proxy=None, cookie="",
                   sentinel_headers=None, device_id="", account_id="",
                   session_token="", language="en-US", checkout_attempt_id=""):
    # 2026-12-24 抓包：confirm body 带 checkout_attempt_id（每次尝试新 UUID）+
    # save_payment_method_for_reuse:true。
    body = {"checkout_session_id": sid,
            "checkout_attempt_id": checkout_attempt_id or str(uuid.uuid4()),
            "save_payment_method_for_reuse": bool(save_for_reuse),
            "confirm_token": ctoken,
            "selected_payment_method_type": "card"}
    if sentinel_headers is None:
        sentinel_headers, _info = make_sentinel(at, device_id=device_id, cookie=cookie,
                                               proxy=proxy)
    st, j = http_json("https://chatgpt.com/backend-api/payments/checkout/confirm",
                      token=at, cookie=cookie, payload=body, proxy=proxy,
                      extra=sentinel_headers or {}, account_id=account_id,
                      device_id=device_id, session_token=session_token,
                      language=language, checkout_source="chatgpt_web_merged")
    return st, j


def extract_payment_intent(resp):
    """从 confirm 应答里找 payment_intent / client_secret / plan_type。"""
    if not isinstance(resp, dict):
        return {}
    out = {}
    for key in ("payment_intent", "pi", "intent"):
        pi = resp.get(key)
        if isinstance(pi, dict):
            out.update(pi)
    if not out:
        blob = json.dumps(resp, ensure_ascii=False)
        m = re.search(r'"(pi_[A-Za-z0-9]+)"', blob)
        if m:
            out["id"] = m.group(1)
        m2 = re.search(r'(pi_[A-Za-z0-9]+_secret_[A-Za-z0-9]+)', blob)
        if m2:
            out["client_secret"] = m2.group(1)
    cs = out.get("client_secret") or ""
    if not cs:
        m3 = re.search(r'(pi_[A-Za-z0-9]+_secret_[A-Za-z0-9]+)',
                       json.dumps(resp, ensure_ascii=False))
        if m3:
            out["client_secret"] = m3.group(1)
    return out


# ---------------------------------------------------------------- ⑥ Stripe 扣款

def stripe_confirm_pi(pk, pi_id, client_secret, ctoken, *, sid, plan_type="pro",
                      processor="openai_llc", proxy=None, session_id=None):
    ret = (f"https://chatgpt.com/checkout/verify?stripe_session_id={sid}"
           f"&processor_entity={processor}&source=chatgpt_web_merged&plan_type={plan_type}")
    data = {
        "return_url": ret,
        "confirmation_token": ctoken,
        "key": pk,
        "_stripe_version": STRIPE_VERSION,
        "client_attribution_metadata[client_session_id]": session_id or str(uuid.uuid4()),
        "client_attribution_metadata[merchant_integration_source]": "l1",
        "client_secret": client_secret,
    }
    st, j = stripe_form(f"https://api.stripe.com/v1/payment_intents/{pi_id}/confirm",
                        data, proxy=proxy, key=pk)
    return st, j


def tds2_authenticate(pk, source, *, proxy=None, ua=UA, screen=(1920, 1080), tz="300"):
    """3DS 设备指纹（不是挑战窗口，普通调用即可）。"""
    browser = {
        "fingerprintAttempted": False, "fingerprintData": None, "challengeWindowSize": None,
        "threeDSCompInd": "Y", "browserJavaEnabled": False,
        "browserJavascriptEnabled": True, "browserLanguage": "en-US",
        "browserColorDepth": "24", "browserScreenHeight": str(screen[1]),
        "browserScreenWidth": str(screen[0]), "browserTZ": tz, "browserUserAgent": ua,
    }
    data = {
        "source": source,
        "browser": json.dumps(browser, separators=(",", ":")),
        "one_click_authn_device_support[hosted]": "false",
        "one_click_authn_device_support[same_origin_frame]": "false",
        "one_click_authn_device_support[spc_eligible]": "true",
        "one_click_authn_device_support[webauthn_eligible]": "true",
        "one_click_authn_device_support[publickey_credentials_get_allowed]": "true",
        "frontend_execution": "eyJmaW5nZXJwcmludE91dGNvbWUiOiJub3Rfc3VwcG9ydGVkIn0=",
        "key": pk,
        "_stripe_version": STRIPE_VERSION,
    }
    return stripe_form("https://api.stripe.com/v1/3ds2/authenticate", data, proxy=proxy, key=pk)


def poll_pi(pk, pi_id, client_secret, *, proxy=None, seconds=90):
    for _ in range(max(1, seconds // 5)):
        time.sleep(5)
        st, j = stripe_form(
            f"https://api.stripe.com/v1/payment_intents/{pi_id}",
            {"is_stripe_sdk": "false", "client_secret": client_secret, "key": pk},
            method="GET", proxy=proxy, key=pk)
        if isinstance(j, dict):
            status = j.get("status", "")
            err = j.get("last_payment_error") or {}
            if status in ("succeeded", "requires_payment_method", "requires_action"):
                return status, err
    return "timeout", {}


def finish_session(at, sid, *, processor="openai_llc", proxy=None, cookie=""):
    st, j = http_json("https://chatgpt.com/backend-api/payments/checkout_session",
                      token=at, cookie=cookie, proxy=proxy,
                      payload={"stripe_checkout_session_id": sid,
                               "processor_entity": processor})
    return st, j
