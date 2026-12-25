# -*- coding: utf-8 -*-
"""Custom checkout 协议支付引擎（复刻 2026-12-24 成功抓包 支付gpt抓包.har.com）。

与旧 oaics 手写链的差异（逐字段对齐 HAR）：
  · create checkout 带 checkout_source=chatgpt_web_merged / supports_saved_payment_link /
    checkout_appearance=light / cancel_url / purchase_attempt_id
  · 建单后用 customer_session_client_secret 调 GET api.stripe.com/v1/elements/sessions
    （deferred_intent + payment_method_creation_manual=false，时区 America/Los_Angeles）
  · taxes 后补 POST /backend-api/payments/checkout/update_tax_id {tax_id_info:null}
  · confirmation_tokens 带 elements_session_id / config_id / merchant_integration_additional_elements /
    guid / muid / sid / payment_user_agent stripe.js/409dbefc85 / hcaptcha P1（可选）
  · OpenAI confirm body 带 checkout_attempt_id（新 UUID）+ save_payment_method_for_reuse:true
  · Stripe PI confirm 的 return_url 带 source=chatgpt_web_merged
  · 成功后 GET checkout 确认 payment_status=paid → POST /backend-api/payments/checkout_session

入口：
    pay_custom_checkout(acct, card, plan="pro20", billing="us", bill_name="", email="",
                        proxy=None, stripe_proxy=None, hcaptcha_p1="", stop_at="paid")
返回：{"state": "succeeded"|"requires_action"|"requires_payment_method"|"net_error"|...,
       "decline": "", "msg": "", "detail": {...}, "steps": [...]}
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.parse
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import openai_checkout as oc  # noqa: E402

try:
    import pure_pay as pp  # noqa: E402
except Exception:  # pragma: no cover
    pp = None

# HAR 里成功付款的账单地址（俄勒冈州，0 税）
BILLING_OR = {"name": "cardholder", "line1": "4753 Cedar Ct", "line2": "",
              "city": "Corvallis", "state": "OR", "postal_code": "97333", "country": "US"}

COUNTRY_CODE = {"us": ("US", "USD"), "ph": ("PH", "PHP"), "eg": ("EG", "EGP"),
                "cl": ("CL", "CLP"), "jp": ("JP", "JPY"), "ca": ("CA", "CAD"),
                "gb": ("GB", "GBP"), "au": ("AU", "AUD"), "sg": ("SG", "SGD"),
                "my": ("MY", "PHP")}
PLAN_NAME = {"go": "chatgptgoplan", "plus": "chatgptplusplan", "pro5": "chatgptprolite",
             "pro20": "chatgptpro", "promax": "chatgptpromax", "business": "chatgptteamplan",
             "pro": "chatgptpro"}
PLAN_TAG = {"pro20": "pro", "pro5": "pro", "promax": "pro", "plus": "plus", "go": "go"}


def _billing_for(country_code: str, bill_name: str) -> dict:
    if country_code == "US":
        b = dict(BILLING_OR)
    else:
        b = dict(oc.BILLING_AK)
    if bill_name:
        b["name"] = bill_name
    return b


def pay_custom_checkout(acct, card, *, plan="pro20", billing="us", bill_name="", email="",
                        proxy=None, stripe_proxy=None, hcaptcha_p1="", stop_at="paid",
                        log=print, task_id=""):
    out = {"state": "net_error", "decline": "", "msg": "", "steps": [], "detail": {}}
    steps = out["steps"]
    detail = out["detail"]

    def step(name, **kw):
        steps.append({"step": name, **kw})
        log("[cc] %s %s" % (name, " ".join("%s=%s" % (k, v) for k, v in kw.items())))

    if pp is None:
        out["msg"] = "pure_pay 不可用"
        return out
    at = acct.get("accessToken") or acct.get("access_token") or ""
    user = acct.get("user") or {}
    email = email or user.get("email") or ""
    if not at:
        out["msg"] = "缺少 accessToken"
        return out
    plan_key = plan if plan in PLAN_NAME else {"pro": "pro20"}.get(plan, plan)
    plan_name = PLAN_NAME.get(plan_key, "chatgptplusplan")
    country_code, currency = COUNTRY_CODE.get(str(billing or "us").lower(), ("US", "USD"))
    bill = _billing_for(country_code, bill_name)
    currency_l = currency.lower()
    plan_tag = PLAN_TAG.get(plan_key, "pro")

    # 0) 出口绑定 + sentinel
    if proxy:
        try:
            pp.bind_proxy(proxy)
        except Exception:
            pass
    try:
        hdrs, cookie = pp.build_account_env(acct)
        hdrs = pp._rotate_sentinel(hdrs, cookie)
    except Exception as exc:  # noqa: BLE001
        out["msg"] = "build_account_env/sentinel: %s" % str(exc)[:150]
        return out
    tok = hdrs.get("openai-sentinel-token") or ""
    if not tok:
        out["msg"] = "sentinel token 获取失败"
        return out
    dev = hdrs.get("oai-device-id") or str(uuid.uuid4())
    acct_id = hdrs.get("chatgpt-account-id") or ""
    sentinel = {"openai-sentinel-token": tok}
    detail["device_id"] = dev

    # 1) create checkout
    try:
        co = oc.create_checkout(at, plan=plan_key, country=country_code, currency=currency,
                                proxy=proxy, cookie=cookie, sentinel_headers=sentinel,
                                device_id=dev, account_id=acct_id)
    except Exception as exc:  # noqa: BLE001
        out["msg"] = "建单失败: %s" % str(exc)[:220]
        return out
    sid, pk = co["session_id"], co["publishable_key"]
    raw = co.get("raw") or {}
    detail.update({"session_id": sid, "pk": pk[:16]})
    step("create_checkout", sid=sid[:24], kind=raw.get("checkout_kind"), status=raw.get("status"))
    if not sid or not pk:
        out["msg"] = "建单响应缺 session/pk"
        return out
    if stop_at == "checkout":
        out.update({"state": "checkout_ok", "msg": "stopped at checkout"})
        return out

    # 2) read checkout（HAR: GET .../checkout/openai_llc/oaics_...?supports_business_seat_offer=true）
    try:
        rs, rj = oc.read_checkout(at, sid, proxy=proxy, cookie=cookie) if False else (None, None)
        rs, rj = oc.http_json(
            "https://chatgpt.com/backend-api/payments/checkout/openai_llc/%s?supports_business_seat_offer=true" % sid,
            token=at, cookie=cookie, method="GET", proxy=proxy,
            extra={"chatgpt-account-id": acct_id})
        step("read_checkout", http=rs, status=(rj.get("status") if isinstance(rj, dict) else "")
             , payment_status=(rj.get("payment_status") if isinstance(rj, dict) else ""))
    except Exception as exc:  # noqa: BLE001
        out["msg"] = "read_checkout: %s" % str(exc)[:120]
        return out

    # 3) elements/sessions（带 customer_session_client_secret）
    cust_secret = raw.get("customer_session_client_secret") or ""
    amount = int(oc.DUEC.get((country_code, plan_name), 0) or 0)
    js_id = str(uuid.uuid4())  # 与 HAR 的 client_session_id 同一值（stripe_js_id）
    try:
        es = oc.elements_session(sid, pk, amount=amount, currency=currency_l, proxy=stripe_proxy,
                                 customer_secret=cust_secret, stripe_js_id=js_id)
        step("elements_session", http=es.get("http"), id=(es.get("elements_session_id") or "")[:20],
             cfg=(es.get("config_id") or "")[:12], customer=es.get("customer") or "")
    except Exception as exc:  # noqa: BLE001
        out["msg"] = "elements_session: %s" % str(exc)[:150]
        return out
    es_id = es.get("elements_session_id") or ""
    cfg_id = es.get("config_id") or ""
    customer = es.get("customer") or ""
    detail.update({"elements_session_id": es_id, "config_id": cfg_id, "customer": customer})

    # 4) taxes
    try:
        tst, tj = oc.checkout_taxes(at, sid, email, bill, currency=currency_l, proxy=proxy,
                                    cookie=cookie, account_id=acct_id, device_id=dev)
    except Exception as exc:  # noqa: BLE001
        out["msg"] = "taxes: %s" % str(exc)[:150]
        return out
    due = oc.extract_due(tj) if isinstance(tj, dict) else None
    step("taxes", http=tst, due=due)
    if tst != 200:
        out["msg"] = "taxes HTTP %s: %s" % (tst, str(tj)[:200])
        return out
    if due is not None:
        detail["due"] = due

    # 5) update_tax_id {tax_id_info: null}
    try:
        ust, uj = oc.update_tax_id(at, sid, proxy=proxy, cookie=cookie,
                                   account_id=acct_id, device_id=dev)
        step("update_tax_id", http=ust)
    except Exception as exc:  # noqa: BLE001
        step("update_tax_id", http=0, err=str(exc)[:80])
    if stop_at == "taxes":
        out.update({"state": "taxes_ok", "msg": "stopped at taxes", "due": due})
        return out

    if not card or not card.get("number"):
        out["msg"] = "缺少卡信息"
        return out

    # 6) confirmation_tokens（Stripe.js Elements）
    try:
        ct = oc.confirmation_token(pk, card, email, bill,
                                   elements_session_id=es_id, config_id=cfg_id,
                                   stripe_js_id=js_id, client_session_id=js_id,
                                   hcaptcha_p1=hcaptcha_p1, proxy=stripe_proxy,
                                   customer=customer, currency=currency_l, amount=due or amount)
    except Exception as exc:  # noqa: BLE001
        out["msg"] = "confirmation_tokens: %s" % str(exc)[:220]
        step("confirmation_tokens", ok=False)
        return out
    ctoken = ct["ctoken"]
    step("confirmation_tokens", ctoken=ctoken[:18] + "…")
    if stop_at == "ctoken":
        out.update({"state": "ctoken_ok", "msg": "stopped at ctoken"})
        return out

    # 7) OpenAI confirm（带 checkout_attempt_id）
    attempt_id = str(uuid.uuid4())
    try:
        cst, cj = oc.openai_confirm(at, sid, ctoken, save_for_reuse=True, proxy=proxy, cookie=cookie,
                                    sentinel_headers=sentinel, device_id=dev, account_id=acct_id,
                                    checkout_attempt_id=attempt_id)
    except Exception as exc:  # noqa: BLE001
        out["msg"] = "openai confirm: %s" % str(exc)[:150]
        return out
    step("openai_confirm", http=cst, status=(cj.get("status") if isinstance(cj, dict) else ""))
    if cst != 200:
        out["msg"] = "confirm HTTP %s: %s" % (cst, str(cj)[:200])
        return out
    pi = oc.extract_payment_intent(cj)
    pi_id = pi.get("id") or ""
    secret = pi.get("client_secret") or ""
    if (not pi_id or not secret) and isinstance(cj, dict):
        cs = cj.get("client_secret") or ""
        if isinstance(cs, str) and "_secret_" in cs:
            secret = secret or cs
            pi_id = pi_id or cs.split("_secret_")[0]
    if not pi_id or not secret:
        out.update({"state": "requires_payment_method", "msg": "confirm 未返回 PI: %s" % str(cj)[:160]})
        return out
    detail.update({"pi": pi_id})

    # 8) Stripe payment_intents/{pi}/confirm
    try:
        pst, pj = oc.stripe_confirm_pi(pk, pi_id, secret, ctoken, sid=sid, plan_type=plan_tag,
                                       proxy=stripe_proxy, session_id=js_id)
    except Exception as exc:  # noqa: BLE001
        out["msg"] = "stripe confirm: %s" % str(exc)[:150]
        return out
    pstat = (pj.get("status") if isinstance(pj, dict) else "")
    step("stripe_confirm", http=pst, status=pstat)
    if isinstance(pj, dict) and pj.get("error"):
        err = pj.get("error") or {}
        out.update({"state": "requires_payment_method", "decline": err.get("decline_code") or "",
                    "msg": str(err.get("message") or "")[:200]})
        return out
    if pstat == "requires_action":
        out.update({"state": "requires_action", "msg": "3DS required"})
        return out

    # 9) poll / 终态
    stt, decl = pstat, ""
    if pstat not in ("succeeded", "requires_payment_method", "canceled"):
        stt, errd = oc.poll_pi(pk, pi_id, secret, proxy=stripe_proxy, seconds=90)
        decl = (errd or {}).get("decline_code", "") or ""
        step("poll_pi", status=stt, decline=decl)

    if stt != "succeeded":
        out.update({"state": stt, "decline": decl})
        return out

    # 10) 收尾：读 checkout → checkout_session → session refresh
    try:
        fs, fj = oc.http_json(
            "https://chatgpt.com/backend-api/payments/checkout/openai_llc/%s" % sid,
            token=at, cookie=cookie, method="GET", proxy=proxy,
            extra={"chatgpt-account-id": acct_id})
        step("read_checkout_final", http=fs, status=(fj.get("status") if isinstance(fj, dict) else ""),
             payment_status=(fj.get("payment_status") if isinstance(fj, dict) else ""))
        detail["checkout_status"] = fj.get("status") if isinstance(fj, dict) else ""
        detail["payment_status"] = fj.get("payment_status") if isinstance(fj, dict) else ""
    except Exception as exc:  # noqa: BLE001
        step("read_checkout_final", http=0, err=str(exc)[:80])
    try:
        fst, fj2 = oc.finish_session(at, sid, proxy=proxy, cookie=cookie)
        step("finish_session", http=fst, resp=str(fj2)[:120])
    except Exception as exc:  # noqa: BLE001
        step("finish_session", http=0, err=str(exc)[:80])
    try:
        oc.http_json("https://chatgpt.com/api/auth/session?refresh=true&reason=checkout_success&refresh_account=true",
                     token=at, cookie=cookie, method="GET", proxy=proxy)
    except Exception:
        pass
    out.update({"state": "succeeded", "msg": "paid"})
    return out
