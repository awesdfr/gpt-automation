#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""订阅升级协议库（chatgpt.com 消费侧纯协议）。

覆盖已实证链路（详见仓库 DOC/OPERATIONS.md）：
  订阅查询 / 差价预览 / 恢复续费 / 提交升级 / 取消挂起
  绑卡 SetupIntent(+挑战) / 官方设默认卡 / 账单信息 / 发票与 hosted 数据
  PaymentIntent 拒付码读取 / 失败分类

设计原则：
  - 纯 HTTP：chatgpt.com 走 Bearer AT + Cookie(ST) + oai-* 头；Stripe 走 pk + 表单；
  - 凭据不落盘：卡号/ client_secret 仅在内存与调用方；本库不写任何文件；
  - 环境/代理可选复用 菲区充值/pure_pay.py（存在则用，缺省自带实现）。
"""
from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

BASE = "https://chatgpt.com"
STRIPE = "https://api.stripe.com"
INVOICE_ORIGIN = "https://invoice.stripe.com"
CANCEL_PATH = "/backend-api/subscriptions/cancel"
PK_DEFAULT = os.environ.get("STRIPE_PUBLISHABLE_KEY", "").strip()
SITEKEY_PASSIVE = "24ed0064-62cf-4d42-9960-5dd1a41d4e29"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")

PLAN_API = {"go": "chatgptgoplan", "plus": "chatgptplusplan",
            "pro5": "chatgptprolite", "pro20": "chatgptpro",
            "promax": "chatgptpromax"}
PLAN_LABEL = {"chatgptgoplan": "Go", "chatgptplusplan": "Plus",
              "chatgptprolite": "Pro5", "chatgptpro": "Pro20",
              "chatgptpromax": "PRO 500"}
BILL_AK = {"line1": "120 4th St", "city": "Juneau", "state": "AK", "postal_code": "99801", "country": "US"}
BILL_PH = {"line1": "120 4th St", "city": "Manila", "state": "NCR", "postal_code": "1000", "country": "PH"}

# 到达发卡行（成功口径）的常见 decline_code
REACH_ISSUER_CODES = {
    "card_velocity_exceeded", "do_not_honor", "insufficient_funds", "transaction_not_allowed",
    "card_not_supported", "currency_not_supported", "incorrect_number", "invalid_number",
    "expired_card", "incorrect_cvc", "invalid_cvc", "incorrect_zip", "invalid_expiry_year",
    "pickup_card", "restricted_card", "security_violation", "service_not_allowed",
    "stop_payment_order", "revocation_of_authorization", "lost_card", "stolen_card",
}
# Stripe 预拦截（未到发卡行）
STRIPE_BLOCK_CODES = {"generic_decline", "card_declined"}


class UpgradeError(RuntimeError):
    def __init__(self, message: str, *, status: int | None = None, body=None):
        super().__init__(message)
        self.status = status
        self.body = body


# ---------- 基础工具 ----------

def jwt_payload(tok: str) -> dict:
    p = tok.split(".")[1]
    p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))


def account_id_of(acct: dict, token: str = "") -> str:
    tok = token or acct.get("accessToken", "")
    try:
        return jwt_payload(tok).get("https://api.openai.com/auth", {}).get("chatgpt_account_id", "")
    except Exception:  # noqa: BLE001
        return ""


def plan_matches(plan_type, target_api: str) -> bool:
    pt = str(plan_type or "").lower()
    if target_api == "chatgptpromax":
        return "promax" in pt
    if target_api == "chatgptpro":
        return pt in ("pro", "chatgptpro")
    if target_api == "chatgptprolite":
        return "prolite" in pt or pt in ("pro5", "pro_5")
    if target_api == "chatgptgoplan":
        return pt in ("go", "chatgptgo")
    if target_api == "chatgptplusplan":
        return pt in ("plus", "chatgptplus")
    return pt == target_api.lower()


def random_bill_name(n: int = 8) -> str:
    import random
    import string
    return "".join(random.choice(string.ascii_lowercase) for _ in range(n))


def build_account_env(acct: dict) -> tuple[dict, str]:
    """session JSON → (headers, cookie)。cookie 仅完整版 next-auth session-token。"""
    st = acct.get("sessionToken", "")
    at = acct.get("accessToken", "")
    if not st or not at:
        raise UpgradeError("session JSON 缺少 sessionToken/accessToken")
    cookie = f"__Secure-next-auth.session-token={st}"
    headers = {
        "authorization": f"Bearer {at}",
        "chatgpt-account-id": account_id_of(acct),
        "oai-device-id": str(uuid.uuid4()),
        "oai-session-id": str(uuid.uuid4()),
        "oai-language": "en-US",
        "x-oai-is-client-observation": "v1.r.m",
        "User-Agent": UA,
        "Referer": "https://chatgpt.com/",
    }
    return headers, cookie


def _extract_setcookie_session(header_values) -> str:
    values: dict[str, str] = {}
    for line in header_values or []:
        pair = str(line or "").split(";", 1)[0]
        name, _, value = pair.partition("=")
        name, value = name.strip(), value.strip()
        if name and value:
            values[name] = value
    for base in ("__Secure-next-auth.session-token", "next-auth.session-token",
                 "__Secure-authjs.session-token", "authjs.session-token"):
        direct = values.get(base, "")
        if direct.startswith("eyJ"):
            return direct
        prefix, chunks = base + ".", {}
        for name, value in values.items():
            if name.startswith(prefix) and name[len(prefix):].isdigit():
                chunks[int(name[len(prefix):])] = value
        if chunks:
            highest = max(chunks)
            if set(chunks) == set(range(highest + 1)):
                combined = "".join(chunks[i] for i in range(highest + 1))
                if combined.startswith("eyJ"):
                    return combined
    return ""


def http_json(proxy: str, url: str, headers: dict, cookie: str = "", *,
              payload: dict | None = None, method: str | None = None, timeout: int = 45):
    h = {k: v for k, v in headers.items() if k.lower() not in (
        "content-length", "host", "connection", "accept-encoding", "cookie", "content-type")}
    if cookie:
        h["Cookie"] = cookie
    data = None
    if payload is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers=h, method=method or ("POST" if data else "GET"))
    handlers = {} if not proxy else {"http": proxy, "https": proxy}
    op = urllib.request.build_opener(urllib.request.ProxyHandler(handlers))
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except Exception as e:  # noqa: BLE001
        return -1, f"{type(e).__name__}: {str(e)[:200]}"


def stripe_form(proxy: str, url: str, data: dict, *, referer: str = "https://js.stripe.com/",
                extra_headers: dict | None = None, timeout: int = 45):
    body = urllib.parse.urlencode(data).encode()
    h = {"User-Agent": UA, "Accept": "application/json",
         "Content-Type": "application/x-www-form-urlencoded",
         "Origin": "https://js.stripe.com", "Referer": referer}
    if extra_headers:
        h.update(extra_headers)
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    handlers = {} if not proxy else {"http": proxy, "https": proxy}
    op = urllib.request.build_opener(urllib.request.ProxyHandler(handlers))
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except Exception as e:  # noqa: BLE001
        return -1, f"{type(e).__name__}: {str(e)[:200]}"


def get_json(proxy: str, url: str, extra_headers: dict | None = None, *, timeout: int = 45):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json",
                                               **(extra_headers or {})})
    handlers = {} if not proxy else {"http": proxy, "https": proxy}
    op = urllib.request.build_opener(urllib.request.ProxyHandler(handlers))
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except Exception as e:  # noqa: BLE001
        return -1, f"{type(e).__name__}: {str(e)[:200]}"


def classify_failure(code: str, decline_code: str = "") -> str:
    """按项目口径分类：到达发卡行 / 疑似 Stripe 预拦截 / 未知。"""
    d = (decline_code or "").lower()
    c = (code or "").lower()
    if d and d not in STRIPE_BLOCK_CODES:
        return "reached_bank"
    if (d or c) in REACH_ISSUER_CODES and d not in STRIPE_BLOCK_CODES:
        return "reached_bank"
    if c == "generic_decline" or d == "generic_decline":
        return "stripe_block"
    if c in ("card_declined",) and not d:
        return "unknown"
    return "unknown"


# ---------- 协议客户端 ----------

class UpgradeClient:
    """单个账号的订阅升级协议客户端（线程不安全，单次流程使用）。"""

    def __init__(self, acct: dict, proxy: str = "", log=print, read_proxy: str = ""):
        self.acct = dict(acct)
        # 扣款/提交走任务地区的出口；只读请求（订阅/预览/发票/PI）可走独立的
        # 读取出口（生产稍后统一改 US）。未配置读取出口时完全沿用原行为。
        self.proxy = proxy
        self.read_proxy = read_proxy or proxy
        self.log = log
        self.headers, self.cookie = build_account_env(self.acct)
        self.account_id = account_id_of(self.acct)
        if not self.account_id:
            raise UpgradeError("JWT 中无 chatgpt_account_id")

    # -- 会话刷新（解冻形态，2026-09-07 生产实证） --
    def refresh_session(self) -> str:
        st = self.acct.get("sessionToken", "")
        if not st:
            return "no_st"
        q = urllib.parse.urlencode({"refresh": "true", "reason": "token_expired",
                                    "method": "GET", "path": "/backend-api/subscriptions"})
        h = {"User-Agent": UA, "Accept": "application/json, text/plain, */*",
             "Cookie": f"__Secure-next-auth.session-token={st}",
             "Referer": "https://chatgpt.com/", "oai-language": "en-US",
             "Cache-Control": "no-cache, no-store", "Pragma": "no-cache"}
        req = urllib.request.Request(f"{BASE}/api/auth/session?{q}", headers=h)
        handlers = {} if not self.read_proxy else {"http": self.read_proxy, "https": self.read_proxy}
        op = urllib.request.build_opener(urllib.request.ProxyHandler(handlers))
        try:
            with op.open(req, timeout=30) as r:
                body = r.read().decode(errors="replace")
                cookie_st = _extract_setcookie_session(r.headers.get_all("Set-Cookie"))
            j = json.loads(body)
            new_at = str(j.get("accessToken") or "")
            new_st = str(j.get("sessionToken") or "") or cookie_st
            if (j.get("user") or {}).get("email") and new_at.startswith("eyJ"):
                old = self.acct.get("accessToken")
                self.acct["accessToken"] = new_at
                if new_st:
                    self.acct["sessionToken"] = new_st
                self.headers, self.cookie = build_account_env(self.acct)
                return "rotated" if new_at != old else "same"
            return "invalid_response"
        except Exception as e:  # noqa: BLE001
            return f"error:{type(e).__name__}"

    # -- chatgpt.com API --
    def _target_headers(self, path: str) -> dict:
        h = dict(self.headers)
        p = path.split("?")[0]
        h["X-OpenAI-Target-Path"] = p
        h["X-OpenAI-Target-Route"] = p
        return h

    def get(self, path: str, *, timeout: int = 45):
        st, txt = http_json(self.read_proxy, BASE + path, self._target_headers(path), self.cookie, timeout=timeout)
        if st != 200:
            raise UpgradeError(f"GET {path} → HTTP {st}: {txt[:200]}", status=st, body=txt)
        try:
            return json.loads(txt)
        except Exception:  # noqa: BLE001
            raise UpgradeError(f"GET {path} 响应非 JSON: {txt[:200]}", status=st, body=txt)

    def post(self, path: str, payload: dict | None = None, *, timeout: int = 50):
        st, txt = http_json(self.proxy, BASE + path, self._target_headers(path), self.cookie,
                            payload=payload or {}, timeout=timeout)
        if st != 200:
            raise UpgradeError(f"POST {path} → HTTP {st}: {txt[:200]}", status=st, body=txt)
        try:
            return json.loads(txt)
        except Exception:  # noqa: BLE001
            return {"_raw": txt}

    # 订阅
    def subscription(self) -> dict:
        return self.get(f"/backend-api/subscriptions?account_id={self.account_id}")

    def preview(self, plan_api: str) -> dict:
        return self.get(f"/backend-api/subscriptions/update/preview"
                        f"?account_id={self.account_id}&updated_plan={plan_api}")

    def renew(self) -> dict:
        return self.post("/backend-api/subscriptions/renew", {"account_id": self.account_id})

    def submit_update(self, plan_api: str, pm: str = "", setup_intent_id: str = "",
                      flow_id: str | None = None) -> dict:
        body = {"account_id": self.account_id, "updated_plan": plan_api,
                "flow_id": flow_id or str(uuid.uuid4()),
                "mutation_attempt_id": str(uuid.uuid4())}
        if pm:
            body["payment_method_id"] = pm
        if setup_intent_id:
            body["setup_intent_id"] = setup_intent_id
        return self.post("/backend-api/subscriptions/update", body)

    def cancel_pending(self, pi: str = "", invoice: str = "") -> dict:
        body = {"account_id": self.account_id}
        if pi:
            body["expected_payment_intent_id"] = pi
        if invoice:
            body["pending_update_invoice_id"] = invoice
        return self.post("/backend-api/subscriptions/update/cancel_pending", body)

    # 支付方式
    def payment_methods(self) -> dict:
        return self.get(f"/backend-api/payments/payment_methods?account_id={self.account_id}")

    def billing_info(self) -> dict:
        return self.get(f"/backend-api/payments/billing_info?account_id={self.account_id}")

    def set_default(self, pm: str) -> dict:
        return self.post("/backend-api/payments/payment_method/default",
                         {"account_id": self.account_id, "payment_method_id": pm})

    def cancel_renewal(self, *, rounds: int = 3, interval: float = 3.0, confirms: int = 2,
                       timeout_rounds: int = 12) -> dict:
        """取消自动续费（幂等）并双条件确认：will_renew=false 且 cancellation_outcome 非空。

        订阅变更可能有写后读窗口（先读到 false 再翻 true）→ 翻回则重新取消，最多 rounds 轮。
        返回 {attempts, confirmed, subscription}。
        """
        out: dict = {"attempts": 0, "confirmed": False, "subscription": {}}
        for _ in range(max(1, rounds)):
            out["attempts"] += 1
            try:
                self.post(CANCEL_PATH, {"account_id": self.account_id,
                                        "cancellation_outcome": "deactivate"})
            except UpgradeError as e:
                out["error"] = str(e)
                return out
            stable = 0
            for _ in range(max(1, timeout_rounds)):
                time.sleep(interval)
                sub = self.subscription()
                out["subscription"] = sub
                if sub.get("will_renew") is False and bool(sub.get("cancellation_outcome")):
                    stable += 1
                    if stable >= confirms:
                        out["confirmed"] = True
                        return out
                else:
                    stable = 0
                    if sub.get("will_renew") is True:
                        break  # 写后读窗口翻回 → 重新取消
        return out

    def create_setup_intent(self) -> dict:
        return self.post("/backend-api/payments/payment_method", {"account_id": self.account_id})

    def confirm_setup_intent(self, seti_cs: str, card: dict, billing: dict,
                             radar_token: str = "") -> dict:
        """card: {number, exp_month, exp_year, cvc}；billing: {name,line1,city,state,postal_code,country}"""
        seti = seti_cs.split("_secret_")[0]
        conf = {
            "client_secret": seti_cs,
            "payment_method_data[type]": "card",
            "payment_method_data[card][number]": str(card["number"]).replace(" ", ""),
            "payment_method_data[card][cvc]": str(card["cvc"]),
            "payment_method_data[card][exp_month]": f"{int(card['exp_month']):02d}",
            "payment_method_data[card][exp_year]": str(card["exp_year"]),
            "payment_method_data[allow_redisplay]": "limited",
            "payment_method_data[billing_details][name]": billing.get("name", ""),
            "payment_method_data[billing_details][address][line1]": billing.get("line1", ""),
            "payment_method_data[billing_details][address][city]": billing.get("city", ""),
            "payment_method_data[billing_details][address][state]": billing.get("state", ""),
            "payment_method_data[billing_details][address][postal_code]": billing.get("postal_code", ""),
            "payment_method_data[billing_details][address][country]": billing.get("country", "US"),
            "payment_method_data[pasted_fields]": "number",
            "payment_method_data[payment_user_agent]": "stripe.js/6581801a04; stripe-js-v3/6581801a04; "
                                                       "payment-element; deferred-intent",
            "payment_method_data[guid]": str(uuid.uuid4()),
            "payment_method_data[muid]": str(uuid.uuid4()),
            "payment_method_data[sid]": str(uuid.uuid4()),
            "payment_method_data[referrer]": "https://chatgpt.com",
            "payment_method_data[time_on_page]": str(10000 + int(time.time() * 1000) % 200000),
            "key": PK_DEFAULT,
            "_stripe_version": "2025-03-31.basil",
        }
        if radar_token:
            conf["payment_method_data[radar_options][hcaptcha_token]"] = radar_token
        st, txt = stripe_form(self.proxy, f"{STRIPE}/v1/setup_intents/{seti}/confirm", conf,
                              referer="https://chatgpt.com/")
        try:
            return json.loads(txt)
        except Exception:  # noqa: BLE001
            return {"_http": st, "_raw": txt[:400]}

    def verify_setup_challenge(self, seti_cs: str, token: str) -> dict:
        seti = seti_cs.split("_secret_")[0]
        st, txt = stripe_form(self.proxy, f"{STRIPE}/v1/setup_intents/{seti}/verify_challenge",
                              {"challenge_response_token": token, "key": PK_DEFAULT,
                               "client_secret": seti_cs}, referer="https://chatgpt.com/")
        try:
            return json.loads(txt)
        except Exception:  # noqa: BLE001
            return {"_http": st, "_raw": txt[:300]}

    # 发票 / PI
    def invoices(self, limit: int = 10) -> dict:
        return self.get(f"/backend-api/invoices?limit={limit}&account_id={self.account_id}")

    def get_payment_intent(self, pi: str, client_secret: str, pk: str = PK_DEFAULT) -> dict:
        q = urllib.parse.urlencode({"key": pk, "client_secret": client_secret})
        st, txt = get_json(self.read_proxy, f"{STRIPE}/v1/payment_intents/{pi}?{q}")
        try:
            return json.loads(txt)
        except Exception:  # noqa: BLE001
            raise UpgradeError(f"读取 PI 失败 HTTP {st}: {txt[:200]}", status=st, body=txt)

    def invoice_hosted(self, hosted_url: str) -> dict:
        """hosted_invoice_url → invoicedata(ephemeral_key) → invoice hosted(expand PI+customer)。"""
        path = urllib.parse.urlparse(hosted_url).path
        if path.startswith("/i/"):
            data_url = "https://invoicedata.stripe.com/hosted_invoice_page/" + path[3:]
        elif path.startswith("/hosted_invoice_page/"):
            data_url = "https://invoicedata.stripe.com" + path
        else:
            raise UpgradeError(f"无法解析 hosted_invoice_url: {path}")
        hdr = {"Accept": "application/json", "Origin": INVOICE_ORIGIN, "Referer": INVOICE_ORIGIN + "/",
               "sec-fetch-site": "same-site", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty"}
        st, txt = get_json(self.read_proxy, data_url, hdr)
        if st >= 400:
            raise UpgradeError(f"invoicedata HTTP {st}: {txt[:200]}", status=st, body=txt)
        d = json.loads(txt)
        ekey, inv_id = d.get("ephemeral_key"), d.get("invoice_id")
        if not ekey or not inv_id:
            raise UpgradeError("invoicedata 未返回 ephemeral_key/invoice_id", body=d)
        st, txt = get_json(self.read_proxy,
                           f"{STRIPE}/v1/invoices/{inv_id}/hosted?expand[0]=payment_intent&expand[1]=customer",
                           {**hdr, "Authorization": f"Bearer {ekey}", "stripe-version": "2020-03-02"})
        if st >= 400:
            raise UpgradeError(f"invoice hosted HTTP {st}: {txt[:200]}", status=st, body=txt)
        h = json.loads(txt)
        pi = h.get("payment_intent") if isinstance(h.get("payment_intent"), dict) else {}
        cust = h.get("customer")
        return {
            "invoice_id": inv_id,
            "publishable_key": d.get("publishable_key") or PK_DEFAULT,
            "hosted": h,
            "payment_intent": pi,
            "customer_id": (cust.get("id") if isinstance(cust, dict) else cust),
            "last_payment_error": pi.get("last_payment_error") or {},
            "pi_status": pi.get("status"),
        }

    def latest_invoice(self, invoice_id: str = "") -> dict:
        data = self.invoices(10).get("data") or []
        for it in data:
            if invoice_id and it.get("id") != invoice_id:
                continue
            return it
        return {}

    def failure_detail(self, invoice_id: str = "") -> dict:
        """对失败的挂起发票读 PI 拒付码（0 成本）；返回 {code, decline_code, message, category}。"""
        inv = self.latest_invoice(invoice_id)
        if not inv or not inv.get("hosted_invoice_url"):
            return {}
        try:
            h = self.invoice_hosted(inv["hosted_invoice_url"])
        except UpgradeError:
            return {}
        lpe = h.get("last_payment_error") or {}
        code, decl = lpe.get("code", ""), lpe.get("decline_code", "")
        return {"invoice_id": inv.get("id"), "pi_status": h.get("pi_status"),
                "code": code, "decline_code": decl, "message": lpe.get("message", ""),
                "category": classify_failure(code, decl)}


# ---------- 代理/环境装配 ----------

def load_tooling(module_dir: str | None = None):
    """尝试加载 菲区充值/pure_pay.py（env/代理/刷新）。返回模块或 None。"""
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [module_dir] if module_dir else []
    candidates += [os.path.join(here, "..", "菲区充值"), "/opt/dpr/菲区充值", here]
    for d in candidates:
        if d and os.path.isfile(os.path.join(d, "pure_pay.py")):
            if d not in sys.path:
                sys.path.insert(0, d)
            try:
                import pure_pay  # noqa: E402
                return pure_pay
            except Exception:  # noqa: BLE001
                continue
    return None


def resolve_proxy(pure_pay, explicit: str = "", log=print) -> str:
    if explicit:
        return explicit
    # Production backend obtains a short-lived PH proxy through the protected
    # loopback relay.  Explicit --proxy remains the only caller override.
    try:
        from proxy_pool_client import acquire_proxy
        bridged = acquire_proxy()
        if bridged:
            log("[proxy] 已从受保护 PH 代理池获取租约")
            return bridged
    except Exception as e:  # noqa: BLE001
        log(f"[proxy] 代理池中继不可用: {type(e).__name__}")
    if pure_pay and hasattr(pure_pay, "rotate_proxy"):
        try:
            p = pure_pay.rotate_proxy()
            if p:
                return p
        except Exception as e:  # noqa: BLE001
            log(f"[proxy] rotate 失败: {type(e).__name__}")
        if hasattr(pure_pay, "_default_proxy"):
            try:
                return pure_pay._default_proxy() or ""
            except Exception:  # noqa: BLE001
                pass
    log("[proxy] 未找到 pure_pay 代理配置 → 直连（可用 --proxy 指定）")
    return ""


def billing_from_account(info: dict) -> dict:
    a = info.get("address") or {}
    return {"name": info.get("name") or "customer",
            "line1": a.get("line1") or "1 Test Ave", "city": a.get("city") or "Wilmington",
            "state": a.get("state") or "DE", "postal_code": a.get("postal_code") or "19801",
            "country": a.get("country") or "US"}


def build_billing(mode: str, account_info: dict | None = None, name: str = "") -> dict:
    """构建绑卡账单：ak=美国免税州（默认，Juneau AK 99801）/ account=账号账单地址 / ph=Manila。
    持卡人名：显式 name 优先，缺省随机。"""
    nm = (name or "").strip() or random_bill_name()
    if mode == "account" and account_info and account_info.get("address"):
        b = billing_from_account(account_info)
        b["name"] = nm
        return b
    if mode == "ph":
        return dict(BILL_PH, name=nm)
    return dict(BILL_AK, name=nm)


def parse_card_spec(spec: str) -> dict:
    """'卡号|MM/YY|cvc' → card dict（exp_year 四位）。"""
    parts = [p.strip() for p in spec.split("|")]
    if len(parts) != 3:
        raise UpgradeError("卡格式应为 卡号|MM/YY|cvc")
    number, exp, cvc = parts
    mm, _, yy = exp.partition("/")
    if not (number and mm and yy and cvc):
        raise UpgradeError("卡格式应为 卡号|MM/YY|cvc")
    year = yy if len(yy) == 4 else "20" + yy
    return {"number": number.replace(" ", ""), "exp_month": mm, "exp_year": year, "cvc": cvc}


def solve_hcaptcha_2cap(config_path: str, sitekey: str, rqdata: str,
                        pageurl: str = "https://chatgpt.com/settings/billing",
                        timeout: int = 240) -> tuple[str, str]:
    """2captcha 解 hCaptcha（24ed0064 passive 已验证可用）。返回 (token, tag)。"""
    try:
        cfg = json.load(open(config_path, encoding="utf-8"))
        cap_key = (cfg.get("captcha") or {}).get("api_key", "")
    except Exception:  # noqa: BLE001
        cap_key = ""
    if not cap_key:
        return "", "no_2cap_key"
    params = {"key": cap_key, "method": "hcaptcha", "sitekey": sitekey,
              "pageurl": pageurl, "json": "1"}
    if rqdata:
        params["enterprise"] = "1"
        params["data"] = rqdata
    try:
        with urllib.request.urlopen(_CONSOLE_CAPTCHA_BASE + "/in.php?" + urllib.parse.urlencode(params),
                                    timeout=40) as r:
            rr = json.loads(r.read())
        if rr.get("status") != 1:
            return "", f"submit:{str(rr.get('request'))[:80]}"
        cid = rr["request"]
        t0 = time.time()
        while time.time() - t0 < timeout:
            time.sleep(5)
            with urllib.request.urlopen(
                    _CONSOLE_CAPTCHA_BASE + f"/res.php?key={cap_key}&action=get&id={cid}&json=1",
                    timeout=30) as r:
                res = json.loads(r.read())
            if res.get("status") == 1:
                return res["request"], "ok"
            if "NOT_READY" not in str(res.get("request", "")):
                return "", f"poll:{str(res.get('request'))[:80]}"
        return "", "timeout"
    except Exception as e:  # noqa: BLE001
        return "", f"exc:{type(e).__name__}"


# ---- console patch: 打码端点可配置（captcha.api_base，默认官方 2captcha） ----
def _console_captcha_base() -> str:
    """读 modules/config/config.json 的 captcha.api_base；缺省用官方 2captcha。"""
    import json as _json
    import os as _os

    candidates = [
        _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "config", "config.json"),
        _os.environ.get("DPR_CAPTCHA_CONFIG") or "",
    ]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            with open(candidate, encoding="utf-8") as fh:
                cfg = _json.load(fh)
            base = str((cfg.get("captcha") or {}).get("api_base") or "").strip()
            if base:
                return base.rstrip("/")
        except Exception:
            continue
    return "https://2captcha.com"


_CONSOLE_CAPTCHA_BASE = _console_captcha_base()
