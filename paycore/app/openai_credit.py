"""OpenAI Platform API credits 充值 —— 一条龙协议实现。

流程：
  ① 登录  auth.openai.com（OAuth + 密码 + TOTP）→ sesh
  ② 开卡  卡台（复用现成 create_card，额度按 fx 换算）
  ③ 绑卡  Stripe SetupIntent → confirm → payment_methods/finalize
  ④ 充值  tax/preview → credit_grants
  ⑤ 解绑  DELETE payment_methods/{pm}
  ⑥ 销卡  卡台 cancel_card
  ⑦ 建 key POST dashboard/organizations/{org}/projects/{proj}/api_keys

关键坑（都是实测踩出来的）：
  * oauth/authorize 首次要过 Cloudflare，必须 headed 浏览器（Xvfb）。
  * onboarding/login 必须用 HTTP 客户端调：auth.openai.com 页面里跨域 fetch
    api.openai.com 会被 CORS 拦。
  * Stripe confirm 必须带 client_secret，且参数要按 HAR 原样：
    卡号带空格、exp_year 两位、完整 payment_user_agent、
    带 client_attribution_metadata、return_url 指向
    settings/organization/billing/overview。少一样就 requires_action（3DS）。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import urllib.parse
import uuid

import requests

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")
CLIENT_ID = "app_2SKx67EdpoN0G6j64rFvigXD"
REDIRECT = "https://platform.openai.com/auth/callback"
RETURN_URL = "https://platform.openai.com/settings/organization/billing/overview"
PK = os.environ.get("STRIPE_PUBLISHABLE_KEY", "")
PUA = ("stripe.js/3f528530aa; stripe-js-v3/3f528530aa; payment-element; "
       "deferred-intent; autopm")

BILL_NAME = os.environ.get("BILL_NAME", "Customer")
BILL_ADDR = {
    "line1": os.environ.get("BILL_LINE1", ""),
    "line2": os.environ.get("BILL_LINE2") or None,
    "city": os.environ.get("BILL_CITY", ""),
    "country": os.environ.get("BILL_COUNTRY", ""),
    "postal_code": os.environ.get("BILL_POSTAL_CODE", ""),
    "state": os.environ.get("BILL_STATE", ""),
}


def totp_code(secret: str) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    return str((struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF)
               % 1000000).zfill(6)


async def login(email: str, password: str, totp_secret: str,
                proxy: str = "", log=print) -> dict:
    """返回 {sess, access_token}；失败抛异常。"""
    from urllib.parse import unquote, urlsplit
    from playwright.async_api import async_playwright

    os.environ.setdefault("DISPLAY", ":99")

    ctx_kw = {"user_agent": UA, "locale": "en-US",
              "timezone_id": "America/New_York",
              "viewport": {"width": 1366, "height": 900}}
    if proxy:
        sp = urlsplit(proxy)
        cfg = {"server": f"{sp.scheme}://{sp.hostname}:{sp.port}"}
        if sp.username:
            cfg["username"] = unquote(sp.username)
            cfg["password"] = unquote(sp.password or "")
        ctx_kw["proxy"] = cfg

    verifier = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

    access_token = ""
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=False,
            args=["--no-sandbox", "--disable-dev-shm-usage",
                  "--disable-blink-features=AutomationControlled"])
        ctx = await browser.new_context(**ctx_kw)
        page = await ctx.new_page()
        try:
            log("[login1] platform.openai.com/login")
            await page.goto("https://platform.openai.com/login",
                            wait_until="domcontentloaded", timeout=90000)
            await page.wait_for_timeout(4000)

            q = urllib.parse.urlencode({
                "screen_hint": "login_or_signup", "max_age": "0",
                "login_hint": email, "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT, "response_type": "code",
                "scope": "openid email profile offline_access",
                "code_challenge": challenge, "code_challenge_method": "S256",
                "state": base64.urlsafe_b64encode(os.urandom(24)).decode().rstrip("="),
            })
            log("[login2] oauth/authorize + CF")
            await page.goto("https://auth.openai.com/oauth/authorize?" + q,
                            wait_until="domcontentloaded", timeout=90000)
            for _ in range(20):
                await page.wait_for_timeout(1000)
                t = await page.title()
                if t and "just a moment" not in t.lower():
                    break

            log("[login3] password/verify")
            res = await page.evaluate("""async (pwd) => {
                const r = await fetch('https://auth.openai.com/api/accounts/password/verify', {
                    method:'POST', credentials:'include',
                    headers:{'Content-Type':'application/json'},
                    body: JSON.stringify({password: pwd})});
                return [r.status, await r.text()];
            }""", password)
            if res[0] != 200:
                raise RuntimeError(f"password HTTP {res[0]}: {res[1][:160]}")
            pv = json.loads(res[1])
            sess_block = pv.get("oai-client-auth-session") or {}
            factors = sess_block.get("mfa_challenge_factors") or []
            factor_id = factors[0]["id"] if factors else ""
            if not factor_id:
                raise RuntimeError("账号没有 TOTP 因子，无法走本流程")

            log("[login4] mfa/issue_challenge")
            await page.evaluate("""async (fid) => {
                const r = await fetch('https://auth.openai.com/api/accounts/mfa/issue_challenge', {
                    method:'POST', credentials:'include',
                    headers:{'Content-Type':'application/json'},
                    body: JSON.stringify({id:fid, type:'totp', force_fresh_challenge:false})});
                return [r.status, await r.text()];
            }""", factor_id)

            code = totp_code(totp_secret)
            log(f"[login5] mfa/verify code={code}")
            r3 = await page.evaluate("""async ([fid, c]) => {
                const r = await fetch('https://auth.openai.com/api/accounts/mfa/verify', {
                    method:'POST', credentials:'include',
                    headers:{'Content-Type':'application/json'},
                    body: JSON.stringify({id:fid, type:'totp', code:c})});
                return [r.status, await r.text()];
            }""", [factor_id, code])
            if r3[0] != 200:
                raise RuntimeError(f"mfa HTTP {r3[0]}: {r3[1][:160]}")
            cont = (json.loads(r3[1]) or {}).get("continue_url") or ""
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(cont).query)
            auth_code = (qs.get("code") or [""])[0]
            if not auth_code:
                raise RuntimeError("mfa 未返回 code")

            log("[login6] oauth/token")
            r4 = await page.evaluate("""async ([cid, c, ver, ru]) => {
                const r = await fetch('https://auth.openai.com/oauth/token', {
                    method:'POST', credentials:'include',
                    headers:{'Content-Type':'application/json'},
                    body: JSON.stringify({client_id:cid, code_verifier:ver, code:c,
                                          grant_type:'authorization_code', redirect_uri:ru})});
                return [r.status, await r.text()];
            }""", [CLIENT_ID, auth_code, verifier, REDIRECT])
            if r4[0] != 200:
                raise RuntimeError(f"oauth/token HTTP {r4[0]}: {r4[1][:160]}")
            access_token = (json.loads(r4[1]) or {}).get("access_token") or ""
        finally:
            await browser.close()

    if not access_token:
        raise RuntimeError("未拿到 access_token")

    log("[login7] onboarding/login")
    r = requests.post(
        "https://api.openai.com/v1/dashboard/onboarding/login",
        headers={"Authorization": "Bearer " + access_token,
                 "Content-Type": "application/json",
                 "Origin": "https://platform.openai.com",
                 "Referer": "https://platform.openai.com/",
                 "User-Agent": UA, "Accept": "*/*"},
        json={"app": "api"}, timeout=45)
    if r.status_code != 200:
        raise RuntimeError(f"onboarding HTTP {r.status_code}: {r.text[:160]}")
    onb = r.json() or {}
    user = onb.get("user") or {}
    sess = (user.get("session") or {}).get("sensitive_id") or ""
    if not sess:
        raise RuntimeError("onboarding 未返回 sensitive_id")
    # orgs 挂在 user 下面，不是 onboarding 响应的顶层（顶层的那份是 null）。
    # 两种形态都兼容：{data: [...]} 或直接数组。
    _ob = user.get("orgs") or onb.get("orgs") or {}
    orgs = (_ob.get("data") if isinstance(_ob, dict) else _ob) or []
    # onboarding 返回的 org 对象只有 id/title/role，没有 is_default。
    # 早先按 is_default 过滤会拿到空串，导致后续建 key 直接跳过。
    org_id = ""
    for o in orgs:
        if not o.get("id"):
            continue
        org_id = o["id"]
        if str(o.get("role") or "").lower() in ("owner", "admin"):
            break
    if not org_id and orgs:
        org_id = orgs[0].get("id") or ""
    log(f"[login7] sess={sess[:26]}... org={org_id} "
        f"(candidates={[o.get('id') for o in orgs][:3]})")
    return {"sess": sess, "access_token": access_token, "org": org_id,
            "email": user.get("email"), "name": user.get("name")}


def api_headers(sess: str, org: str, proj: str = "", extra=None) -> dict:
    h = {"Authorization": "Bearer " + sess, "Accept": "*/*",
         "Accept-Language": "en-US,en;q=0.9", "Accept-Encoding": "gzip, deflate",
         "Origin": "https://platform.openai.com",
         "Referer": "https://platform.openai.com/", "User-Agent": UA}
    if org:
        h["openai-organization"] = org
    if proj:
        h["openai-project"] = proj
    if extra:
        h.update(extra)
    return h


def set_billing(sess: str, org: str, *, name: str = "Account Holder",
                line1: str = "1 Main St", city: str = "Portland",
                state: str = "OR", postal: str = "97201",
                country: str = "US", log=print) -> dict:
    """写入账单地址，激活 billing plan。

    不先激活的话 credit_grants 会返回 400 inactive_plan：
    "Please set up a billing plan before purchasing credits"。
    地址只用于计税，选免税州，与卡 BIN 不一致也能过。
    """
    body = {"billing_details": {"name": name, "address": {
        "line1": line1, "city": city, "country": country,
        "postal_code": postal, "state": state}}}
    r = requests.post("https://api.openai.com/v1/dashboard/billing/subscription",
                      headers=api_headers(sess, org, "",
                                          {"Content-Type": "application/json"}),
                      json=body, timeout=30)
    log(f"[billing] HTTP {r.status_code} {r.text[:160]}")
    if r.status_code != 200:
        raise RuntimeError(f"set_billing HTTP {r.status_code}: {r.text[:200]}")
    return r.json() or {}

def default_project(sess: str, org: str) -> str:
    r = requests.get(f"https://api.openai.com/v1/dashboard/organizations/{org}/projects",
                     headers=api_headers(sess, org), timeout=30)
    if r.status_code == 200:
        items = (r.json() or {}).get("data") or []
        for p in items:
            if str(p.get("status") or "").lower() != "archived":
                return p.get("id") or ""
    return ""


def ensure_project(sess: str, org: str, name: str = "default") -> str:
    """Return a usable project id, creating one when the org has none.

    OpenAI platform accounts start with zero projects, which made the
    create-key step silently skip and left the top-up without an sk- key.
    """
    pid = default_project(sess, org)
    if pid:
        return pid
    try:
        r = requests.post("https://api.openai.com/v1/organization/projects",
                          headers=api_headers(sess, org, "",
                                              {"Content-Type": "application/json"}),
                          json={"name": name}, timeout=30)
        if r.status_code in (200, 201):
            body = r.json() or {}
            return str(body.get("id") or "")
    except Exception:
        pass
    return default_project(sess, org)

def bind_card(sess: str, org: str, pan: str, cvv: str, mm: int, yy: int,
              log=print) -> str:
    """绑卡并 finalize，再把卡挂到订阅上，返回 pm_id。3DS 会抛异常。"""
    log("[bind1] setup intent")
    r = requests.get("https://api.openai.com/v1/dashboard/billing/subscription/setup"
                     "?enable_automatic_payment_methods=true",
                     headers=api_headers(sess, org), timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"setup HTTP {r.status_code}: {r.text[:160]}")
    cs = (r.json() or {}).get("client_secret") or ""
    seti = cs.split("_secret_")[0]
    if not seti:
        raise RuntimeError("setup 未返回 client_secret")

    spaced = " ".join(pan[i:i + 4] for i in range(0, len(pan), 4))
    form = [
        ("client_secret", cs),
        ("return_url", RETURN_URL),
        ("payment_method_data[type]", "card"),
        ("payment_method_data[card][number]", spaced),
        ("payment_method_data[card][cvc]", cvv),
        ("payment_method_data[card][exp_year]", str(yy)),
        ("payment_method_data[card][exp_month]", str(mm)),
        ("payment_method_data[allow_redisplay]", "unspecified"),
        ("payment_method_data[billing_details][name]", BILL_NAME),
        ("payment_method_data[billing_details][address][line1]", BILL_ADDR["line1"]),
        ("payment_method_data[billing_details][address][city]", BILL_ADDR["city"]),
        ("payment_method_data[billing_details][address][country]", "US"),
        ("payment_method_data[billing_details][address][postal_code]", BILL_ADDR["postal_code"]),
        ("payment_method_data[billing_details][address][state]", BILL_ADDR["state"]),
        ("payment_method_data[billing_details][phone]", ""),
        ("payment_method_data[pasted_fields]", "number,cvc"),
        ("payment_method_data[payment_user_agent]", PUA),
        ("payment_method_data[referrer]", "https://platform.openai.com"),
        ("payment_method_data[time_on_page]", "182801"),
        ("payment_method_data[client_attribution_metadata][client_session_id]",
         str(uuid.uuid4())),
        ("use_stripe_sdk", "true"),
        ("key", PK),
    ]
    log("[bind2] stripe confirm")
    r = requests.post(f"https://api.stripe.com/v1/setup_intents/{seti}/confirm",
                      headers={"Content-Type": "application/x-www-form-urlencoded",
                               "Origin": "https://js.stripe.com",
                               "Referer": "https://js.stripe.com/",
                               "User-Agent": UA},
                      data=form, timeout=90)
    try:
        sd = r.json()
    except ValueError:
        sd = {}
    status = sd.get("status")
    pm = sd.get("payment_method") or ""
    if status != "succeeded" or not pm:
        na = (sd.get("next_action") or {}).get("type")
        _body = ""
        try:
            _body = r.text[:500]
        except Exception:
            pass
        log("[bind2] RAW " + _body.replace(chr(10), " ")[:400])
        raise RuntimeError(f"confirm status={status} next_action={na} HTTP {r.status_code} body={_body[:300]}")
    log(f"[bind2] succeeded pm={pm}")

    log("[bind3] finalize")
    r = requests.post("https://api.openai.com/v1/dashboard/billing/payment_methods/finalize",
                      headers=api_headers(sess, org, extra={"Content-Type": "application/json"}),
                      json={"payment_method_id": pm}, timeout=45)
    if r.status_code != 200:
        raise RuntimeError(f"finalize HTTP {r.status_code}: {r.text[:160]}")

    # finalize 只把卡加入列表（is_default=false）。必须再 POST subscription
    # 带 payment_method_id + billing_mechanism=advance，has_payment_method 才会变 true；
    # 否则 credit_grants 一直报 400 inactive_plan。
    log("[bind3b] attach payment method to subscription")
    ra = requests.post("https://api.openai.com/v1/dashboard/billing/subscription",
                       headers=api_headers(sess, org, extra={"Content-Type": "application/json"}),
                       json={"billing_details": {"name": BILL_NAME, "address": BILL_ADDR},
                             "payment_method_id": pm,
                             "billing_mechanism": "advance"},
                       timeout=45)
    try:
        aj = ra.json() or {}
    except ValueError:
        aj = {}
    log(f"[bind3b] HTTP {ra.status_code} has_pm={aj.get('has_payment_method')} "
        f"mech={aj.get('billing_mechanism')} plan={((aj.get('plan') or {}).get('id'))}")
    if aj.get("has_payment_method") is not True:
        log("[bind3b] 警告：has_payment_method 未置真")

    return pm


def topup(sess: str, org: str, pm: str, cents: int, log=print) -> dict:
    # 充值前先把计划切到按量付费，否则 credit_grants 报 inactive_plan。
    # 浏览器在 attach pm 之后隔了 20 秒才切，立刻切会 500。
    import time as _time
    log("[topup0] switch plan to payg")
    for attempt in range(1, 5):
        _time.sleep(6)
        try:
            chk = requests.get("https://api.openai.com/v1/dashboard/billing/subscription",
                               headers=api_headers(sess, org), timeout=30)
            cj = {}
            try:
                cj = chk.json() or {}
            except ValueError:
                pass
            if cj.get("has_payment_method") is not True:
                log(f"[topup0] 第{attempt}次: 支付方式尚未生效，继续等")
                continue
            rp = requests.post("https://api.openai.com/v1/dashboard/billing/subscription",
                               headers=api_headers(sess, org,
                                                   extra={"Content-Type": "application/json"}),
                               json={"plan": "payg"}, timeout=45)
            try:
                pj = rp.json() or {}
            except ValueError:
                pj = {}
            plan_id = (pj.get("plan") or {}).get("id")
            log(f"[topup0] 第{attempt}次 HTTP {rp.status_code} plan={plan_id} "
                f"has_pm={pj.get('has_payment_method')} body={rp.text[:120]}")
            if plan_id == "payg":
                break
        except Exception as exc:  # noqa: BLE001
            log(f"[topup0] 第{attempt}次异常 {type(exc).__name__}")

    log(f"[topup1] tax preview {cents}")
    r = requests.post("https://api.openai.com/v1/dashboard/billing/tax/preview",
                      headers=api_headers(sess, org, extra={"Content-Type": "application/json"}),
                      json={"line_items": [{"amount": cents,
                                            "reference": "openai_api_usage_credit"}]},
                      timeout=45)
    log(f"[topup1] HTTP {r.status_code} {r.text[:100]}")

    log(f"[topup2] credit_grants {cents}")
    r = requests.post("https://api.openai.com/v1/dashboard/billing/credit_grants",
                      headers=api_headers(sess, org, extra={"Content-Type": "application/json"}),
                      json={"amount_in_cents": cents},
                      timeout=120)
    try:
        d = r.json()
    except ValueError:
        d = {"raw": r.text[:200]}
    if r.status_code != 200 or d.get("status") != "success":
        raise RuntimeError(f"credit_grants HTTP {r.status_code}: {str(d)[:200]}")
    log(f"[topup2] success invoice={d.get('id')}")
    return d


def unbind(sess: str, org: str, pm: str) -> int:
    r = requests.delete(
        f"https://api.openai.com/v1/dashboard/billing/payment_methods/{pm}",
        headers=api_headers(sess, org), timeout=45)
    return r.status_code


def create_key(sess: str, org: str, proj: str, name: str = "paycore-auto") -> str:
    url = (f"https://api.openai.com/dashboard/organizations/{org}"
           f"/projects/{proj}/api_keys")
    r = requests.post(url, headers=api_headers(sess, org, proj,
                                               {"Content-Type": "application/json"}),
                      json={"action": "create", "name": name, "scopes": [],
                            "admin_key": False, "creation_source": "onboard"},
                      timeout=45)
    if r.status_code != 200:
        raise RuntimeError(f"create_key HTTP {r.status_code}: {r.text[:160]}")
    key = ((r.json() or {}).get("key") or {}).get("sensitive_id") or ""
    if not key:
        raise RuntimeError("create_key 未返回 sk-")
    return key
