#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ChatGPT Plus 订阅 — 路径B（纯协议，无需浏览器）

通过 session 直接获取订阅支付链接，可选自动填卡完成支付。

用法:
  # 1) 只要支付链接（核心功能）
  #    输入可以是两种：
  #    a) 完整 /api/auth/session 的 JSON（脚本自动提取 accessToken/sessionToken）
  #    b) 裸的 session token / accessToken
  python plus_checkout.py "<粘贴 /api/auth/session 返回的整个 JSON>"
  python plus_checkout.py "<__Secure-next-auth.session-token 的值>"

  # 2) 支付链接 + 自动填卡（需 pip install playwright && playwright install chromium）
  python plus_checkout.py "<session>" --card "卡号|有效期|cvc"
  python plus_checkout.py "<session>" --card "卡号|12/30|cvc"

  # 3) 批量：sessions.txt 每行一个 session，输出全部链接
  python plus_checkout.py --file sessions.txt

  # 4) 浏览器自动提取（推荐）：不粘 session，直接登录态取 token
  #    第一次会弹窗需手动登录一次，之后登录态自动保存、全自动
  python plus_checkout.py --auto

可选参数:
  --plan <plan_name>   默认 chatgptplusplan
  --country <CC>       默认 PH（计费国家，必须与账号一致）
  --currency <XXX>     默认 PHP
  --headless           填卡/自动提取用无头模式（默认有头，有头更利于过 Stripe/CF 风控）
"""
import argparse
import json
import os
import random
import re
import sys
import threading
import time
import uuid
import urllib.parse
import urllib.request
import urllib.error

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")
SESSION_COOKIE = "__Secure-next-auth.session-token"
TIMEOUT = 30
CF_COOKIE_FILE = "cf_cookies.json"
CF_COOKIE_NAMES = ("cf_clearance", "__cf_bm", "__cflb", "_cfuvid")
_direct_blocked_until = 0  # 直连被 CF 拦截的记忆窗口

class ApiError(RuntimeError):
    pass

def build_cookie_header(session):
    """兼容两种情况：
    - 单段 cookie: __Secure-next-auth.session-token=<完整 token>
    - 分段 cookie: .0/.1 两段（与 Seesion登录工具.html 的切法一致：先半段+后半段）
    2026-08-08 实测修正：**只发 .0/.1 两段，不发完整段**——完整段 4KB+ 使 Cookie 头
    超 9KB，超过 nginx 8KB 限制被拒（/api/auth/session 直连一直"WARNING_BANNER 误报"的根因）；
    两段共 ~4.5KB 与浏览器注入路径一致（浏览器注入已验证可正常签发新 token）。"""
    half = (len(session) + 1) // 2
    part0, part1 = session[:half], session[half:]
    return (f"{SESSION_COOKIE}.0={part0}; "
            f"{SESSION_COOKIE}.1={part1}")

def extract_credentials(raw):
    """自动识别输入格式：
    - 以 { 开头 → 视为 /api/auth/session 的完整 JSON，提取 accessToken（优先）与 sessionToken（兜底）
    - 其他 → 视为裸 token，原样返回
    返回 (session_token, access_token)。"""
    raw = raw.strip()
    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            raise ApiError("输入以 { 开头但 JSON 解析失败，请确认粘贴完整")
        st = data.get("sessionToken")
        at = data.get("accessToken")
        if not st and not at:
            raise ApiError("JSON 中未找到 sessionToken 或 accessToken 字段")
        return st, at
    return raw, None

def valid_session(s):
    """session 必须是 JWT：eyJ 开头、仅 base64url 字符、长度足够。
    提前拦截非法输入，避免 urllib 对 Cookie 头做 latin-1 编码时崩溃。"""
    s = s.strip()
    return (s.startswith("eyJ")
            and len(s) >= 500
            and re.fullmatch(r"[A-Za-z0-9._-]+", s) is not None)

def http_json(url, *, token=None, session_token=None, payload=None, cookies=None,
              extra_headers=None):
    global _direct_blocked_until
    headers = {"User-Agent": UA}
    if session_token:
        # 2026-08-08：session_token 与 CF cookie 必须合并（不能互斥）——否则直连 /api/auth/session
        # 无 CF cookie 被拦，浏览器回退空 profile 误报"session 已失效"
        _hdr = build_cookie_header(session_token)
        if cookies:
            _hdr += "; " + "; ".join(f"{k}={v}" for k, v in cookies.items())
        headers["Cookie"] = _hdr
    elif cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    else:
        req = urllib.request.Request(url, headers=headers, method="GET")
    # 直连被拦截记忆期内：直接走浏览器，不再等超时
    if time.time() < _direct_blocked_until:
        return _browser_http_json(url, headers, payload)
    try:
        if _opener is not None:
            with _opener.open(req, timeout=45) as r:
                body = r.read().decode("utf-8")
                return json.loads(body) if body else None
        else:
            with urllib.request.urlopen(req, timeout=45) as r:
                body = r.read().decode("utf-8")
                return json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")[:500]
        # Cloudflare 拦截（403 + HTML 挑战页）→ 浏览器回退（同源 fetch 天然过 CF）
        if e.code == 403 and ("<html" in body.lower() or "challenge" in body.lower()):
            _direct_blocked_until = time.time() + 600
            return _browser_http_json(url, headers, payload)
        raise ApiError(f"HTTP {e.code} {url} -> {body}")
    except (urllib.error.URLError, TimeoutError, OSError):
        # 直连被 CF 拦截（超时/断连）→ 记忆 10 分钟 + 浏览器回退
        _direct_blocked_until = time.time() + 600
        return _browser_http_json(url, headers, payload)

def _browser_http_json(url, headers, payload=None):
    """浏览器传输回退：复用单例浏览器会话，页面内 fetch 发请求（过 Cloudflare）。
    注意：GET/无 token 时不能带空 Authorization/Content-Type 头（OpenAI WAF 403），
    与 get_fresh_session 的成功路径（无头 fetch）保持一致。
    回退失败（403 WAF/异常）时清除 _direct_blocked_until——下次请求重新直连
    （实测直连+CF cookie 是可靠路径，记忆窗口误伤会让可用请求空转）。"""
    global _direct_blocked_until
    try:
        with _browser_lock:
            page = _browser_session()
            auth = headers.get("Authorization")
            js = f"""async () => {{
                const h = {{}};
                {'h.Authorization = ' + json.dumps(auth) + ';' if auth else ''}
                {'h["Content-Type"] = "application/json";' if payload is not None else ''}
                const resp = await fetch({json.dumps(url)}, {{
                    method: {json.dumps('POST' if payload is not None else 'GET')},
                    headers: h,
                    body: {json.dumps(json.dumps(payload)) if payload is not None else 'undefined'}
                }});
                return {{ status: resp.status, body: await resp.text() }};
            }}"""
            r = page.evaluate(js)
        if r["status"] >= 400:
            _direct_blocked_until = 0  # 回退也失败：解除记忆，下个请求直连
            raise ApiError(f"HTTP {r['status']} {url} -> {r['body'][:500]}")
        body = r["body"]
        return json.loads(body) if body else None
    except ApiError:
        raise
    except Exception:
        _direct_blocked_until = 0
        raise

def get_access_token(session_token, cookies=None):
    data = http_json("https://chatgpt.com/api/auth/session",
                     session_token=session_token, cookies=cookies)
    token = data.get("accessToken")
    if not token:
        raise ApiError(f"session 已失效: {json.dumps(data, ensure_ascii=False)[:300]}")
    return token

def create_checkout_link(token, plan, country, currency, cookies=None):
    payload = {
        "entry_point": "all_plans_pricing_modal",
        "plan_name": plan,
        "billing_details": {"country": country, "currency": currency},
        "checkout_ui_mode": "custom",
    }
    data = http_json("https://chatgpt.com/backend-api/payments/checkout",
                     token=token, payload=payload, cookies=cookies)
    cs_id = data.get("checkout_session_id")
    if not cs_id:
        raise ApiError(f"checkout 失败: {json.dumps(data, ensure_ascii=False)[:400]}")
    return f"https://chatgpt.com/checkout/openai_llc/{cs_id}"

_browser_lock = threading.RLock()  # 可重入锁：_browser_session 与调用方共用
_browser_state = {"pw": None, "ctx": None, "page": None}

def _get_proxy():
    """读取代理配置：环境变量优先，Windows 系统代理次之。"""
    for k in ("https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "ALL_PROXY"):
        v = os.environ.get(k)
        if v:
            return v
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
        server, _ = winreg.QueryValueEx(key, "ProxyServer")
        if enable and server:
            return server if "://" in server else "http://" + server
    except Exception:
        pass
    return None

PROXY = _get_proxy()
if PROXY:
    print(f"[+] 使用代理: {PROXY}")
    _opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))
else:
    _opener = None

_ACTIVE_PROXY = None  # ensure_proxy 已生效的代理（幂等延续用）

def ensure_proxy(proxy=None):
    """统一出口代理（2026-08-06 修复 IP 分裂）：
    同时设置进程环境变量（urllib + curl_cffi 都会读）+ 重建 urllib opener。
    关键：仅改 pc._opener 会导致 chatgpt.com 走 PH 而 api.stripe.com
    走系统代理（如 MY），Stripe Radar 看到 IP 分裂 -> 预拦截 generic_decline。
    proxy 为 None 时按序取：已生效代理 _ACTIVE_PROXY -> 环境变量 PROXY ->
    config proxy.ph -> 直连。显式传 proxy 会更新 _ACTIVE_PROXY。"""
    global PROXY, _opener, _ACTIVE_PROXY, _direct_blocked_until
    if proxy is None:
        proxy = _ACTIVE_PROXY or os.environ.get("PROXY") or ""
    if not proxy:
        try:
            import config as _cfg
            proxy = _cfg.get("proxy", "ph") or ""
        except Exception:
            proxy = ""
    proxy = proxy or ""
    # A5（2026-08-09）：代理切换 = 网络路径变化——清掉"直连被 CF 拦"记忆窗口，
    # 否则换代理后 10 分钟内所有请求强制走浏览器回退（慢且可能误用旧 profile）
    _direct_blocked_until = 0
    if proxy:
        for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
                  "ALL_PROXY", "all_proxy"):
            os.environ[k] = proxy
        PROXY = proxy
        _ACTIVE_PROXY = proxy
        _opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        print(f"[+] 统一出口代理: {proxy}")
    else:
        for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
                  "ALL_PROXY", "all_proxy"):
            os.environ.pop(k, None)
        PROXY = None
        _ACTIVE_PROXY = None
        _opener = None
        print("[+] 代理已清除（直连）")
    return proxy

def _browser_launch_kwargs(headless=False, **extra):
    """统一浏览器启动参数：带当前出口代理（否则浏览器走系统代理=MY，建单 400）。"""
    kw = {"headless": headless, "viewport": {"width": 1280, "height": 900}}
    if PROXY:
        kw["proxy"] = {"server": PROXY}
    kw.update(extra)
    return kw

def _browser_session():
    """单例浏览器会话：只启动一次，所有回退请求复用（避免每次支付开多个浏览器）。"""
    with _browser_lock:
        st = _browser_state
        if st["page"] is not None:
            try:
                st["page"].url
                return st["page"]
            except Exception:
                st["page"] = None
        if st["pw"] is None:
            from playwright.sync_api import sync_playwright
            st["pw"] = sync_playwright().start()
        st["ctx"] = st["pw"].chromium.launch_persistent_context(
            "browser_profile", **_browser_launch_kwargs(True))  # 2026-08-08：握手/回退改无头
        # （用户多次手动关闭弹窗导致回退崩溃；无头实测 2s 过 CF + 直连 200，不再打扰）
        st["page"] = st["ctx"].pages[0] if st["ctx"].pages else st["ctx"].new_page()
        st["page"].goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=60000)
        for _ in range(60):  # 等 CF 挑战通过
            if "__cf_chl_rt_tk" not in st["page"].url and "challenges.cloudflare" not in st["page"].url:
                break
            st["page"].wait_for_timeout(2000)
        st["page"].wait_for_timeout(2000)
        return st["page"]

def get_cf_cookies(refresh=False):
    """获取/缓存 Cloudflare 免挑战 cookie。
    优先用缓存；过期时短暂打开浏览器刷新（拿完即关）。"""
    if not refresh and os.path.exists(CF_COOKIE_FILE):
        with open(CF_COOKIE_FILE, encoding="utf-8") as _f:
            cached = json.load(_f)
        # 2026-08-09：cf_clearance 实际有效期数小时，缓存 30 分钟太保守（每次支付
        # 都重新开浏览器预热 10-20s）——延长到 6 小时；失效时有浏览器回退兜底
        if time.time() - cached.get("ts", 0) < 21600 and cached.get("cookies"):
            return cached["cookies"]
    with _browser_lock:
        page = _browser_session()
        cf = {c["name"]: c["value"] for c in page.context.cookies("https://chatgpt.com")
              if c["name"] in CF_COOKIE_NAMES}
        _close_browser()  # 拿完即关，支付全程无浏览器窗口
    if not cf:
        raise ApiError("CF 握手失败：未拿到任何 clearance cookie")
    with open(CF_COOKIE_FILE, "w", encoding="utf-8") as _f:
        json.dump({"ts": time.time(), "cookies": cf}, _f)
    print(f"[+] CF cookie 已更新（{len(cf)} 个，6 小时有效）")
    return cf

def _close_browser():
    """关闭单例浏览器并停止 Playwright driver（防止事件循环泄漏）。"""
    st = _browser_state
    try:
        if st["ctx"] is not None:
            st["ctx"].close()
    except Exception:
        pass
    st["ctx"] = None
    st["page"] = None
    try:
        if st["pw"] is not None:
            st["pw"].stop()
    except Exception:
        pass
    st["pw"] = None

def protocol_create_checkout(token, plan, country, currency):
    """纯协议建单：CF cookie（缓存/刷新）+ Bearer accessToken，全 requests 直连。
    浏览器只参与首次 CF 握手。"""
    for attempt in range(2):
        cf = get_cf_cookies(refresh=(attempt > 0))
        try:
            return create_checkout_link(token, plan, country, currency, cookies=cf)
        except ApiError as e:
            if "403" not in str(e) or attempt == 1:
                raise
            print("[*] CF cookie 过期，重新握手...")
    raise ApiError("建单失败")

def parse_card(spec):
    """卡号|有效期|cvc -> (cc, exp_month, exp_year, cvc)。支持 12/30 或 12/2030。"""
    parts = [p.strip() for p in spec.split("|")]
    if len(parts) != 3:
        raise ApiError("--card 格式应为 卡号|有效期|cvc，如 4242...|MM/YY|CVC")
    cc, exp, cvc = parts
    mm, yy = exp.split("/")
    year = int(yy) + 2000 if int(yy) < 100 else int(yy)
    return cc, int(mm), year, cvc

_TAX_FREE_LOCATIONS = [
    {"state": "DE", "city": "Wilmington", "zip": "19801",
     "streets": ["Market St", "King St", "Shipley St", "Orange St", "French St", "West St"]},
    {"state": "DE", "city": "Dover", "zip": "19901",
     "streets": ["Loockerman St", "State St", "Federal St", "South St"]},
    {"state": "OR", "city": "Portland", "zip": "97201",
     "streets": ["SW 5th Ave", "NW Flanders St", "SE Hawthorne Blvd", "NW 23rd Ave"]},
    {"state": "OR", "city": "Salem", "zip": "97301",
     "streets": ["State St", "Court St", "Liberty St", "Marion St"]},
    {"state": "MT", "city": "Missoula", "zip": "59801",
     "streets": ["Higgins Ave", "Brooks St", "Russell St", "Orange St"]},
    {"state": "MT", "city": "Bozeman", "zip": "59715",
     "streets": ["Main St", "Willson Ave", "N Rouse Ave", "Babcock St"]},
    {"state": "NH", "city": "Manchester", "zip": "03101",
     "streets": ["Elm St", "Hanover St", "Chestnut St", "Amherst St"]},
    {"state": "NH", "city": "Concord", "zip": "03301",
     "streets": ["Main St", "State St", "North Main St", "Centre St"]},
    {"state": "AK", "city": "Anchorage", "zip": "99501",
     "streets": ["4th Ave", "5th Ave", "Northern Lights Blvd", "Benson Blvd"]},
    {"state": "AK", "city": "Juneau", "zip": "99801",
     "streets": ["Franklin St", "Glacier Ave", "Marine Way", "Gold St"]},
]
_BILLING_NAMES = ["James Wilson", "Maria Garcia", "John Smith", "Emily Chen", "Michael Brown",
                  "Sarah Davis", "David Miller", "Jessica Moore", "Daniel Lee", "Laura Martin"]

def random_billing_address():
    """随机生成美国免税州账单地址（DE/OR/MT/NH/AK，无州消费税）。"""
    loc = random.choice(_TAX_FREE_LOCATIONS)
    return {
        "name": random.choice(_BILLING_NAMES),
        "address": {
            "country": "US",
            "state": loc["state"],
            "city": loc["city"],
            "line1": f"{random.randint(100, 9999)} {random.choice(loc['streets'])}",
            "postal_code": loc["zip"],
        },
    }

def _billing_fields(billing, fallback_country):
    """把账单地址 dict 转成 Stripe 表单字段（无值字段跳过）。"""
    out = {}
    if not billing:
        out["payment_method_data[billing_details][address][country]"] = fallback_country
        return out
    name = billing.get("name")
    addr = billing.get("address") or {}
    if name:
        out["payment_method_data[billing_details][name]"] = name
    out["payment_method_data[billing_details][address][country]"] = addr.get("country") or fallback_country
    for k in ("state", "city", "line1", "line2", "postal_code"):
        v = addr.get(k)
        if v:
            out[f"payment_method_data[billing_details][address][{k}]"] = v
    return out

def build_subscription_ct(pk, cc, exp_month, exp_year, cvc, name="Card Holder",
                          customer=None, p1="", time_on_page="102451"):
    """主链路 ConfirmationToken 参数构造（2026-08-09 统一模板，A2 同源化）。

    与官方前端 PaymentElement 完全对齐：billing 固定 PH/Manila（2026-08-09 实测：
    免税金额在 taxes 层固化，CT 地址不影响金额，只影响 Stripe 侧 billing 绑定——
    CT=PH → 绑定 PHP → 根除"支付后货币不一致 400"）；client_attribution_metadata
    全套 + guid/muid/sid，mode=subscription。
    p1 为空时不带 radar_options（默认不打码，2026-08-09 起 7/7 实测可到达发卡行）。
    返回 x-www-form-urlencoded 字段 dict。
    供 protocol_pay_us_taxfree（主链路）使用。"""
    client_session_id = str(uuid.uuid4())
    elements_session_id = "elements_session_" + "".join(uuid.uuid4().hex[:11])
    elements_session_config_id = str(uuid.uuid4())
    cam = {
        "client_session_id": client_session_id,
        "merchant_integration_source": "elements",
        "merchant_integration_subtype": "payment-element",
        "merchant_integration_version": "2021",
        "payment_intent_creation_flow": "deferred",
        "payment_method_selection_flow": "merchant_specified",
        "elements_session_id": elements_session_id,
        "elements_session_config_id": elements_session_config_id,
        "merchant_integration_additional_elements[0]": "expressCheckout",
        "merchant_integration_additional_elements[1]": "payment",
        "merchant_integration_additional_elements[2]": "address",
    }
    data = {
        "payment_method_data[type]": "card",
        "payment_method_data[card][number]": str(cc).replace(" ", ""),
        "payment_method_data[card][cvc]": str(cvc),
        "payment_method_data[card][exp_year]": str(int(exp_year) % 100),
        "payment_method_data[card][exp_month]": f"{int(exp_month):02d}",
        "payment_method_data[allow_redisplay]": "limited",
        "payment_method_data[billing_details][name]": name,
        "payment_method_data[billing_details][address][line1]": "120 4th St",
        "payment_method_data[billing_details][address][city]": "Manila",
        "payment_method_data[billing_details][address][country]": "PH",
        "payment_method_data[billing_details][address][postal_code]": "1000",
        "payment_method_data[billing_details][address][state]": "NCR",
        "payment_method_data[pasted_fields]": "number",
        "payment_method_data[payment_user_agent]": (
            "stripe.js/36222243f2; stripe-js-v3/36222243f2; payment-element; deferred-intent"),
        "payment_method_data[referrer]": "https://chatgpt.com",
        "payment_method_data[time_on_page]": time_on_page,
        "payment_method_data[guid]": uuid.uuid4().hex + "29f98c",
        "payment_method_data[muid]": uuid.uuid4().hex + "16a012",
        "payment_method_data[sid]": uuid.uuid4().hex + "6246bb",
        "client_context[currency]": "php",
        "client_context[mode]": "subscription",
        "client_context[payment_method_types][0]": "link",
        "client_context[payment_method_types][1]": "card",
        "setup_future_usage": "off_session",
        "set_as_default_payment_method": "false",
        "key": pk,
        "_stripe_version": "2025-03-31.basil",
    }
    if customer:
        data["client_context[customer]"] = customer
    if p1:
        data["payment_method_data[radar_options][hcaptcha_token]"] = p1
    # 顶层 + payment_method_data 各一套 client_attribution_metadata（官方同款）
    for k, v in cam.items():
        data[f"payment_method_data[client_attribution_metadata][{k}]"] = v
        data[f"client_attribution_metadata[{k}]"] = v
    return data


def create_confirmation_token(pk, cc, exp_month, exp_year, cvc, country, billing=None, customer=None):
    """Stripe ConfirmationToken（纯协议，pk 放 body 的 key= 字段）。
    已实测：无需 hCaptcha、无需 SDK 签名即可被 Stripe 接受。"""
    data = {
        "payment_method_data[type]": "card",
        "payment_method_data[card][number]": cc,
        "payment_method_data[card][cvc]": cvc,
        "payment_method_data[card][exp_year]": str(exp_year),
        "payment_method_data[card][exp_month]": str(exp_month),
        "payment_method_data[allow_redisplay]": "unspecified",
        "payment_method_data[payment_user_agent]": (
            "stripe.js/7ba29b2959; stripe-js-v3/7ba29b2959; payment-element; deferred-intent; autopm"),
        "payment_method_data[client_attribution_metadata][merchant_integration_source]": "elements",
        "payment_method_data[client_attribution_metadata][merchant_integration_subtype]": "payment-element",
        "payment_method_data[client_attribution_metadata][merchant_integration_version]": "2021",
        "payment_method_data[client_attribution_metadata][payment_intent_creation_flow]": "deferred",
        "payment_method_data[client_attribution_metadata][payment_method_selection_flow]": "automatic",
        "payment_method_data[guid]": uuid.uuid4().hex + "92225e",
        "payment_method_data[muid]": uuid.uuid4().hex + "1da003",
        "payment_method_data[sid]": uuid.uuid4().hex + "730ee2b",
        "client_context[currency]": "php",
        "client_context[mode]": "payment",
        "set_as_default_payment_method": "false",
        "key": pk,
    }
    data.update(_billing_fields(billing, country))
    if customer:
        data["client_context[customer]"] = customer
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request("https://api.stripe.com/v1/confirmation_tokens", data=body,
        headers={"User-Agent": UA, "Referer": "https://js.stripe.com/",
                 "Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            d = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        d = json.loads(e.read().decode("utf-8", errors="replace"))
        msg = d.get("error", {}).get("message", str(d))[:300]
        raise ApiError(f"Stripe ConfirmationToken 失败: {msg}")
    ct_id = d.get("id")
    if not ct_id:
        raise ApiError(f"Stripe 未返回 ConfirmationToken: {str(d)[:300]}")
    return ct_id, d.get("payment_method_preview") or {}

def create_payment_method(pk, cc, exp_month, exp_year, cvc, country, billing=None, customer=None):
    """Stripe PaymentMethod（纯协议，pk 放 body 的 key=）。
    与 ConfirmationToken 同一客户端表面，实测可被接受。"""
    data = {
        "type": "card",
        "card[number]": cc,
        "card[cvc]": cvc,
        "card[exp_year]": str(exp_year),
        "card[exp_month]": str(exp_month),
        "payment_user_agent": (
            "stripe.js/7ba29b2959; stripe-js-v3/7ba29b2959; payment-element; deferred-intent; autopm"),
        "client_attribution_metadata[merchant_integration_source]": "elements",
        "client_attribution_metadata[merchant_integration_subtype]": "payment-element",
        "client_attribution_metadata[merchant_integration_version]": "2021",
        "client_attribution_metadata[payment_intent_creation_flow]": "deferred",
        "client_attribution_metadata[payment_method_selection_flow]": "automatic",
        "guid": uuid.uuid4().hex + "92225e",
        "muid": uuid.uuid4().hex + "1da003",
        "sid": uuid.uuid4().hex + "730ee2b",
        "key": pk,
    }
    for k, v in _billing_fields(billing, country).items():
        data[k.replace("payment_method_data[", "")] = v
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request("https://api.stripe.com/v1/payment_methods", data=body,
        headers={"User-Agent": UA, "Referer": "https://js.stripe.com/",
                 "Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            d = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        d = json.loads(e.read().decode("utf-8", errors="replace"))
        msg = d.get("error", {}).get("message", str(d))[:300]
        raise ApiError(f"Stripe PaymentMethod 失败: {msg}")
    pm_id = d.get("id")
    if not pm_id:
        raise ApiError(f"Stripe 未返回 PaymentMethod: {str(d)[:300]}")
    return pm_id

def protocol_pay_cs_live(token, plan, card_spec, country="US", currency="PHP", billing=None):
    """cs_live（Stripe Checkout）纯协议支付——美国免税价格。
    链路：建单(US) → payment_pages/init → tax_region(US免税州) → PM → confirm。
    全程 requests，无浏览器、无 ChatGPT 登录。"""
    ensure_proxy()  # 统一出口代理
    if billing is None:
        billing = random_billing_address()
        print(f"[+] 随机账单地址: US {billing['address']['state']} "
              f"{billing['address']['city']} {billing['address']['line1']}")
    cc, exp_month, exp_year, cvc = parse_card(card_spec)
    cf = get_cf_cookies()
    # 2026-08-08：预检 billing 货币（cs_live 同样走 checkout，confirm 前拦截）
    ensure_billing_compat(token, currency=currency, cookies=cf)

    # 1) 建单（US，PHP 计价 -> cs_live 会话）
    d = http_json("https://chatgpt.com/backend-api/payments/checkout", token=token,
                  payload={"entry_point": "all_plans_pricing_modal", "plan_name": plan,
                           "billing_details": {"country": country, "currency": currency},
                           "checkout_ui_mode": "custom"}, cookies=cf)
    cs_id = d.get("checkout_session_id")
    pk = d.get("publishable_key")
    if not cs_id or not pk or not cs_id.startswith("cs_live_"):
        raise ApiError(f"建单未返回 cs_live 会话: {str(d)[:200]}")
    print("[+] 建单(cs_live):", cs_id)

    def pp(path, data):
        body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(f"https://api.stripe.com/v1/payment_pages/{cs_id}{path}", data=body,
            headers={"User-Agent": UA, "Referer": "https://checkout.stripe.com/",
                     "Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            body2 = json.loads(e.read().decode("utf-8", errors="replace"))
            msg = (body2.get("error") or {}).get("message", str(body2))[:300]
            raise ApiError(f"payment_pages{e.path} 失败: {msg}")

    # 2) init
    init_resp = pp("/init", {"key": pk, "eid": "NA", "browser_locale": "zh-CN",
                  "browser_timezone": "Asia/Shanghai", "redirect_type": "stripe_js"})
    print("[+] payment_pages init 完成")
    init_checksum = init_resp.get("init_checksum")
    return_url = init_resp.get("return_url")
    customer_id = (init_resp.get("customer") or {}).get("id")
    hosted_url = init_resp.get("stripe_hosted_url") or init_resp.get("url")
    if hosted_url:
        print("[+] 免税支付页(浏览器打开，选 US/DE 后为 ₱982.14):", hosted_url[:80])
    return_info = {"hosted_url": hosted_url}

    # 3) tax_region = US 免税州 -> 总价无税
    addr = billing.get("address") or {}
    tax = pp("", {"eid": "NA", "key": pk,
                   "tax_region[country]": addr.get("country", "US"),
                   "tax_region[state]": addr.get("state", "DE"),
                   "tax_region[postal_code]": addr.get("postal_code", ""),
                   "tax_region[line1]": addr.get("line1", ""),
                   "tax_region[city]": addr.get("city", "")})
    total = tax.get("total") or tax.get("amount_total") or 98214
    print(f"[+] 税区 {addr.get('country')}/{addr.get('state')}，应付总价: {total}")

    # 4) ConfirmationToken + PaymentMethod（绑定会话客户；2026-08-09：CT 统一 PH
    #    保货币/国家绑定安全——免税由上方 tax_region 固化，CT 地址不影响金额）
    ct_id, _ = create_confirmation_token(pk, cc, exp_month, exp_year, cvc, "PH", None, customer_id)
    print("[+] ConfirmationToken:", ct_id)
    pm_id = create_payment_method(pk, cc, exp_month, exp_year, cvc, "PH", None, customer_id)
    print("[+] PaymentMethod:", pm_id)

    # 5) confirm（补全反欺诈字段 + confirmation_token 模式）
    base = {"key": pk, "eid": "NA",
            "expected_payment_method_type": "card",
            "expected_amount": total}
    if init_checksum:
        base["js_checksum"] = init_checksum
    if return_url:
        base["return_url"] = return_url
    base["rv_timestamp"] = "2024-01-01 00:00:00 -0000"
    r = None
    last_err = None
    for mode, body_extra in [("confirmation_token", {"confirmation_token": ct_id}),
                             ("payment_method", {"payment_method": pm_id})]:
        try:
            r = pp("/confirm", {**base, **body_extra})
            if r.get("error") or r.get("payment_status") != "unpaid":
                break
            last_err = "confirm 接受但未扣款 (payment_status=unpaid)"
        except ApiError as e:
            last_err = str(e)
    if r is None:
        raise ApiError(f"confirm 全部失败: {last_err}")
    if isinstance(r, dict) and "hosted_url" not in r and return_info.get("hosted_url"):
        r["hosted_url"] = return_info["hosted_url"]
    print("[+] confirm 响应:", json.dumps(r, ensure_ascii=False)[:400])
    # 提取关键字段
    if isinstance(r, dict):
        for k in ("status", "payment_status", "requires_action", "client_secret"):
            if k in r:
                print(f"[+] {k}: {r[k]}")
        na = r.get("next_action") or {}
        if na:
            print("[+] next_action:", json.dumps(na, ensure_ascii=False)[:250])
        err = r.get("error") or {}
        if err:
            print("[+] error:", err.get("code"), err.get("message", "")[:150])
        if r.get("payment_status") == "paid":
            print("[+] ★ 支付成功！账号稍后会升级为 Plus")
        elif r.get("requires_action") or na:
            print("[+] ⚠️ 需要 3DS 验证（next_action.url 供浏览器完成验证）")
        elif r.get("payment_status") in (None, "unpaid"):
            print("[+] ❓ 未确认到支付结果，请查看上面 status/payment_status 字段")
    return r

def protocol_pay_cs_taxfree(token, plan, card_spec, country="KY", currency="PHP"):
    """cs_live 零税国 + PHP 价（₱982.14 免税，无需 TIN）：
    建单 → init → 税区 US/DE → CT → 全字段 confirm。"""
    ensure_proxy()  # 统一出口代理
    cc, exp_month, exp_year, cvc = parse_card(card_spec)
    cf = get_cf_cookies()
    # 2026-08-08：预检 billing 货币（cs_live 同样走 checkout，confirm 前拦截）
    ensure_billing_compat(token, currency=currency, cookies=cf)
    d = http_json("https://chatgpt.com/backend-api/payments/checkout", token=token, cookies=cf,
                  payload={"entry_point": "all_plans_pricing_modal", "plan_name": plan,
                           "billing_details": {"country": country, "currency": currency},
                           "checkout_ui_mode": "custom"})
    cs_id = d.get("checkout_session_id")
    pk = d.get("publishable_key")
    if not cs_id or not pk or not cs_id.startswith("cs_live_"):
        raise ApiError(f"建单未返回 cs_live 会话: {str(d)[:200]}")
    print("[+] cs_live 建单:", cs_id)

    def pp(path, data):
        body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(f"https://api.stripe.com/v1/payment_pages/{cs_id}{path}", data=body,
            headers={"User-Agent": UA, "Referer": "https://checkout.stripe.com/",
                     "Content-Type": "application/x-www-form-urlencoded"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return json.loads(e.read().decode("utf-8", errors="replace"))

    init = pp("/init", {"key": pk, "eid": "NA", "browser_locale": "zh-CN",
                         "browser_timezone": "Asia/Shanghai", "redirect_type": "stripe_js"})
    print("[+] init 完成")
    customer_id = (init.get("customer") or {}).get("id")
    print("[+] 会话客户:", customer_id)
    tax = pp("", {"eid": "NA", "key": pk, "tax_region[country]": "US", "tax_region[state]": "DE",
                   "tax_region[postal_code]": "19801", "tax_region[line1]": "1 Test Ave",
                   "tax_region[city]": "Wilmington"})
    total = (tax.get("total_summary") or tax).get("due") or tax.get("total") or 98214
    print(f"[+] 税区 US/DE → 应付: {total}（₱982.14 免税价）")

    # 2026-08-09：CT billing 统一 PH（货币/国家绑定安全；免税由 tax_region US 固化）
    billing = {"name": "Test User", "address": {"country": "PH", "state": "NCR",
                "city": "Manila", "line1": "120 4th St", "postal_code": "1000"}}
    ct_id, _ = create_confirmation_token(pk, cc, exp_month, exp_year, cvc, "PH", billing,
                                         customer=customer_id)
    print("[+] CT（绑定客户）:", ct_id)

    base = {
        "key": pk, "eid": "NA",
        "confirmation_token": ct_id,
        "expected_payment_method_type": "card",
        "expected_amount": total,
        "js_checksum": init.get("init_checksum") or "",
        "rv_timestamp": "2024-01-01 00:00:00 -0000",
        "return_url": init.get("return_url") or "",
    }
    r = pp("/confirm", base)
    print("[+] confirm: payment_status =", r.get("payment_status"), "| status =", r.get("status"))
    return r

def check_account_fresh(token, cookies=None):
    """账号健康检查：是否有付费历史（货币风控关键）。
    返回 (是否全新, 详情dict)。检查失败时返回 (None, {})，调用方应区分
    “未知”与“非全新”，避免误报。"""
    info = {}
    try:
        if cookies is None:
            cookies = get_cf_cookies()
        d = http_json("https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27",
                      token=token, cookies=cookies)
        accs = d.get("accounts") or {}
        for aid, av in accs.items():
            acct = av.get("account") or {}
            ent = av.get("entitlement") or {}
            info["plan_type"] = acct.get("plan_type")
            info["has_paid"] = acct.get("has_previously_paid_subscription")
            info["most_recent_expired_gratis"] = acct.get("is_most_recent_expired_subscription_gratis")
            info["billing_currency"] = ent.get("billing_currency")  # 既有 billing account 货币（预检用）
            break
    except Exception:
        pass
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        import base64
        data = json.loads(base64.urlsafe_b64decode(payload))
        acct_id = (data.get("https://api.openai.com/auth") or {}).get("chatgpt_account_id")
        if acct_id:
            d2 = http_json(f"https://chatgpt.com/backend-api/payments/transaction-history?account_id={acct_id}",
                           token=token, cookies=cookies)
            info["transactions"] = len((d2 or {}).get("transactions") or [])
    except Exception:
        pass
    if not info:
        return None, info  # 检查失败（接口不可达/被拦），无法判断
    fresh = (not info.get("has_paid")) and info.get("transactions", 1) == 0
    return fresh, info

def _pan_of(cc):
    """从 卡号|有效期|cvc 或纯卡号中提取卡号数字串。"""
    s = (cc or "").split("|")[0].replace(" ", "").replace("-", "")
    return s


ACCOUNT_BLOCKLIST_FILE = "account_blocklist.json"


def _account_id_of(at):
    """从 accessToken JWT 提取 chatgpt_account_id。"""
    import base64
    try:
        payload = at.split(".")[1] + "=" * (-len(at.split(".")[1]) % 4)
        return (json.loads(base64.urlsafe_b64decode(payload))
                .get("https://api.openai.com/auth") or {}).get("chatgpt_account_id")
    except Exception:
        return None


def load_account_blocklist():
    try:
        if os.path.exists(ACCOUNT_BLOCKLIST_FILE):
            with open(ACCOUNT_BLOCKLIST_FILE, encoding="utf-8") as _f:
                return json.load(_f)
    except Exception:
        pass
    return {"accounts": {}}


def mark_account_suspect(at, reason="generic_decline 多次未达发卡行", declines=1):
    """记录账号被 Stripe 侧拦截的累计证据（2026-08-08：036f47d2 凌晨+今日多次
    generic_decline、重建指纹/换 IP 无效，且该账号谷歌侧已被封号——低质量账号嫌疑）。
    不硬拦（用户可强跑），只累计计数供预检警告。"""
    try:
        aid = _account_id_of(at)
        if not aid:
            return None
        bl = load_account_blocklist()
        e = bl["accounts"].get(aid) or {"ts": time.time(), "declines": 0, "reached_bank": False}
        e["declines"] = e.get("declines", 0) + declines
        e["last_reason"] = reason
        e["ts"] = time.time()
        bl["accounts"][aid] = e
        with open(ACCOUNT_BLOCKLIST_FILE, "w", encoding="utf-8") as _f:
            json.dump(bl, _f, ensure_ascii=False, indent=1)
        return e
    except Exception:
        return None


def note_reached_bank(at):
    """订单到达发卡行（velocity/3DS/银行码）——记入账号状态，抵消怀疑。"""
    try:
        aid = _account_id_of(at)
        if not aid:
            return
        bl = load_account_blocklist()
        e = bl["accounts"].get(aid)
        if e is not None:
            e["reached_bank"] = True
            with open(ACCOUNT_BLOCKLIST_FILE, "w", encoding="utf-8") as _f:
                json.dump(bl, _f, ensure_ascii=False, indent=1)
    except Exception:
        pass


def check_account_suspect(at, min_declines=2):
    """预检：该账号是否已被 Stripe 侧拦截（连续多次 generic_decline 且从未到达发卡行）。
    返回 (suspect, entry)；suspect=True 时建议换账号（不硬拦）。"""
    try:
        aid = _account_id_of(at)
        if not aid:
            return False, None
        e = load_account_blocklist().get("accounts", {}).get(aid)
        if not e:
            return False, None
        suspect = (e.get("declines", 0) >= min_declines) and not e.get("reached_bank")
        return suspect, e
    except Exception:
        return False, None

def check_card_metadata(cc, pk=None, progress=None):
    """预检卡头发卡信息（2026-08-08 实测）。
    关键结论：blocked 是精确到卡号（PAN）维度的标记——同 BIN 同 range 同发卡国的两张卡，
    旧卡号（3DS 被拒过）任何账号 confirm 均 blocked，新卡号（无记录）直接 success。
    触发：该卡号在 oaics 端点的失败记录（decline/card_velocity_exceeded）后进入参照库。
    返回 dict（brand/country/funding/range）或 None（查询失败）。"""
    try:
        from curl_cffi import requests as _creq
        if pk is None:
            pk = os.environ.get("STRIPE_PUBLISHABLE_KEY", "").strip()
        full = cc.replace(" ", "")
        bin6 = full[:6]
        r = _creq.get("https://api.stripe.com/edge-internal/card-metadata?bin_prefix=" + bin6 + "&key=" + pk,
                      headers={"User-Agent": UA, "Referer": "https://chatgpt.com/checkout/openai_llc/",
                               "Accept": "application/json"}, impersonate="chrome", timeout=20)
        data = r.json().get("data") or []
        # 精确匹配卡号所在 range（优先 CREDIT/DEBIT 资金类型，跳过 FUNDING_INVALID）
        hits = [d for d in data
                if d.get("account_range_low") and d.get("account_range_high")
                and d["account_range_low"] <= full <= d["account_range_high"]]
        hits.sort(key=lambda d: 0 if d.get("funding") in ("CREDIT", "DEBIT") else 1)
        if hits:
            d = hits[0]
            return {"brand": d.get("brand"), "country": d.get("country"), "funding": d.get("funding"),
                    "range_low": d.get("account_range_low"), "range_high": d.get("account_range_high")}
    except Exception:
        pass
    return None

def ensure_card_country_compat(cc, expected="US", progress=None):
    """统一入口：卡头发卡信息预检（2026-08-08）。
    记录卡头信息供参照分析；发卡国与免税地址不匹配时警告。
    返回 card_meta dict 或 None。"""
    meta = check_card_metadata(cc)
    if meta:
        msg = f"[卡头] {meta['brand']} {meta['funding']} 发卡国={meta['country']} range={meta['range_low'][:8]}..."
        print(msg)
        if progress:
            progress(msg)
        if meta.get("country") and meta["country"] != expected:
            warn = (f"[!] 卡头发卡国 {meta['country']} ≠ 免税地址国家 {expected}——oaics confirm 大概率 blocked"
                    f"（2026-08-08 实测：卡头 range 级标记，发卡国不匹配风险高）")
            print(warn)
            if progress:
                progress(warn)
    return meta

def check_billing_currency(token, cookies=None, currency="PHP"):
    """预检：账号既有 billing account 货币是否与目标链路货币兼容（2026-08-08 实测）。
    机制：账号首次支付时创建 billing account，货币=首次支付货币且固定。
    若已有非目标货币的 billing account（如曾用 USD 支付），checkout/confirm 会返回
      400 "Checkout currency is incompatible with your existing billing account"
      ——且该错误发生在打码（$3）之后，必须前置拦截。
    返回 (兼容与否, 详情dict)；检查失败返回 (None, {})，调用方风险自负。"""
    info = {}
    try:
        if cookies is None:
            cookies = get_cf_cookies()
        d = http_json("https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27",
                      token=token, cookies=cookies)
        accs = d.get("accounts") or {}
        # 2026-08-08 修复：必须排除 default 别名条目（其 processor/entitlement 字段常缺失，
        # 导致 has_customer_object 读成 None → 预检误放行 → 打码后 confirm 400）。
        # 与 wait_for_plan 的解析策略一致：优先取非 default 的具体 account 条目。
        _pick = None
        for _aid, _av in accs.items():
            if _aid != "default":
                _pick = _av
                break
        if _pick is None and accs:
            _pick = next(iter(accs.values()))
        if _pick is not None:
            acct = _pick.get("account") or {}
            ent = _pick.get("entitlement") or {}
            proc = acct.get("processor") or {}
            info["billing_currency"] = ent.get("billing_currency")
            info["has_customer_object"] = (proc.get("a001") or {}).get("has_customer_object")
            info["has_transaction_history"] = (proc.get("b001") or {}).get("has_transaction_history")
            # 2026-08-08：完整 processor 结构备查（confirm 400 取证用）
            info["processor_raw"] = json.dumps(proc, ensure_ascii=False)[:400]
    except Exception:
        pass
    if not info:
        return None, info
    cur = (info.get("billing_currency") or "").upper()
    # 兼容：无既有 billing account（全新账号）或货币一致
    compatible = (not cur) or cur == currency.upper()
    return compatible, info

def ensure_billing_compat(token, currency="PHP", cookies=None, progress=None):
    """统一入口：billing 货币预检，不兼容直接 raise（避免打码后才 400）。
    2026-08-08 实测修正：无 Stripe customer 对象（has_customer_object=False）的账号
    不会触发 400（958449f6 billing=USD 两次实测 confirm success）——仅拦
    has_customer_object=True 且货币不符的账号，其余降级为警告。
    兼容/不可达时返回 (compat, info)，调用方自行决定是否继续。"""
    compat, info = check_billing_currency(token, cookies=cookies, currency=currency)
    if compat is False:
        if info.get("has_customer_object"):
            raise ApiError(
                f"账号 billing account 货币为 {info.get('billing_currency')}，与 {currency} 链路不兼容——"
                "checkout/confirm 会返回 400 'Checkout currency is incompatible with your existing billing account'。"
                "该货币在首次支付时固定，无法更改。请使用全新账号（无付费史）或与 billing 货币匹配的链路")
        warn = (f"[!] billing 货币 {info.get('billing_currency')} ≠ {currency}，但账号无 Stripe customer 对象"
                "（实测 confirm 不触发 400）——继续（风险自负）")
        print(warn)
        if progress:
            progress(warn)
    elif compat is None and progress:
        progress("[!] billing 货币预检接口不可达，继续（风险自负）")
    return compat, info

def protocol_pay_curl_mode(token, plan, country, currency, card_spec, tin=None, checkout=None, progress=None):
    """纯协议付卡（curl_cffi 版）——规则2（2026-08-08）：TIN 链路已禁用。
    本函数不再可用（任何调用直接报错）。免税支付请走 protocol_pay_us_taxfree。"""
    raise ApiError("TIN 链路已禁用（规则2）——请使用美国免税地址模式（protocol_pay_us_taxfree）")

def check_subscription(token):
    """尽力而为：拉账号信息确认订阅状态（字段名以实测返回为准）。"""
    try:
        data = http_json("https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27",
                         token=token)
        info = {k: data[k] for k in data
                if "plan" in k.lower() or "sub" in k.lower() or k in ("email", "is_deactivated")}
        return json.dumps(info, ensure_ascii=False)[:500]
    except ApiError as e:
        return f"(验证接口不可用: {e})"

def auto_get_link(plan, country, currency, headless=False):
    """浏览器自动提取模式：
    1. 用独立持久化 profile 打开 chatgpt.com（登录态保存到 ./browser_profile）
    2. 页面内直接 fetch /api/auth/session 拿 accessToken（同源，天然过 CF）
    3. 同源创建 checkout，返回支付链接
    首次运行需在弹出的窗口手动登录一次。"""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise ApiError("未安装 playwright：pip install playwright && playwright install chromium")

    payload = {
        "entry_point": "all_plans_pricing_modal",
        "plan_name": plan,
        "billing_details": {"country": country, "currency": currency},
        "checkout_ui_mode": "custom",
    }

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            "browser_profile",
            **_browser_launch_kwargs(headless, args=["--disable-blink-features=AutomationControlled"]),
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=60000)

        print("[*] 等待 Cloudflare 挑战通过 + 登录态（首次请在弹出的窗口手动登录，登录态会自动保存）...")
        token = None
        for _ in range(300):  # 最多等 10 分钟
            # 仍在 CF 挑战页则等它自动跳转
            if "__cf_chl_rt_tk" in page.url or "challenges.cloudflare" in page.url:
                page.wait_for_timeout(2000)
                continue
            try:
                token = page.evaluate(
                    "async () => { const d = await (await fetch('/api/auth/session')).json(); "
                    "return d.accessToken || null; }")
            except Exception:
                token = None
            if token:
                break
            page.wait_for_timeout(2000)
        if not token:
            ctx.close()
            raise ApiError(
                "等待登录超时。提示：请勿用 --headless（无头模式更容易被 Cloudflare 拦），"
                "有头模式下首次需手动登录 chatgpt.com 一次")

        print("[+] 已从 /api/auth/session 获取 accessToken:", token[:24] + "...")
        # 落盘真实登录后的 cookie 布局（仅名称+长度，供调试；不要外传）
        cookies = ctx.cookies("https://chatgpt.com")
        layout = [{"name": c["name"], "len": len(c["value"]), "domain": c["domain"],
                   "secure": c.get("secure"), "httpOnly": c.get("httpOnly"),
                   "sameSite": c.get("sameSite")} for c in cookies]
        with open("auto_dump.json", "w", encoding="utf-8") as f:
            json.dump(layout, f, ensure_ascii=False, indent=1)
        print(f"[*] 已保存 cookie 布局到 auto_dump.json（{len(layout)} 个，见文件名称/长度）")
        link = page.evaluate(
            """async (args) => {
                const t = (await (await fetch('/api/auth/session')).json()).accessToken;
                const r = await fetch('/backend-api/payments/checkout', {
                    method: 'POST',
                    headers: {Authorization: 'Bearer ' + t, 'Content-Type': 'application/json'},
                    body: JSON.stringify(args)
                });
                const d = await r.json();
                if (!d.checkout_session_id) return 'ERROR:' + JSON.stringify(d);
                return 'https://chatgpt.com/checkout/openai_llc/' + d.checkout_session_id;
            }""", payload)
        ctx.close()
        if link.startswith("ERROR:"):
            raise ApiError(link[6:])
        return link

def bridge_get_link(st, plan, country, currency, headless=False):
    """浏览器桥接模式（直连被 Cloudflare 拦 403 时自动回退）：
    1. 启动有头浏览器，注入 sessionToken（base/.0/.1 三形态，与登录工具一致）
    2. 等 CF 挑战通过后，页面内同源 fetch /api/auth/session + 建 checkout
    协议逻辑与纯 HTTP 完全一致，浏览器只负责过 CF 与携带 Cookie。"""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise ApiError("桥接需要 playwright：pip install playwright && playwright install chromium")

    half = (len(st) + 1) // 2
    cookies = [
        {"name": "__Secure-next-auth.session-token", "value": st,
         "domain": "chatgpt.com", "path": "/", "secure": True, "sameSite": "Lax"},
        {"name": "__Secure-next-auth.session-token.0", "value": st[:half],
         "domain": "chatgpt.com", "path": "/", "secure": True, "sameSite": "Lax"},
        {"name": "__Secure-next-auth.session-token.1", "value": st[half:],
         "domain": "chatgpt.com", "path": "/", "secure": True, "sameSite": "Lax"},
    ]
    payload = {
        "entry_point": "all_plans_pricing_modal",
        "plan_name": plan,
        "billing_details": {"country": country, "currency": currency},
        "checkout_ui_mode": "custom",
    }

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            "browser_profile",
            **_browser_launch_kwargs(headless, args=["--disable-blink-features=AutomationControlled"]),
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=60000)
        for _ in range(90):  # 等 CF 挑战自动通过
            if "__cf_chl_rt_tk" not in page.url and "challenges.cloudflare" not in page.url:
                break
            page.wait_for_timeout(2000)
        page.context.add_cookies(cookies)  # 注入 session
        page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(3000)

        link = page.evaluate(
            """async (args) => {
                const t = await (await fetch('/api/auth/session')).json();
                if (!t.accessToken) return 'ERROR:session 无效 ' + JSON.stringify(t).slice(0, 200);
                const r = await fetch('/backend-api/payments/checkout', {
                    method: 'POST',
                    headers: {Authorization: 'Bearer ' + t.accessToken, 'Content-Type': 'application/json'},
                    body: JSON.stringify(args)
                });
                const d = await r.json();
                if (!d.checkout_session_id) return 'ERROR:' + JSON.stringify(d);
                return 'https://chatgpt.com/checkout/openai_llc/' + d.checkout_session_id;
            }""", payload)
        ctx.close()
        if link.startswith("ERROR:"):
            raise ApiError(link[6:])
        return link

def pay_with_card(link, cc, exp, cvc, headless):
    """Playwright 打开支付链接并填卡（Stripe Payment Element 在 iframe 内）。"""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise ApiError("未安装 playwright：pip install playwright && playwright install chromium")

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=headless,
            args=["--disable-blink-features=AutomationControlled"])
        ctx = browser.new_context(
            locale="en-US",
            viewport={"width": 1280, "height": 900},
            user_agent=UA,
        )
        page = ctx.new_page()
        page.goto(link, wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(4000)

        # 剪贴板拿不到就 console 里取：先把页面里所有 iframe 列出来便于排障
        frames = page.frames
        print(f"[+] 页面 iframe 数: {len(frames)}")

        def fill_frame(title_part, selector, value):
            try:
                page.frame_locator(f"iframe[title*='{title_part}']") \
                   .locator(selector).first.fill(value)
            except Exception:
                raise ApiError(f"未找到卡片输入框({title_part})，已截图 debug.png 请检查")

        fill_frame("Secure card payment input frame", "[name='cardnumber']", cc)
        fill_frame("Secure expiration date input frame", "[name='exp-date']", exp)
        fill_frame("Secure CVC input frame", "[name='cvc']", cvc)
        print("[+] 卡片信息已填写，正在提交...")

        page.locator("button[type='submit']").first.click()
        page.wait_for_timeout(18000)  # 等待 Stripe 确认（含可能的 3DS 弹窗等待）

        page.screenshot(path="checkout_result.png", full_page=True)
        text = page.locator("body").inner_text()[:400]
        print("[+] 结果页 URL:", page.url)
        print("[+] 页面文案:", text)
        browser.close()

def main():
    ap = argparse.ArgumentParser(description="ChatGPT Plus 订阅 - 路径B（纯协议）")
    ap.add_argument("session", nargs="?", help="__Secure-next-auth.session-token 的值")
    ap.add_argument("--file", help="批量模式：每行一个 session 的文本文件")
    ap.add_argument("--card", help="自动填卡，格式 卡号|有效期|cvc，如 4242...|MM/YY|CVC")
    ap.add_argument("--taxfree", action="store_true",
                    help="美国免税模式：cs_live 流程，总价无税（如 ₱982.14 而非 ₱1100）")
    ap.add_argument("--headless", action="store_true", help="浏览器操作用无头模式（默认有头）")
    ap.add_argument("--auto", action="store_true", help="浏览器自动提取：从 /api/auth/session 直接拿 token，不粘 session")
    ap.add_argument("--plan", default=os.environ.get("PLAN_NAME", "chatgptplusplan"))
    ap.add_argument("--country", default=os.environ.get("COUNTRY", "PH"))
    ap.add_argument("--currency", default=os.environ.get("CURRENCY", "PHP"))
    args = ap.parse_args()

    if not args.session and not args.file:
        args.auto = True  # 默认行为：浏览器自动提取

    if args.auto:
        try:
            link = auto_get_link(args.plan, args.country, args.currency, args.headless)
            print("[+] 支付链接:", link)
            with open("payment_links.txt", "w", encoding="utf-8") as f:
                f.write(link + "\n")
            print("[+] 已写入 payment_links.txt")
        except Exception as e:
            print("[-] 失败:", type(e).__name__, e)
        return

    sessions = []
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as f:
                sessions = [ln.strip() for ln in f
                            if ln.strip() and not ln.strip().startswith("#")]
        except FileNotFoundError:
            print(f"[-] 找不到文件 {args.file}，请先创建（每行一个 session，可含 # 注释行）")
            sys.exit(1)
        if not sessions:
            print("[-] 文件为空（或全是注释行）")
            sys.exit(1)
    else:
        sessions = [args.session.strip()]

    results = []
    for i, s in enumerate(sessions, 1):
        print(f"\n=== 账号 {i}/{len(sessions)} ===")
        try:
            st, at = extract_credentials(s)
        except ApiError as e:
            print("[-] 跳过:", e)
            continue
        candidate = at or st
        if not valid_session(candidate):
            print("[-] 跳过：提取到的 token 格式无效（需 eyJ 开头、仅字母数字._-、长度≥500）")
            continue
        try:
            if at:
                print("[+] 从 JSON 提取到 accessToken，直接建单（纯协议：CF cookie + Bearer）")
                try:
                    link = protocol_create_checkout(at, args.plan, args.country, args.currency)
                except ApiError as e:
                    if "403" in str(e) and st:
                        print("[*] 纯协议仍被 CF 拦，改用浏览器桥接（注入 session + 页内协议）...")
                        link = bridge_get_link(st, args.plan, args.country, args.currency, args.headless)
                    elif st:
                        print(f"[*] accessToken 建单失败({e})，回退用 sessionToken 换新 token")
                        at = get_access_token(st)
                        link = create_checkout_link(at, args.plan, args.country, args.currency)
                    else:
                        raise
                token = at
            else:
                try:
                    token = get_access_token(st)
                except ApiError as e:
                    if "403" in str(e):
                        print("[*] 直连被 Cloudflare 拦(403)，改用浏览器桥接（注入 session + 页内协议）...")
                        link = bridge_get_link(st, args.plan, args.country, args.currency, args.headless)
                        token = None
                    else:
                        raise
                if token is not None:
                    print("[+] accessToken 获取成功:", token[:24] + "...")
                    link = create_checkout_link(token, args.plan, args.country, args.currency)
            print("[+] 支付链接:", link)
            results.append((s, link))
            if args.card:
                if args.taxfree:
                    print("[*] 美国免税模式（cs_live 纯协议）...")
                    confirm_resp = protocol_pay_cs_live(at, args.plan, args.card)
                    print("[+] 扣款结果:", json.dumps(confirm_resp, ensure_ascii=False)[:500])
                elif at:
                    # B 清理（2026-08-09）：旧 TIN 付卡路径 protocol_pay_with_card 已删除——
                    # 免税支付统一走 oaics_taxfree.py（us 模式，规则2）
                    raise ApiError(
                        "纯协议付卡已移至 oaics_taxfree.py（美国免税地址模式，规则2 禁 TIN）："
                        "python oaics_taxfree.py --session 账号.json --card \"卡|月/年|cvc\" --plan chatgptplusplan")
                else:
                    cc, exp, cvc = (x.strip() for x in args.card.split("|"))
                    pay_with_card(link, cc, exp, cvc, args.headless)
                    print("[+] 订阅状态:", check_subscription(token))
        except ApiError as e:
            print("[-] 失败:", e)
        except Exception as e:
            print("[-] 失败(未预期):", type(e).__name__, e)
        if i < len(sessions):
            time.sleep(5)  # 控制频率，降低风控风险

    if results and not args.card:
        with open("payment_links.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(link for _, link in results) + "\n")
        print("\n[+] 全部链接已写入 payment_links.txt")

if __name__ == "__main__":
    main()

# ============================================================
