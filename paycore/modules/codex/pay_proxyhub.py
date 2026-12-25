#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Codex credits 全自动支付(研究 VPS + PH 家宽出口)——已打通到发卡行
========================================================================
用法:
  python pay_proxyhub.py 账号.json "卡号|MMYY|cvc" [数量]

链路: 纯协议建单(entry_point=credit_purchase_modal -> cs_live_) 
     -> 本地转发代理(8899, proxyhub PH 家宽认证) 
     -> 真实 Chrome 打开结账页 -> 自动填卡/地址 -> Purchase
     -> Stripe payment_pages/confirm(200) -> OpenAI approve -> 扣款到发卡行

验证记录(2026-09-08):
  - go 账号: approve approved -> card_velocity_exceeded(到发卡行, 发卡行有扣款记录)
  - plus 账号: approve approved -> card_velocity_exceeded(同一链路)
  - entry_point=credit_purchase_modal 是关键: codex_credit_purchase_modal 路由 oaics_(confirm 400 死路)
  - proxyhub PH 家宽 IP 必须; headless Chrome 无法弹代理认证框 -> 本地 8899 转发(带认证)
"""
import json
import os
import sys
import time
import urllib.request
import urllib.error

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, "/opt/dpr/菲区充值")
sys.path.insert(0, "/opt/dpr")
os.environ.setdefault("DPR_FRONT", "")
import dpr_lib  # noqa: E402
import pure_pay  # noqa: E402
from pure_pay import build_account_env, _rotate_sentinel  # noqa: E402
from curl_cffi import requests as cr

UA = dpr_lib.UA
PROXY_LOCAL = os.environ.get("CODEX_LOCAL_PROXY", "http://127.0.0.1:8899")  # mini_proxyhub_proxy.py(本地家宽认证转发)
SHOT_DIR = os.environ.get("CODEX_BROWSER_SHOT_DIR", ".")


def main():
    acct_path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("CODEX_ACCOUNT_JSON", "account.json")
    # 卡资料只从命令行传入，不落盘、不写死默认值（2026-09-13 安全整改：
    # 此处原本硬编码了一张真实卡号，已清除；历史提交仍含该值，见提交说明）。
    card_raw = sys.argv[2] if len(sys.argv) > 2 else ""
    if not card_raw:
        sys.exit("用法: pay_proxyhub.py <账号.json> <卡号|月年|CVV> [quantity]")
    quantity = int(sys.argv[3]) if len(sys.argv) > 3 else 500
    CARD = {"number": card_raw.split("|")[0].replace(" ", ""),
            "exp": card_raw.split("|")[1], "cvc": card_raw.split("|")[2]}
    ACCT = json.load(open(acct_path, encoding="utf-8"))
    EMAIL = ACCT.get("user", {}).get("email", "")
    ACCT_ID = ACCT.get("account", {}).get("id", "")
    print(f"[*] 账号 {EMAIL} | {quantity} credits | 卡尾号 {CARD['number'][-4:]}", flush=True)

    # ---------- ① 纯协议建单(cs_live 形态) ----------
    hdrs, cookie = build_account_env(ACCT)
    hdrs = _rotate_sentinel(hdrs, cookie)
    body = {"checkout_ui_mode": "custom", "entry_point": "credit_purchase_modal",
            "credit_purchase_data": {"quantity": quantity, "unit": "credit", "account_id": ACCT_ID},
            "billing_details": {"country": "PH", "currency": "PHP"},
            "cancel_url": "https://chatgpt.com/settings/usage"}
    h = {k: v for k, v in hdrs.items()
         if k.lower() not in ("content-length", "host", "connection", "accept-encoding", "cookie")}
    h["Content-Type"] = "application/json"
    h["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
    h["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
    if cookie:
        h["Cookie"] = cookie
    req = urllib.request.Request("https://chatgpt.com/backend-api/payments/checkout",
                                 data=json.dumps(body).encode(), headers=h, method="POST")
    op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": PROXY_LOCAL, "https": PROXY_LOCAL}))
    with op.open(req, timeout=40) as r:
        j = json.loads(r.read())
    cs = j["checkout_session_id"]
    print(f"[1] cs: {cs}", flush=True)
    if cs.startswith("oaics_"):
        print("[!] 注意: 拿到了 oaics_ 形态(服务端路由), 该形态 confirm 被拒; 重试或检查账号", flush=True)

    # ---------- ② 预热 CF cookie(proxyhub) ----------
    s = cr.Session(impersonate="chrome", proxy=PROXY_LOCAL)
    s.headers.update({"User-Agent": UA})
    r0 = s.get("https://chatgpt.com/", timeout=90)
    cj = s.cookies.get_dict()
    cj["__Secure-next-auth.session-token"] = ACCT["sessionToken"]
    print(f"[2] 预热 {r0.status_code}", flush=True)

    # ---------- ③ 真实 Chrome 支付 ----------
    from playwright.sync_api import sync_playwright
    REQS, RESS = [], []
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            os.environ.get("CODEX_BROWSER_PROFILE", ".uiproxyhub"),
            executable_path="/opt/google/chrome/chrome",
            headless=True, proxy={"server": PROXY_LOCAL}, user_agent=UA,
            args=["--disable-blink-features=AutomationControlled", "--no-sandbox"])
        page = ctx.pages[0] if ctx.pages else ctx.new_page()

        def on_req(r):
            u = r.url
            if any(k in u for k in ("payment_pages", "approve", "confirm", "confirmation_tokens")):
                REQS.append((r.method, u, (r.post_data or "")[:3000]))
        def on_res(resp):
            u = resp.url
            if any(k in u for k in ("payment_pages", "approve", "confirm", "confirmation_tokens")):
                try:
                    if "json" in (resp.headers.get("content-type") or ""):
                        b = resp.text()
                        if b and len(b) < 30000:
                            RESS.append((resp.status, u, b))
                except Exception:
                    pass
        page.on("request", on_req)
        page.on("response", on_res)

        for name in ("__cf_bm", "__cflb", "_cfuvid", "oai-did", "__Secure-next-auth.callback-url"):
            if name in cj:
                ck = {"name": name, "value": cj[name], "path": "/", "secure": True}
                ck["domain"] = "chatgpt.com"
                page.context.add_cookies([ck])
        stv = cj["__Secure-next-auth.session-token"]
        page.context.add_cookies([
            {"name": "__Secure-next-auth.session-token", "value": stv,
             "domain": "chatgpt.com", "path": "/", "secure": True}])

        for attempt in range(3):
            try:
                page.goto("https://chatgpt.com/", timeout=150000, wait_until="domcontentloaded")
                break
            except Exception as e:
                print(f"[!] home {attempt}: {str(e)[:90]}", flush=True)
                page.wait_for_timeout(5000)
        page.wait_for_timeout(8000)
        for attempt in range(5):
            try:
                page.goto(f"https://chatgpt.com/checkout/openai_llc/{cs}", timeout=180000,
                          wait_until="domcontentloaded")
                break
            except Exception as e:
                print(f"[!] checkout {attempt}: {str(e)[:90]}", flush=True)
                page.wait_for_timeout(8000)
        for i in range(120):
            page.wait_for_timeout(3000)
            try:
                cur = page.url
                has_pay = page.evaluate("() => Array.from(document.querySelectorAll('button')).some(b => /Purchase|购买|Pay/i.test(b.innerText))")
                if has_pay and "/checkout/" in cur:
                    print(f"[*] pay ready ~{i*3}s", flush=True)
                    break
            except Exception:
                pass
        if "/checkout/" not in page.url:
            print("[!] 未进入 checkout:", page.url[:100], flush=True)
            return

        def pframe(kw):
            for f in page.frames:
                if kw in (f.url or ""):
                    return f
            return None

        pf = pframe("elements-inner-payment")
        for _ in range(50):
            if pf:
                break
            page.wait_for_timeout(3000)
            pf = pframe("elements-inner-payment")
        if not pf:
            print("[x] payment iframe 未出现", flush=True)
            return
        for attempt in range(4):
            try:
                pf.locator('input[name="number"]').click()
                pf.locator('input[name="number"]').fill(CARD["number"])
                time.sleep(0.8)
                pf.locator('input[name="expiry"]').click()
                pf.locator('input[name="expiry"]').fill(CARD["exp"])
                time.sleep(0.8)
                pf.locator('input[name="cvc"]').click()
                pf.locator('input[name="cvc"]').fill(CARD["cvc"])
            except Exception as e:
                print(f"[!] fill: {str(e)[:80]}", flush=True)
            time.sleep(1.5)
            try:
                vals = pf.evaluate("() => Array.from(document.querySelectorAll('input')).map(i => ({name: i.name||'', val: i.value||''})).filter(x => /number|expiry|cvc/.test(x.name))")
                nums = [v["val"] for v in vals]
                if nums and len(nums) == 3 and nums[0].replace(" ", "") == CARD["number"]:
                    print("[card] ok", flush=True)
                    break
            except Exception:
                pass
            page.wait_for_timeout(2000)
        af = pframe("elements-inner-address")
        if af:
            try:
                af.locator('select[name="country"]').select_option("PH")
                time.sleep(0.8)
            except Exception:
                pass
            for nm, val in (("name", "Card Holder"), ("addressLine1", "120 4th St"),
                            ("postalCode", "1000")):
                try:
                    af.locator(f'input[name="{nm}"]').fill(val)
                    time.sleep(0.3)
                except Exception:
                    pass
            time.sleep(1.5)
            extra = af.evaluate("() => Array.from(document.querySelectorAll('input')).map(i => i.name||'')")
            for nm in extra:
                if "locality" in nm or "city" in nm:
                    af.locator(f'input[name="{nm}"]').fill("Manila")
        page.screenshot(path=os.path.join(SHOT_DIR, "filled.png"))

        def click_purchase():
            return page.evaluate("""() => {
                const m = Array.from(document.querySelectorAll('button')).find(b => /Purchase|购买|Pay/i.test(b.innerText));
                if (!m) return false;
                m.click(); return true;
            }""")
        print("[2] Purchase:", click_purchase(), flush=True)
        for r2 in range(5):
            page.wait_for_timeout(6000)
            has_ok = any(st == 200 and ("approve" in u) for st, u, b in RESS)
            if has_ok:
                break
            if r2 < 3:
                print(f"[retry {r2}]", flush=True)
                click_purchase()
        for i in range(10):
            page.wait_for_timeout(3000)
        page.screenshot(path=os.path.join(SHOT_DIR, "result.png"))
        print("--- 关键响应 ---", flush=True)
        for s2, u, b in RESS:
            if "approve" in u or u.endswith("/confirm") or "payment_pages" in u:
                short = b[:600].replace("\n", " ")
                if "approve" in u:
                    print(f"[approve {s2}]", short[:200], flush=True)
        # 找最终 PI 状态
        for s2, u, b in RESS:
            if "payment_pages" in u:
                try:
                    jj = json.loads(b)
                    pi = jj.get("payment_intent") or {}
                    lpe = pi.get("last_payment_error") or {}
                    if lpe:
                        print(f"[PI] {pi.get('status')} err={lpe.get('code')} "
                              f"decl={lpe.get('decline_code')}", flush=True)
                        print("     ", (lpe.get("message") or "")[:160], flush=True)
                except Exception:
                    pass
        print("[done]", flush=True)


if __name__ == "__main__":
    main()
