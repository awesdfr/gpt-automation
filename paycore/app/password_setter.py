# -*- coding: utf-8 -*-
"""给 ChatGPT 账号设置/修改密码（协议 + 浏览器混合，OTP 走邮箱池）。

为什么要这个模块
----------------
`tools/browser_reauth_setpwd.py` 是早期的一次性脚本：写死了网关地址、写死了
ReMail 取码地址、用写死的屏幕坐标点「Password → Add」。注册链路换过出口、换过
邮箱供应商之后就完全跑不动了。

本模块把同一套流程做成可被主程序（控制台 / 队列）调用的形态：

    POST /api/accounts/{id}/password   {"password": "..."}
    或命令行：  python -m app.password_setter --account-id 142 --password 'xxx'

流程（与 OpenAI 现网一致，2026-11 实测到 OTP 环节）
--------------------------------------------------
1. 用账号库里的 session 组装 Cookie，打开 https://chatgpt.com/settings/security
2. 点 Password 行的 Add  → 触发 reauth：
   POST /api/auth/signin/openai?reauth=password
   → GET  auth.openai.com/oauth/authorize
   → POST /api/accounts/passwordless/send-otp
   → 落到 auth.openai.com/email-verification
3. 从邮箱池取验证码（Outlook: refresh_token + IMAP XOAUTH2；可回落到 ReMail）
4. 提交验证码 → OpenAI 直接把人送到 /reset-password 或 /new-password
5. 在那个页面填两次新密码并提交（**不要**导航回设置页，一次性的页面）
6. 回到设置页校验：Password 行应变成「Change / Reset」而不是「Add」

输出：最后一行固定是 JSON，便于上层解析。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import traceback

DATA_DIR = "/opt/paycore/data"
DB_PATH = f"{DATA_DIR}/paycore.db"
TURB_DB = "/opt/turb-register/turb.sqlite3"

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")

PW_SEL = ['input[type="password"]']
CODE_SEL = ["input#code", 'input[name="code"]', 'input[autocomplete="one-time-code"]',
            'input[inputmode="numeric"]', 'input[maxlength="6"]']
EMAIL_SEL = ["input#email-input", 'input[type="email"]', 'input[name="email"]',
             "input#mobile-auth-email"]


def log(*a) -> None:
    print(*a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- 数据

def load_account(account_id: int | None, email: str | None) -> dict:
    """返回 {id, email, cookies, session}。session 解密失败也继续（靠 OTP 重登）。"""
    sys.path.insert(0, "/opt/paycore")
    from app.security import Cipher  # noqa: PLC0415

    con = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    if account_id:
        row = con.execute("select * from accounts where id=?", (int(account_id),)).fetchone()
    else:
        row = con.execute("select * from accounts where lower(email)=?",
                          ((email or "").lower(),)).fetchone()
    if not row:
        raise RuntimeError("账号库里没有这个账号")

    session: dict = {}
    try:
        cipher = Cipher(__import__("pathlib").Path(DATA_DIR))
        raw = cipher.open(row["session_enc"] or "") or "{}"
        session = json.loads(raw) if isinstance(raw, str) else dict(raw)
    except Exception as exc:  # noqa: BLE001
        log("[warn] session 解密失败:", type(exc).__name__)
    return {"id": row["id"], "email": row["email"], "session": session}


def build_cookies(session: dict) -> list[dict]:
    """把 session 组装成 playwright cookie 列表。"""
    cookies: list[dict] = []
    st = session.get("sessionToken") or ""
    if st:
        chunk = 3933
        if len(st) > chunk:
            for i in range(0, len(st), chunk):
                cookies.append({"name": f"__Secure-next-auth.session-token.{i // chunk}",
                                "value": st[i:i + chunk]})
        else:
            cookies.append({"name": "__Secure-next-auth.session-token", "value": st})
    for extra in (session.get("cookies") or []):
        if isinstance(extra, dict) and extra.get("name"):
            cookies.append(extra)
    for ck in cookies:
        ck.setdefault("domain", ".chatgpt.com")
        ck.setdefault("path", "/")
        ck.setdefault("secure", True)
        ck.setdefault("httpOnly", True)
        ck.setdefault("sameSite", "Lax")
    return cookies


# --------------------------------------------------------------------------- 取码

def imap_otp(email: str, after_ts: float, max_wait: int = 180, poll: int = 6) -> str:
    """Outlook 邮箱池取最新登录验证码（refresh_token → IMAP XOAUTH2）。"""
    import imaplib
    import urllib.parse
    import urllib.request
    from email.utils import parsedate_to_datetime

    con = sqlite3.connect(f"file:{TURB_DB}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    row = con.execute("select payload from email_pool where lower(email)=?",
                      (email.lower(),)).fetchone()
    if not row:
        raise RuntimeError("邮箱池里没有这个邮箱，取不到验证码")
    p = json.loads(row["payload"])
    body = urllib.parse.urlencode({
        "client_id": p["client_id"], "grant_type": "refresh_token",
        "refresh_token": p["refresh_token"],
        "scope": "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
    }).encode()
    req = urllib.request.Request(
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/token", data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        access = json.loads(resp.read().decode())["access_token"]
    auth = f"user={email}\x01auth=Bearer {access}\x01\x01".encode()

    end = time.time() + max_wait
    while time.time() < end:
        try:
            m = imaplib.IMAP4_SSL("outlook.office365.com", 993, timeout=25)
            m.authenticate("XOAUTH2", lambda _: auth)
            m.select("INBOX")
            typ, data = m.search(None, "ALL")
            for i in reversed(data[0].split()[-4:]):
                typ, msg = m.fetch(i, "(RFC822)")
                raw = msg[0][1].decode("utf-8", "replace")
                low = raw.lower()
                if not any(k in low for k in ("login code", "verification code")) \
                        and "ログインコード" not in raw:
                    continue
                try:
                    ts = parsedate_to_datetime(
                        re.search(r"Date:\s*(.*?)\r?\n", raw).group(1).strip()).timestamp()
                except Exception:
                    ts = 0
                if ts and ts < after_ts - 90:
                    continue
                nums = [c for c in re.findall(r"\b(\d{6})\b",
                                              re.sub(r"(?s)<[^>]+>", " ", raw))
                        if c != "120001"]
                if nums:
                    m.logout()
                    return nums[-1]
            m.logout()
        except Exception as exc:  # noqa: BLE001
            log("[imap]", type(exc).__name__, str(exc)[:80])
        time.sleep(poll)
    raise RuntimeError("取码超时")


# --------------------------------------------------------------------------- 浏览器

def wait_visible(page, sels, per=10000):
    for s in sels:
        try:
            page.locator(s).first.wait_for(state="visible", timeout=per)
            return s
        except Exception:
            continue
    return None


def click_any(page, labels, timeout=5000) -> str:
    for lbl in labels:
        try:
            page.locator(f'button:has-text("{lbl}")').first.click(timeout=timeout)
            return lbl
        except Exception:
            continue
    return ""


def ensure_login(page, email: str, screenshot_dir: str) -> dict:
    """session 失效时用邮箱 OTP 重新登录。返回 {"ok":bool, "url":..., "error":...}。"""
    log("[login] 开始 OTP 登录", email)
    started = time.time()
    page.goto("https://auth.openai.com/log-in", wait_until="domcontentloaded")
    time.sleep(4)
    sel = wait_visible(page, EMAIL_SEL, 12000)
    if not sel:
        for btn in ('button:has-text("Log in")', 'a:has-text("Log in")'):
            try:
                page.locator(btn).first.click(timeout=5000)
                break
            except Exception:
                continue
        time.sleep(5)
        sel = wait_visible(page, EMAIL_SEL, 15000)
    if not sel:
        return {"ok": False, "error": f"登录页没有邮箱框（{page.url[:90]}）"}

    loc = page.locator(sel).first
    loc.click()
    loc.type(email, delay=35)
    # 注意：绝不能按文本点 "Continue" —— 登录页有 "Continue with Google/Apple/phone"，
    # 文本匹配会点到 Google 登录去。只点表单 submit，退化为回车。
    try:
        page.locator('button[type="submit"]').first.click(timeout=4000)
    except Exception:
        page.keyboard.press("Enter")
    time.sleep(6)

    code_sel = wait_visible(page, CODE_SEL, 20000)
    if not code_sel:
        return {"ok": False, "error": f"没到验证码页（{page.url[:90]}）"}
    try:
        otp = imap_otp(email, started)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"取码失败: {exc}"}

    c = page.locator(code_sel).first
    c.click()
    c.type(otp, delay=50)
    try:
        page.locator('button[type="submit"]').first.click(timeout=4000)
    except Exception:
        page.keyboard.press("Enter")
    for _ in range(20):
        time.sleep(2)
        if "chatgpt.com" in page.url and "auth.openai.com" not in page.url:
            return {"ok": True, "url": page.url}
    body = ""
    try:
        body = page.inner_text("body")[:200].replace("\n", " | ")
    except Exception:
        pass
    page.screenshot(path=f"{screenshot_dir}/pwd_login_fail.png")
    return {"ok": False, "error": f"登录未通过: {body}", "url": page.url[:120]}


def set_password(account_id: int | None, email: str | None, new_password: str,
                 proxy: str | None = None, headless: bool = False,
                 screenshot_dir: str = "/tmp") -> dict:
    """主流程。返回结构化结果（最后一行 JSON 由 main 打印）。"""
    from patchright.sync_api import sync_playwright  # noqa: PLC0415

    acc = load_account(account_id, email)
    email = acc["email"]
    hits: list[dict] = []
    result: dict = {"ok": False, "email": email, "account_id": acc["id"],
                    "steps": [], "api_hits": hits}

    def step(name: str, **kw) -> None:
        result["steps"].append({"step": name, **kw})
        log(f"[step] {name}", kw or "")

    with sync_playwright() as p:
        launch_kw = {"headless": headless,
                     "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
        if proxy:
            launch_kw["proxy"] = {"server": proxy}
        browser = p.chromium.launch(**launch_kw)
        ctx = browser.new_context(locale="en-US", user_agent=UA,
                                  viewport={"width": 1440, "height": 900},
                                  timezone_id="Asia/Tokyo")
        cks = build_cookies(acc["session"])
        if cks:
            try:
                ctx.add_cookies(cks)
                step("cookies", count=len(cks))
            except Exception as exc:  # noqa: BLE001
                step("cookies_failed", error=str(exc)[:120])

        page = ctx.new_page()
        page.set_default_timeout(25000)

        def _interesting(u: str) -> bool:
            return any(k in u for k in ("password", "otp", "reauthent", "about-you",
                                        "signin", "authorize", "send-otp", "reset"))

        def _on_request(req) -> None:
            """抓包：把关键请求的方法/URL/body 记下来（body 里的验证码/新密码做脱敏）。"""
            if not _interesting(req.url):
                return
            body = ""
            try:
                body = req.post_data or ""
            except Exception:
                body = ""
            if body:
                body = re.sub(r'("?(?:password|code|otp)"?\s*[:=]\s*")([^"]{2,})(")',
                              lambda m: m.group(1) + "***" + m.group(3), body)
                body = re.sub(r"(password|code|otp)=([^&\s]{2,})",
                              lambda m: f"{m.group(1)}=***", body)
            hits.append({"m": req.method, "u": req.url[:200], "body": body[:600]})

        page.on("request", _on_request)
        def _on_response(resp) -> None:
            if not _interesting(resp.url):
                return
            # 把状态码回填到同 URL 的请求记录上，便于还原「请求 → 响应」
            for item in reversed(hits[-8:]):
                if item.get("u", "").startswith(resp.url[:120]) and "s" not in item:
                    item["s"] = resp.status
                    return
            hits.append({"m": resp.request.method, "u": resp.url[:200], "s": resp.status})

        page.on("request", _on_request)
        page.on("response", _on_response)

        try:
            step("open_settings")
            page.goto("https://chatgpt.com/settings/security", wait_until="domcontentloaded")
            time.sleep(4)
            body = page.inner_text("body")
            if "log in" in body.lower() and "manage the password" not in body.lower():
                step("session_invalid")
                lg = ensure_login(page, email, screenshot_dir)
                step("relogin", **{k: (v if k != "error" else str(v)[:160])
                                   for k, v in lg.items()})
                if not lg.get("ok"):
                    result["error"] = lg.get("error") or "重新登录失败"
                    return result
                page.goto("https://chatgpt.com/settings/security",
                          wait_until="domcontentloaded")
                time.sleep(4)
                body = page.inner_text("body")

            # 点 Password 行右侧的 Add / Change
            clicked = click_any(page, ["Add password", "Set password", "Change password",
                                       "Add", "Change"])
            if not clicked:
                # 坐标兜底：与历史脚本一致的位置
                page.mouse.click(1190, 460)
                clicked = "coordinate(1190,460)"
            step("click_password_entry", by=clicked)

            reached = False
            for _ in range(20):
                time.sleep(1.5)
                if "email-verification" in page.url:
                    reached = True
                    break
            step("reauth_redirect", url=page.url[:120], reached=reached)
            if not reached:
                result["error"] = f"没进入验证页（当前 {page.url[:100]}），re-auth 未触发"
                page.screenshot(path=f"{screenshot_dir}/pwd_no_reauth.png", full_page=True)
                return result

            code_sel = wait_visible(page, CODE_SEL, 20000)
            if not code_sel:
                result["error"] = "验证码页没有输入框"
                return result
            otp = imap_otp(email, time.time() - 5)
            step("otp", code=otp)

            loc = page.locator(code_sel).first
            loc.click()
            loc.type(otp, delay=50)
            click_any(page, ["Continue", "Verify", "Submit", "Next"])

            on_pwd = False
            for _ in range(20):
                time.sleep(1.5)
                if any(k in page.url for k in ("reset-password", "new-password", "about-you")):
                    on_pwd = True
                    break
            step("after_otp", url=page.url[:120], on_password_page=on_pwd)
            if not on_pwd:
                page.screenshot(path=f"{screenshot_dir}/pwd_after_otp.png", full_page=True)
                result["error"] = "OTP 通过后没到设密码页（可能账号已停用或流程变更）"
                return result

            n = page.locator("input[type=password]").count()
            step("password_form", inputs=n)
            if n < 1:
                result["error"] = "设密码页没有密码输入框"
                return result
            inputs = page.locator("input[type=password]")
            for i in range(n):
                inputs.nth(i).fill(new_password)
            click_any(page, ["Continue", "Save", "Submit", "Update password",
                             "Set password", "Next"])
            time.sleep(6)
            step("submitted", url=page.url[:120])

            # 校验：回设置页看 Password 行是否已不是 Add
            try:
                page.goto("https://chatgpt.com/settings/security",
                          wait_until="domcontentloaded")
                time.sleep(5)
                body = page.inner_text("body")
                done = ("manage the password" in body.lower()
                        and "add password" not in body.lower())
                result["ok"] = bool(done)
                result["verified"] = done
                if not done:
                    result["error"] = "提交后校验未通过（设置页仍显示可添加密码）"
            except Exception as exc:  # noqa: BLE001
                result["error"] = f"校验阶段异常: {exc}"
            page.screenshot(path=f"{screenshot_dir}/pwd_done.png", full_page=True)
            return result
        finally:
            try:
                browser.close()
            except Exception:
                pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", type=int, default=0)
    ap.add_argument("--email", default="")
    ap.add_argument("--password", required=True)
    ap.add_argument("--proxy", default=os.environ.get("ZH_PROXY", ""))
    ap.add_argument("--headless", type=int, default=0)
    ap.add_argument("--screenshot-dir", default="/tmp")
    args = ap.parse_args()

    try:
        res = set_password(args.account_id or None, args.email or None, args.password,
                           proxy=args.proxy or None, headless=bool(args.headless),
                           screenshot_dir=args.screenshot_dir)
    except Exception as exc:  # noqa: BLE001
        res = {"ok": False, "error": f"{type(exc).__name__}: {exc}",
               "trace": traceback.format_exc()[-600:]}
    print(json.dumps(res, ensure_ascii=False))
    # 抓包落盘：下次有成功样本时，直接对着它补全接口
    try:
        cap = f"{args.screenshot_dir}/pwd_capture_{int(time.time())}.json"
        with open(cap, "w", encoding="utf-8") as fh:
            json.dump(res.get("api_hits") or [], fh, ensure_ascii=False, indent=1)
        log("[capture] 请求记录已写", cap)
    except Exception:
        pass
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
