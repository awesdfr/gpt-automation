#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""help.openai.com 全自动登录（help 独立 OAuth）。

流程：
  1) 在同一个 curl_cffi Session 里用 register-engine 的邮箱 OTP + TOTP 协议登录
     拿到 auth.openai.com 的登录态（该 Session 同时会拿到 chatgpt.com session）。
  2) 同一 Session 走 help 的 OAuth：
       GET help.openai.com/auth/login?redirectTo=/auth/login-success?returnTo=/en?chat=true
       -> auth.openai.com/oauth/authorize?client_id=app_8qkmlnjFJgg65BQxr57E5RwE...
       -> 已登录则 302 help.openai.com/auth/callback?code=... -> /en?chat=true&loginSuccess=1
  3) 从落地页 HTML 的 RSC 数据里取 sessionId / sessionIdToken，连同 cookie jar 一起交给 ChatKit。

用法（自检）:
  /opt/outlook-register/.venv/bin/python /opt/support_refund/help_login.py [email] [--proxy auto|none|<url>]
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import re
import secrets
import sqlite3
import string
import sys
import time
import uuid
from urllib.parse import quote, urljoin

ROOT = "/opt/register-engine-main"
HELP_LOGIN_URL = ("https://help.openai.com/auth/login?redirectTo=%2Fauth%2Flogin-success"
                  "%3FreturnTo%3D%252Fen%253Fchat%253Dtrue")


def _dotenv_value(name: str) -> str:
    """读环境变量；没有则从同目录 .env 读取。"""
    val = os.environ.get(name, "").strip()
    if val:
        return val
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    try:
        for line in open(env_path, encoding="utf-8"):
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            if k.strip() == name:
                return v.strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


PROXY_PLACEHOLDER = "http://USER:PASSWORD@HOST:PORT"


def make_proxy(kind: str = "auto") -> str | None:
    """解析退款登录/对话用代理。

    显式传 URL 时直接用；传 none/空 表示直连；auto 时从 .env 读取：
      REFUND_PROXY_TEMPLATE=http://USER:PASSWORD_country-us_session-%s_lifetime-30m@HOST:PORT
        （含 %s 时替换为随机会话 ID，便于轮换住宅出口）
      REFUND_PROXY_URL=http://USER:PASSWORD@HOST:PORT   （固定出口）
    未配置时抛错并提示，不在源码里内置任何代理账号。
    """
    if kind in ("none", "", None):
        return None
    if kind and kind != "auto":
        return kind
    template = _dotenv_value("REFUND_PROXY_TEMPLATE")
    if template:
        if "%s" in template:
            sid = "".join(random.choices(string.ascii_letters + string.digits, k=8))
            return template % sid
        return template
    fixed = _dotenv_value("REFUND_PROXY_URL")
    if fixed:
        return fixed
    raise RuntimeError(
        "未配置住宅代理：请在 /opt/support_refund/.env 设置 "
        "REFUND_PROXY_TEMPLATE=http://USER:PASSWORD@HOST:PORT（可含 %s 随机会话）"
        " 或 REFUND_PROXY_URL=http://USER:PASSWORD@HOST:PORT；"
        "机房 IP 直连会被 Cloudflare 拦截，如确需直连请显式传 proxy='none'"
    )


def load_account(email: str) -> dict:
    """从 register-engine 的 sqlite 读账号，拼成 relogin 需要的 dict。"""
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    os.chdir(ROOT)
    os.environ.setdefault("EMAIL_SOURCE", "outlook")
    con = sqlite3.connect("file:%s/runtime/accounts.sqlite3?mode=ro" % ROOT, uri=True)
    con.row_factory = sqlite3.Row
    row = con.execute("select * from accounts where lower(email)=?", (email.strip().lower(),)).fetchone()
    con.close()
    if row is None:
        raise RuntimeError("account not found: %s" % email)
    row = dict(row)
    raw = json.loads(row.get("raw_json") or "{}")
    acct = dict(row)
    for k, v in raw.items():
        acct.setdefault(k, v)
    mb = acct.get("mailbox") if isinstance(acct.get("mailbox"), dict) else {}
    mb = dict(mb)
    mb["refresh_token"] = row.get("refresh_token") or ""
    mb["token"] = row.get("mailbox_token") or ""
    acct["mailbox"] = mb
    acct["mailbox_refresh_token"] = row.get("refresh_token") or ""
    return acct


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _auth_session_login(session, acct: dict, proxy: str | None, timeout: int, log=print) -> dict:
    """在传入的 session 上完成 auth.openai.com 的邮箱 OTP(+TOTP) 登录。
    逻辑照搬 sms_tool.accounts.account_recovery.relogin_chatgpt_email_account。"""
    from curl_cffi import requests as curl_requests  # noqa: F401
    from sms_tool.registration.account_creation import _auth_session_access_token, _fetch_auth_session
    from sms_tool.auth_flow import _json_or_raw
    from sms_tool.transport.auth_headers import auth_impersonate, openai_auth_headers, select_auth_fingerprint
    from sms_tool.codex.oauth import _mailbox_from_data
    from sms_tool.transport.http_client import request_with_retry
    from sms_tool.registration.orchestrator import _login_existing_account_with_email_otp
    from sms_tool.registration.sentinel_tokens import set_oai_did_cookie
    from sms_tool.accounts import account_recovery as ar
    from sms_tool.session.refresh import auth_session_email

    email = str(acct.get("email") or "").strip().lower()
    mailbox = _mailbox_from_data(acct)
    if mailbox is None:
        return {"ok": False, "error": "missing_mailbox"}
    select_auth_fingerprint(rotate=True)
    auth_base = "https://auth.openai.com"
    chat_base = "https://chatgpt.com"
    device_id = str(acct.get("device_id") or uuid.uuid4())
    logging_id = str(uuid.uuid4()).replace("-", "")
    set_oai_did_cookie(session, device_id)
    base_headers = openai_auth_headers(device_id, accept="application/json", include_trace=True)

    request_with_retry(session, "get", f"{chat_base}/", label="ChatGPT email relogin prime",
                       headers={**base_headers, "Accept": "text/html,application/xhtml+xml"},
                       impersonate=auth_impersonate())
    csrf_response = request_with_retry(session, "get", f"{chat_base}/api/auth/csrf",
                                       label="ChatGPT email relogin csrf",
                                       headers={**base_headers, "Accept": "application/json", "Referer": f"{chat_base}/"},
                                       impersonate=auth_impersonate())
    csrf_token = str(_json_or_raw(csrf_response).get("csrfToken") or "").strip()
    if not csrf_token:
        return {"ok": False, "error": "missing_csrf_token"}
    log("  [auth] csrf ok, start email OTP login ...")
    login = _login_existing_account_with_email_otp(
        session=session, username=email, mailbox=mailbox, did=device_id,
        session_logging_id=logging_id, auth_base=auth_base, chat_base=chat_base,
        base_headers=base_headers, csrf_token=csrf_token, proxy=proxy,
        totp_secret=str(acct.get("totp_secret") or ""),
        password="" if ar._passwordless_registration(acct) else ar._stored_registration_password(email),
        otp_timeout=max(60, int(timeout or 240)),
    )
    if not login.get("ok"):
        return {"ok": False, "error": "email_otp_login_failed:%s" % ar._redact_recovery_error(login.get("error") or "unknown")}
    log("  [auth] email OTP + TOTP login ok")
    auth_result = _fetch_auth_session(session, chat_base, base_headers)
    body = auth_result.get("body")
    auth_session = body if isinstance(body, dict) else {}
    access_token = str(_auth_session_access_token(auth_session) or "").strip()
    if not access_token:
        return {"ok": False, "error": "auth_session_missing_access_token"}
    got_email = auth_session_email(auth_session)
    if got_email and got_email != email:
        return {"ok": False, "error": "auth_session_email_mismatch:%s" % got_email}
    log("  [auth] chatgpt session ok (%s)" % (got_email or email))
    return {"ok": True, "access_token": access_token, "device_id": device_id}


def _help_oauth(session, proxy: str | None, log=print, did: str = "") -> dict:
    """同一 session 走 help OAuth，落地后解析 sessionId / sessionIdToken。"""
    headers = {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"),
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "upgrade-insecure-requests": "1",
    }
    r = session.get(HELP_LOGIN_URL, headers=headers, allow_redirects=False, timeout=60)
    log("  [help] /auth/login -> %s %s" % (r.status_code, (r.headers.get("location") or "")[:90]))
    if r.status_code != 302:
        return {"ok": False, "error": "help_login_step1_status_%s" % r.status_code, "body": r.text[:200]}
    loc = r.headers.get("location") or ""
    hops = 0
    last = r
    while loc and hops < 12:
        hops += 1
        nxt = urljoin(str(r.url), loc)
        r = session.get(nxt, headers={"Accept": headers["Accept"], "User-Agent": headers["User-Agent"]},
                        allow_redirects=False, timeout=60)
        log("  [help] hop%d %s %s -> %s" % (hops, r.status_code, nxt.split("?")[0][:80], (r.headers.get("location") or "").split("?")[0][:90]))
        last = r
        loc = r.headers.get("location") or ""
        if r.status_code == 200:
            break
    html = last.text or ""
    if "choose-an-account" in str(last.url):
        # auth.openai.com 已登录但有多个/一个会话需显式选择：表单 POST /choose-an-account
        # hidden intent=select + button name=session_id value=us_xxx
        m_sel = re.search(r'value="(us_[A-Za-z0-9]+)"[^>]*name="session_id"', html) or \
                re.search(r'name="session_id"[^>]*value="(us_[A-Za-z0-9]+)"', html)
        if not m_sel:
            open("/tmp/help_choose.html", "w", encoding="utf-8").write(html)
            return {"ok": False, "error": "choose_account_session_id_not_found", "url": str(last.url)}
        sel = m_sel.group(1)
        log("  [help] choose-an-account -> select session %s" % sel)
        # auth-cdn route chunk: 客户端提交 = POST /session/select  JSON {"session_id": "us_..."}
        # 浏览器还会带 authorize_continue 流程的 sentinel 头（裸 POST 会 500）。
        sel_headers = {"Accept": "application/json, text/plain, */*",
                       "User-Agent": headers["User-Agent"],
                       "Origin": "https://auth.openai.com",
                       "Referer": str(last.url),
                       "Content-Type": "application/json"}
        try:
            from sms_tool.auth_flow.sentinel_flow import _authorize_continue_sentinel
            from sms_tool.transport.auth_headers import openai_auth_headers
            _sd, _tok, _so = _authorize_continue_sentinel(session, did or str(uuid.uuid4()), proxy=proxy or "")
            log("  [help] sentinel minted len=%d/%d" % (len(_tok or ""), len(_so or "")))
            sel_headers = openai_auth_headers(did or "", referer=str(last.url), origin="https://auth.openai.com",
                                              sentinel_token=_tok, sentinel_so_token=_so,
                                              extra={"Content-Type": "application/json"})
            sel_headers.update({"Accept": "application/json, text/plain, */*", "User-Agent": headers["User-Agent"]})
        except Exception as exc:
            log("  [help] sentinel mint warning: %r" % (exc,))
        pr = session.post("https://auth.openai.com/api/accounts/session/select",
                          data=json.dumps({"session_id": sel}),
                          headers=sel_headers,
                          allow_redirects=False, timeout=60)
        body_txt = pr.text or ""
        log("  [help] POST /session/select -> %s loc=%s ct=%s body=%s" % (
            pr.status_code, (pr.headers.get("location") or "")[:120], pr.headers.get("content-type"), body_txt[:200].replace("\n", " ")))
        last = pr
        loc = pr.headers.get("location") or ""
        if not loc and pr.status_code == 200:
            try:
                jb = pr.json()
            except Exception:
                jb = None
            cand = None
            if isinstance(jb, dict):
                for k in ("redirect_url", "redirectTo", "url", "continue_url", "location"):
                    if isinstance(jb.get(k), str):
                        cand = jb[k]
                        break
            if cand:
                loc = cand
                log("  [help] /session/select json redirect -> %s" % cand[:120])
        hops = 0
        while loc and hops < 12:
            hops += 1
            nxt = urljoin(str(r.url), loc)
            r = session.get(nxt, headers={"Accept": headers["Accept"], "User-Agent": headers["User-Agent"]},
                            allow_redirects=False, timeout=60)
            log("  [help] hop%d %s %s -> %s" % (hops, r.status_code, nxt.split("?")[0][:80], (r.headers.get("location") or "").split("?")[0][:90]))
            last = r
            loc = r.headers.get("location") or ""
            if r.status_code == 200:
                break
        html = last.text or ""
    if "help.openai.com" not in str(last.url):
        return {"ok": False, "error": "help_oauth_not_landed:%s" % str(last.url)[:120]}
    t2 = html.replace('\\"', '"')
    m_sid = re.search(r'"sessionId","([^"]+)"', t2)
    m_tok = re.search(r'"sessionIdToken","([^"]+)"', t2)
    if not m_sid or not m_tok:
        return {"ok": False, "error": "help_session_fields_missing", "url": str(last.url)[:120]}
    cookies = []
    try:
        for c in session.cookies.jar:
            cookies.append({"name": c.name, "domain": c.domain, "path": c.path})
    except Exception:
        cookies = [{"name": k} for k in list((session.cookies or {}).keys())]
    return {"ok": True, "session_id": m_sid.group(1), "session_token": m_tok.group(1),
            "final_url": str(last.url)[:160], "html_len": len(html), "cookies": cookies}


def help_login(email: str, proxy: str = "auto", timeout: int = 240, log=print) -> dict:
    """全自动登录 help 站。返回 {ok, session(curl_cffi.Session), session_id, session_token, email}。"""
    from curl_cffi import requests as creq
    acct = load_account(email)
    last = {"ok": False, "error": "not_started"}
    for attempt in range(1, 4):
        px = make_proxy(proxy)
        session = creq.Session(impersonate="chrome")
        if px:
            session.proxies = {"http": px, "https": px}
        log("== attempt %d proxy=%s" % (attempt, (px or "direct")[:48]))
        try:
            res = _auth_session_login(session, acct, px, timeout, log=log)
        except Exception as exc:
            last = {"ok": False, "error": "transport:%s" % str(exc)[:160]}
            log("  [retry] auth transport error: %s" % last["error"])
            time.sleep(2)
            continue
        if not res.get("ok"):
            last = res
            if "poll_timeout" in str(res.get("error")) or "transport" in str(res.get("error")):
                log("  [retry] %s" % res.get("error"))
                continue
            return res
        try:
            hres = _help_oauth(session, px, log=log, did=str(res.get("device_id") or ""))
        except Exception as exc:
            last = {"ok": False, "error": "help_transport:%s" % str(exc)[:160]}
            log("  [retry] help transport error: %s" % last["error"])
            time.sleep(2)
            continue
        if not hres.get("ok"):
            return hres
        hres["session"] = session
        hres["email"] = email
        return hres
    return last


if __name__ == "__main__":
    args = [a for a in sys.argv[1:]]
    proxy_arg = "auto"
    if "--proxy" in args:
        i = args.index("--proxy")
        proxy_arg = args[i + 1]
        del args[i:i + 2]
    email = args[0] if args else "user@example.com"
    t0 = time.time()
    out = help_login(email, proxy=proxy_arg)
    print("RESULT ok=%s err=%s sid=%s token=%s url=%s cookies=%s (%.1fs)" % (
        out.get("ok"), out.get("error"), str(out.get("session_id"))[:40], str(out.get("session_token"))[:60],
        out.get("final_url"), out.get("cookies"), time.time() - t0))
    if out.get("ok"):
        open("/tmp/help_session.json", "w").write(json.dumps({
            "email": out["email"], "session_id": out["session_id"], "session_token": out["session_token"],
            "cookies": out["cookies"], "ts": time.time()}, ensure_ascii=False))
        os.chmod("/tmp/help_session.json", 0o600)
