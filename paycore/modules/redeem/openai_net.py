# -*- coding: utf-8 -*-
"""OpenAI 会话网络层：会话续期 + Sentinel 证明 + 带代理的 HTTP。

仅依赖标准库与同目录 sentinel_pow.py。代理出口国家需与建单国家一致：

    import openai_net as net
    net.use_proxy("http://user:pass@host:port")   # 或设置 REDEEM_PROXY
    acct = json.load(open("session.json"))
    acct = net.refresh_session(acct)
    headers, cookie = net.build_account_env(acct)
    headers = net.rotate_sentinel(headers, cookie)
    status, text = net.pure_post(url, headers, body, cookie)
"""
from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
import uuid

import sentinel_pow

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36")
CLIENT_VERSION = "prod-58d038eb4b2279a0c3bbab22bdb23e3e5bc9ac56"
BUILD_NUMBER = "10211443"

_PROXY = os.environ.get("REDEEM_PROXY", "")


def use_proxy(url: str) -> str:
    """设置后续请求使用的代理（为空则直连）。"""
    global _PROXY
    _PROXY = url or ""
    return _PROXY


def _open(req: urllib.request.Request, timeout: int = 30):
    handlers = {} if not _PROXY else {"http": _PROXY, "https": _PROXY}
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(handlers)).open(req, timeout=timeout)


def jwt_payload(tok: str) -> dict:
    p = tok.split(".")[1]
    p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))


def build_account_env(acct: dict) -> tuple:
    """session JSON → (headers, cookie)。

    cookie 只用完整版 ``__Secure-next-auth.session-token``（分片 .0/.1 形态无效）。
    """
    st = acct.get("sessionToken", "")
    at = acct.get("accessToken", "")
    if not st or not at:
        raise ValueError("session JSON 缺少 sessionToken/accessToken")
    cookie = f"__Secure-next-auth.session-token={st}"
    try:
        acct_id = jwt_payload(at).get("https://api.openai.com/auth", {}).get(
            "chatgpt_account_id", "")
    except Exception:
        acct_id = ""
    headers = {
        "authorization": f"Bearer {at}",
        "chatgpt-account-id": acct_id,
        "oai-device-id": str(uuid.uuid4()),
        "oai-session-id": str(uuid.uuid4()),
        "oai-language": "en-US",
        "oai-client-version": CLIENT_VERSION,
        "oai-client-build-number": BUILD_NUMBER,
        "x-oai-is-client-observation": "v1.r.m",
        "User-Agent": UA,
        "Referer": "https://chatgpt.com/",
    }
    return headers, cookie


def pure_post(url: str, headers: dict, body: bytes, cookie: str,
              *, timeout: int = 30) -> tuple:
    """POST JSON，自动剔除冲突头并附带会话 cookie。返回 (status, text)。"""
    h = {k: v for k, v in headers.items()
         if k.lower() not in ("content-length", "host", "connection",
                              "accept-encoding", "cookie")}
    h["Content-Type"] = "application/json"
    if cookie:
        h["Cookie"] = cookie
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    try:
        with _open(req, timeout) as resp:
            return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")


def _extract_setcookie_session(header_values) -> str:
    """从 Set-Cookie 列表重组滚动后的 session-token（含 .N 分块）。"""
    values: dict[str, str] = {}
    for line in header_values or []:
        pair = str(line or "").split(";", 1)[0]
        name, _, value = pair.partition("=")
        if name.strip() and value:
            values[name.strip()] = value.strip()
    for base in ("__Secure-next-auth.session-token", "next-auth.session-token",
                 "__Secure-authjs.session-token", "authjs.session-token"):
        direct = values.get(base, "")
        if direct.startswith("eyJ"):
            return direct
        prefix = base + "."
        chunks = {int(n[len(prefix):]): v for n, v in values.items()
                  if n.startswith(prefix) and n[len(prefix):].isdigit()}
        if chunks and set(chunks) == set(range(max(chunks) + 1)):
            combined = "".join(chunks[i] for i in range(max(chunks) + 1))
            if combined.startswith("eyJ"):
                return combined
    return ""


def refresh_session(acct: dict) -> dict:
    """会话续期（解冻形态，失败返回原 acct）。

    AT 过期后裸 GET 只滚 ST 不换 AT；必须带
    ``?refresh=true&reason=token_expired&method=GET&path=<失败路径>``。
    """
    st = acct.get("sessionToken", "")
    if not st:
        print("[refresh] 无 sessionToken，跳过")
        return acct
    old_at = acct.get("accessToken", "")
    headers = {
        "User-Agent": UA, "Accept": "application/json, text/plain, */*",
        "Cookie": f"__Secure-next-auth.session-token={st}",
        "Referer": "https://chatgpt.com/", "oai-language": "en-US",
        "oai-client-version": CLIENT_VERSION, "oai-client-build-number": BUILD_NUMBER,
        "x-oai-is-client-observation": "v1.r.m",
        "Cache-Control": "no-cache, no-store", "Pragma": "no-cache",
        "oai-device-id": str(uuid.uuid4()), "oai-session-id": str(uuid.uuid4()),
    }
    query = urllib.parse.urlencode({
        "refresh": "true", "reason": "token_expired",
        "method": "GET", "path": "/backend-api/payments/checkout",
    })
    req = urllib.request.Request("https://chatgpt.com/api/auth/session?" + query,
                                 headers=headers)
    try:
        with _open(req, timeout=30) as resp:
            body = resp.read().decode()
            data = json.loads(body)
            setcookie_st = _extract_setcookie_session(resp.headers.get_all("Set-Cookie"))
    except urllib.error.HTTPError as exc:
        print(f"[refresh] HTTP {exc.code}")
        return acct
    except Exception as exc:  # noqa: BLE001
        print(f"[refresh] {type(exc).__name__}: {str(exc)[:100]}")
        return acct
    user = data.get("user") or {}
    new_at = str(data.get("accessToken") or "")
    new_st = str(data.get("sessionToken") or "") or setcookie_st
    if user.get("email") and new_at.startswith("eyJ"):
        acct = dict(acct)
        acct["accessToken"] = new_at
        if new_st:
            acct["sessionToken"] = new_st
        print("[refresh] 200 " + ("换发新AT" if new_at != old_at else "AT未变")
              + ("（Set-Cookie 滚动 ST）" if setcookie_st else ""))
        return acct
    print(f"[refresh] 200 但无有效 AT/email（len={len(body)}）→ 保留原会话")
    return acct


def rotate_sentinel(hdrs: dict, cookie: str) -> dict:
    """纯协议取 ``openai-sentinel-token``：prepare → PoW → req → {"p","c"}。

    失败时返回原 headers（调用方可继续，建单可能 401/403）。
    """
    try:
        dev = hdrs.get("oai-device-id", str(uuid.uuid4()))
        prepare_headers = {k: v for k, v in hdrs.items()
                           if k.lower() in ("authorization", "oai-device-id",
                                            "chatgpt-account-id", "oai-session-id",
                                            "oai-language", "user-agent",
                                            "oai-client-version",
                                            "oai-client-build-number")}
        prepare_headers["Referer"] = "https://chatgpt.com/"
        status, text = pure_post(
            "https://chatgpt.com/backend-api/sentinel/chat-requirements/prepare",
            prepare_headers, b"{}", cookie)
        if status != 200:
            print(f"[sentinel] prepare {status} {text[:120]}")
            return hdrs
        difficulty = str((json.loads(text).get("proofofwork") or {}).get("difficulty", ""))
        if not difficulty:
            print("[sentinel] prepare 无 difficulty")
            return hdrs
        template = sentinel_pow.new_cfg_from_template(
            sentinel_pow.default_cfg(hdrs.get("User-Agent", UA), dev))
        p_new, attempt, _hash = sentinel_pow.build_p(template, difficulty, 300000)
        if not p_new:
            print("[sentinel] PoW 未解出")
            return hdrs
        status, text = pure_post(
            "https://chatgpt.com/backend-api/sentinel/req",
            {"User-Agent": hdrs.get("User-Agent", UA),
             "Referer": "https://chatgpt.com/backend-api/sentinel/frame.html?sv=20260810913b",
             "Content-Type": "text/plain;charset=UTF-8",
             "Origin": "https://chatgpt.com"},
            json.dumps({"p": p_new, "id": dev, "flow": "chatgpt_checkout"},
                       separators=(",", ":")).encode(), cookie)
        if status != 200:
            print(f"[sentinel] req {status} {text[:120]}")
            return hdrs
        token = (json.loads(text) or {}).get("token", "")
        if not token:
            print("[sentinel] req 无 token")
            return hdrs
        new_headers = dict(hdrs)
        new_headers["openai-sentinel-token"] = json.dumps(
            {"p": p_new, "c": token}, separators=(",", ":"))
        print(f"[sentinel] ok p_len={len(p_new)} attempt={attempt} c_len={len(token)}")
        return new_headers
    except Exception as exc:  # noqa: BLE001
        print(f"[sentinel] {type(exc).__name__}: {str(exc)[:100]}")
        return hdrs
