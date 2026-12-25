#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯协议支付（零浏览器、零捕获、零密钥文件）——2026-08-25 全链击穿版。

只需: 账号 session JSON（sessionToken + accessToken）+ 卡号。
每次支付自动:
  prepare(空body) → 纯算法 p(PoW) → req({p,id,flow}) → E → 组装 {p, c=E}
  → 建单(PH/PHP) → init → tax(免税) → confirm → approve → poll
headers 全合成: AT 读 session、account_id 解 JWT、device/session id 随机、
  attestation 不需要(实测)、cookie 仅 next-auth 三件套(从 sessionToken 构造)。

用法:
  DPR_FRONT='' python pure_pay.py --card '卡号|MM/YY|cvc' \
    --session 账号.json --billing ph --poll 60
"""
import argparse
import base64
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
os.environ.setdefault("DPR_FRONT", "")  # 纯协议：Stripe 侧永远直连
import dpr_lib  # noqa: E402
import sentinel_pow  # noqa: E402
from payment_runtime import open_request, record_proxy_event  # noqa: E402
from proxy_prefetch import (  # noqa: E402
    extract_named_pool,
    failover_proxy,
    fresh_proxy,
    parse_b2proxy_extract,
    proxy_availability_snapshot,
    proxy_network_fingerprint,
    report_proxy_failure as record_pool_failure,
    replacement_proxy,
    take_ready,
    warmup_prefetch,
)

PROXY = os.environ.get("DPR_PH_PROXY", "")
SENTINEL_PATH = os.environ.get("DPR_SENTINEL", os.path.join(HERE, "sentinel_headers.json"))
_PROXY_TLS = threading.local()
_SENTINEL_TLS = threading.local()


def bind_proxy(proxy: str) -> str:
    """Bind the ChatGPT/Stripe egress proxy to this thread.

    Concurrent worker slots each rotate a fresh PH IP; the bound value is
    used by refresh/sentinel/checkout so two payments never share one IP.
    """
    value = proxy or ""
    _PROXY_TLS.proxy = value
    return value


def _active_proxy() -> str:
    bound = getattr(_PROXY_TLS, "proxy", None)
    if bound:
        return bound
    return PROXY


def _active_pool() -> str:
    value = str(os.environ.get("DPR_PREFETCH_POOL") or "").strip().lower()
    provider = value
    for suffix in ("-eg", "-cl"):  # 区域池（<provider>-<region>）
        if provider.endswith(suffix):
            provider = provider[: -len(suffix)]
            break
    # proxyapi 必须在列：控制台侧 _fresh_pay_proxy 取的就是它的号，
    # 漏掉会让池标签退化成 "unknown"，换出口/健康上报全部失去归因。
    return value if provider in {"proxyhub", "1024", "b2proxy", "novproxy", "proxyapi"} else ""


def _billing_region() -> str:
    """Egress region of this payment attempt (task-snapshotted by the Worker)."""
    region = str(os.environ.get("DPR_BILLING_REGION") or "ph").strip().lower()
    return region if region in {"ph", "eg", "cl"} else "ph"


def _record_proxy_binding(url: str, pool: str, source: str) -> None:
    record_proxy_event(
        "failover" if source == "cross_pool" else "bind",
        pool,
        outcome="selected",
        network_id=proxy_network_fingerprint(url),
        source=source,
    )


def report_active_proxy_failure(reason: str) -> dict:
    """Quarantine the bound route and expose a sanitized timing event."""
    pool = _active_pool()
    proxy = _active_proxy()
    result = record_pool_failure(pool, proxy, reason)
    record_proxy_event(
        "failure",
        pool,
        outcome="breaker_open" if result.get("open") else "rejected",
        network_id=proxy_network_fingerprint(proxy),
        reason=str(result.get("reason") or reason),
        source="runtime",
    )
    return result


def last_sentinel_diagnostics() -> dict:
    value = getattr(_SENTINEL_TLS, "diagnostics", None)
    return dict(value) if isinstance(value, dict) else {}


def _sentinel_http_outcome(status: int, body: str) -> str:
    """Classify an authoritative Sentinel authentication failure.

    The response body is inspected only long enough to derive a closed-set
    outcome.  It is never copied into diagnostics, where upstream responses
    could otherwise leak credentials or payment references.
    """
    if int(status) != 401:
        return "http_error"
    text = str(body or "")
    code = ""
    message = ""
    try:
        payload = json.loads(text)
        error = payload.get("error") if isinstance(payload, dict) else None
        if isinstance(error, dict):
            code = str(error.get("code") or "").strip().lower()
            message = str(error.get("message") or "").strip().lower()
    except (TypeError, ValueError):
        pass
    lowered = text.lower()
    if (
        code == "token_expired"
        or "provided authentication token is expired" in message
        or "provided authentication token is expired" in lowered
        or '"code":"token_expired"' in lowered.replace(" ", "")
    ):
        return "token_expired"
    if (
        code in {"token_invalidated", "token_revoked", "invalid_token"}
        or "invalidated oauth token" in message
        or "authentication token has been revoked" in message
    ):
        return "token_invalid"
    return "http_error"

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")
CLIENT_VERSION = "prod-58d038eb4b2279a0c3bbab22bdb23e3e5bc9ac56"
BUILD_NUMBER = "10211443"


def _proxy_from_adspower(env: str = "") -> str:
    """从 AdsPower Local API 读环境代理（研究出口）。环境 ID 经 DPR_ADSPOWER_ENV 注入。"""
    env = env or os.environ.get("DPR_ADSPOWER_ENV", "")
    if not env:
        return ""
    try:
        import adspower_api
        raw = adspower_api.list_profiles(adspower_api.load_adspower_runtime()) or {}
        for u in (raw.get("data") or {}).get("list") or []:
            if u.get("user_id") == env or u.get("name") == env:
                p = u.get("user_proxy_config") or {}
                if p.get("proxy_host") and p.get("proxy_port"):
                    auth = f"{p['proxy_user']}:{p.get('proxy_password', '')}@" if p.get("proxy_user") else ""
                    return f"http://{auth}{p['proxy_host']}:{p['proxy_port']}"
    except Exception:
        pass
    return ""


def _default_proxy() -> str:
    p = _proxy_from_adspower()
    if p:
        return p
    try:
        cfg = json.load(open(os.path.join(os.path.dirname(HERE), "config", "config.json"),
                             encoding="utf-8"))
        pp = cfg.get("proxy_pool", {})
        sess = pp.get("session", "long01")
        stime = pp.get("sessTime", 30)
        user = (pp.get("username_template", "").replace("{session}", sess)
                .replace("sessTime-5", f"sessTime-{stime}"))
        return f"{pp.get('type', 'http')}://{user}:{pp['password']}@{pp['host']}:{pp['port']}"
    except Exception:
        return "http://127.0.0.1:7895"


if not PROXY:
    PROXY = _default_proxy()


def _bind_payment_proxy(url: str) -> str:
    global PROXY
    PROXY = url
    bind_proxy(url)
    dpr_lib.FRONT = url
    return url


def rotate_proxy(*, advance_cursor: bool = True, exclude_pool: str = "") -> str:
    # PROXY_LOCK：注册即支付场景下，出口必须与**注册时完全同一个 IP**，
    # 否则建单会被 OpenAI 判 billing country must match request country。
    # 调用方通过 DPR_PAY_PROXY_LOCK 固定出口，这里直接返回它，不参与轮换。
    _lock = str(os.environ.get("DPR_PAY_PROXY_LOCK") or "").strip()
    if _lock:
        bind_proxy(_lock)
        return _lock
    """Bind a PH proxy for this payment attempt.

    First attempt consumes the durable configured PH-pool schedule (or a Worker
    prefetch). Radar retries ask for a replacement IP without skipping the
    next customer's pool. An authoritative pre-charge region mismatch can set
    ``exclude_pool`` to force one failover to a different configured pool.
    """
    if advance_cursor:
        preferred = str(os.environ.pop("DPR_PREFETCH_PROXY", "") or "").strip()
        if preferred:
            pool = _active_pool()
            print("[proxy] using supplied prefetch pool=%s net=%s" % (
                pool or "unknown", proxy_network_fingerprint(preferred),
            ))
            bound = _bind_payment_proxy(preferred)
            _record_proxy_binding(bound, pool, "prefetched")
            return bound
        url, pool = take_ready(region=_billing_region())
        if pool:
            os.environ["DPR_PREFETCH_POOL"] = pool
        if url:
            bound = _bind_payment_proxy(url)
            _record_proxy_binding(bound, pool, "scheduled")
            return bound
        print("[warn] 生成新 %s 代理失败" % _billing_region().upper())
        # Fail closed: the process default may be an unverified proxyhub template
        # and would bypass the shared breaker/quarantine state.
        return ""
    pool = ""
    if exclude_pool:
        url, pool = failover_proxy(exclude_pool)
    else:
        url = replacement_proxy(region=_billing_region())
    if url:
        if pool:
            os.environ["DPR_PREFETCH_POOL"] = pool
        selected_pool = pool or _active_pool()
        bound = _bind_payment_proxy(url)
        _record_proxy_binding(bound, selected_pool, "cross_pool" if exclude_pool else "replacement")
        return bound
    if exclude_pool:
        # A country mismatch authorizes only a cross-pool retry. Reusing the
        # rejected pool (or the process fallback) would defeat that boundary.
        return ""
    # Last resort: consume a round-robin slot rather than reuse the declined IP.
    url, _pool = take_ready(region=_billing_region())
    if url:
        if _pool:
            os.environ["DPR_PREFETCH_POOL"] = _pool
        bound = _bind_payment_proxy(url)
        _record_proxy_binding(bound, _pool, "fallback")
        return bound
    return ""


# ---------- 账号环境（全合成，零捕获） ----------

def jwt_payload(tok: str) -> dict:
    p = tok.split(".")[1]
    p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))


def build_account_env(acct: dict) -> tuple:
    """session JSON → (headers, cookie)。AT 必需。
    ⚠️ 2026-08-26 修正：pure 协议下 cookie 必须【仅完整版】__Secure-next-auth.session-token
    （分片 .0/.1 + 完整版 = next-auth 返回空会话 241B——三件套是错误的 cookie 形态）。

    2026-10-15：官网 `/api/auth/session` 改成更宽的结构（多出 WARNING_BANNER /
    statsigContext / marketingEligibility / authProvider），核心两个 token 仍在顶层，
    因此天然兼容。但键名在各来源间并不统一——注册链 turb 库里存的是下划线的
    `session_token` / `access_token`，控制台导出与官网抓包用的是驼峰。这里两种都接受，
    避免"格式没错却报缺少 session"。
    """
    st = acct.get("sessionToken") or acct.get("session_token") or ""
    at = acct.get("accessToken") or acct.get("access_token") or ""
    if not st or not at:
        raise ValueError("session JSON 缺少 sessionToken/accessToken")
    cookie = f"__Secure-next-auth.session-token={st}"
    try:
        acct_id = jwt_payload(at).get("https://api.openai.com/auth", {}).get(
            "chatgpt_account_id", "")
    except Exception:
        acct_id = ""
    dev = str(uuid.uuid4())
    headers = {
        "authorization": f"Bearer {at}",
        "chatgpt-account-id": acct_id,
        "oai-device-id": dev,
        "oai-session-id": str(uuid.uuid4()),
        "oai-language": "en-US",
        "oai-client-version": CLIENT_VERSION,
        "oai-client-build-number": BUILD_NUMBER,
        "x-oai-is-client-observation": "v1.r.m",
        "User-Agent": UA,
        "Referer": "https://chatgpt.com/",
    }
    return headers, cookie


# ---------- sentinel 纯协议链 ----------

def pure_post(url: str, headers: dict, body: bytes, cookie: str, *, timeout: int = 30) -> tuple:
    """2026-09-07 提速：默认超时 60→30s（PH 代理正常 <5s；失败路径不再拖满分钟）。"""
    h = {k: v for k, v in headers.items()
         if k.lower() not in ("content-length", "host", "connection", "accept-encoding", "cookie")}
    h["Content-Type"] = "application/json"
    if cookie:
        h["Cookie"] = cookie
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    proxy = _active_proxy()
    try:
        with open_request(req, proxy, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _extract_setcookie_session(header_values) -> str:
    """从响应 Set-Cookie 列表重组滚动后的 ST（含 .N 分块）。
    Auth.js 滚动 ST 时 body 通常不含 sessionToken，只下发 Set-Cookie。
    返回完整 ST；无则空串。"""
    values: dict[str, str] = {}
    for line in header_values or []:
        text = str(line or "")
        pair = text.split(";", 1)[0]
        name, _, value = pair.partition("=")
        name = name.strip()
        if name and value:
            values[name] = value.strip()
    for base in ("__Secure-next-auth.session-token",
                 "next-auth.session-token",
                 "__Secure-authjs.session-token",
                 "authjs.session-token"):
        direct = values.get(base, "")
        if direct.startswith("eyJ"):
            return direct
        chunks: dict[int, str] = {}
        prefix = base + "."
        for name, value in values.items():
            if name.startswith(prefix) and name[len(prefix):].isdigit():
                chunks[int(name[len(prefix):])] = value
        if not chunks:
            continue
        highest = max(chunks)
        if set(chunks) == set(range(highest + 1)):
            combined = "".join(chunks[i] for i in range(highest + 1))
            if combined.startswith("eyJ"):
                return combined
    return ""


def refresh_session(acct: dict, *, diagnostics: dict | None = None) -> dict:
    """纯协议会话续期（2026-09-07 升级为解冻形态，对齐 cancel_auto_renew）：

    旧形态裸 GET /api/auth/session：AT 过期（401 token_expired）后服务端只滚
    ST 不换 AT，且 Auth.js 响应 body 无 sessionToken → 换发永远失败 → 支付链
    sentinel prepare 401 死循环（pro20 卡单实证）。新形态：
      ?refresh=true&reason=token_expired&method=GET&path=<失败路径>
    + 响应 Set-Cookie 提取滚动 ST（含 .N 分块重组）；
    仅需 body.accessToken 为 JWT + user.email 即采纳。失败打印原因返回原 acct。
    """
    def report(outcome: str, **fields) -> None:
        if diagnostics is not None:
            diagnostics.clear()
            diagnostics["outcome"] = outcome
            diagnostics.update(fields)

    try:
        st = acct.get("sessionToken") or acct.get("session_token") or ""
        if not st:
            report("skipped")
            return acct
        old_at = acct.get("accessToken") or acct.get("access_token") or ""
        h = {"User-Agent": UA, "Accept": "application/json, text/plain, */*",
             "Cookie": f"__Secure-next-auth.session-token={st}",
             "Referer": "https://chatgpt.com/", "oai-language": "en-US",
             "oai-client-version": CLIENT_VERSION, "oai-client-build-number": BUILD_NUMBER,
             "x-oai-is-client-observation": "v1.r.m",
             "Cache-Control": "no-cache, no-store", "Pragma": "no-cache",
             "oai-device-id": str(uuid.uuid4()), "oai-session-id": str(uuid.uuid4())}
        query = urllib.parse.urlencode({
            "refresh": "true", "reason": "token_expired",
            "method": "GET", "path": "/backend-api/payments/checkout",
        })
        req = urllib.request.Request(
            "https://chatgpt.com/api/auth/session?" + query, headers=h)
        proxy = _active_proxy()
        # 2026-10-16：refresh 是幂等 GET，原先一次传输失败就放弃本轮。
        # 这批 PH 出口约四分之一的请求会瞬时失败（同一出口恢复后 IP 不变），
        # 表现正是「refresh 报 transport_error，而紧接着的 sentinel/checkout
        # 全部正常」。这里对**读**请求补一次重试；open_request 对写请求
        # 不重试的策略不受影响 —— GET 重试不会重复建单或重复扣款。
        body = ""
        j = None
        setcookie_st = ""
        last_exc = None
        for attempt in range(2):
            try:
                with open_request(req, proxy, timeout=30) as r:
                    body = r.read().decode()
                    j = json.loads(body)
                    setcookie_st = _extract_setcookie_session(
                        r.headers.get_all("Set-Cookie"))
                break
            except urllib.error.HTTPError:
                raise  # 有 HTTP 响应即链路通，按状态码交给外层
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                j = None
                if attempt == 0:
                    print("[refresh] 传输失败（%s），重试一次" % type(exc).__name__)
                    time.sleep(1.0)
        if j is None:
            raise last_exc if last_exc is not None else RuntimeError("refresh_transport")
        u = (j.get("user") or {})
        new_at = str(j.get("accessToken") or "")
        new_st = str(j.get("sessionToken") or "") or setcookie_st
        if u.get("email") and new_at.startswith("eyJ"):
            acct = dict(acct)
            acct["accessToken"] = new_at
            if new_st:
                acct["sessionToken"] = new_st
            changed = "换发新AT" if new_at != old_at else "AT未变"
            print(f"[refresh] 200 {changed}" +
                  ("（Set-Cookie 滚动 ST）" if setcookie_st else ""))
            report("ok")
            return acct
        print(f"[refresh] 200 但无有效 AT/email（len={len(body)}）→ 保留原会话")
        report("invalid_response")
    except urllib.error.HTTPError as e:
        try:
            detail = e.read().decode(errors="replace")[:80]
        except Exception:
            detail = ""
        print(f"[refresh] HTTP {e.code} {detail}")
        report("http_error", http_status=int(e.code))
    except urllib.error.URLError as e:
        # The caller may immediately replace a bad pre-charge proxy instead of
        # waiting for Sentinel to hit the same transport failure a second time.
        print(f"[refresh] transport: {type(e).__name__}")
        report("transport_error")
    except Exception as e:
        print(f"[refresh] {type(e).__name__}: {str(e)[:100]}")
        report("error")
    return acct


def validate_session(acct: dict, *, diagnostics: dict | None = None) -> dict:
    """用当前 AT 打一次最轻的鉴权端点，确认这份会话是不是真的还能用。

    为什么需要：`refresh_session` 只要 NextAuth 的 session JWT 还在就返回 200
    并下发新 AT —— **即使底层 OpenAI 的 OAuth grant 已被撤销**。那种 AT 过不了
    backend API，但调用方只看 refresh 的 200 就继续往下跑，直到 sentinel prepare
    阶段才撞 401，白走一整条链路。实测一个已废账号被 5 个任务反复使用，每次都在
    同一处失败，任务日志里只留下「SESSION_TOKEN_INVALID」，看不出是「号已废」还是
    「这一轮凭证过期」。

    四种结论（区分开很重要，判错会把好号误杀）：
      valid    AT 可用
      revoked  OAuth grant 被撤销（token_revoked / invalidated oauth token）
               —— sessionToken 也救不回来，只有重新登录
      expired  AT 过期（token_expired）—— 属于可续期情形，不判死
      unknown  传输层失败或响应无法判定 —— **绝不据此判账号失效**
    """
    import time  # noqa: PLC0415 - 本模块顶层没引入，只为这里的计时

    out = {"status": "unknown", "http_status": None, "error_code": "", "ms": 0}
    at = str(acct.get("accessToken") or "")
    if not at.startswith("eyJ"):
        out["status"] = "revoked"
        out["error_code"] = "missing_access_token"
        return out

    try:
        acc_id = jwt_payload(at).get("https://api.openai.com/auth", {}).get(
            "chatgpt_account_id", "")
    except Exception:  # noqa: BLE001 - JWT 解不开就不带这个头，不影响鉴权结论
        acc_id = ""
    headers = {
        "authorization": f"Bearer {at}",
        "User-Agent": UA,
        "Accept": "application/json, text/plain, */*",
        "Referer": "https://chatgpt.com/",
        "oai-language": "en-US",
        "oai-client-version": CLIENT_VERSION,
        "oai-client-build-number": BUILD_NUMBER,
    }
    if acc_id:
        headers["chatgpt-account-id"] = acc_id

    t0 = time.time()
    try:
        req = urllib.request.Request("https://chatgpt.com/backend-api/me", headers=headers)
        with open_request(req, _active_proxy(), timeout=20) as r:
            out["http_status"] = int(getattr(r, "status", 200) or 200)
            out["status"] = "valid"
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode(errors="replace")
        except Exception:  # noqa: BLE001
            body = ""
        out["http_status"] = int(e.code)
        code = ""
        try:
            err = (json.loads(body) or {}).get("error")
            code = str(err.get("code") or "") if isinstance(err, dict) else ""
        except Exception:  # noqa: BLE001
            code = ""
        low = f"{code} {body}".lower()
        if ("invalidated oauth token" in low or "token_revoked" in low
                or "invalid_api_key" in low):
            out["status"] = "revoked"
        elif "token_expired" in low or code == "token_expired":
            out["status"] = "expired"
        elif e.code in (401, 403):
            # 401 但没有明确 code：无法区分撤销与过期，按最保守的 unknown 处理，
            # 交给后续链路自己判，避免把可续期的号误标为废号。
            out["status"] = "unknown"
        out["error_code"] = code or f"http_{e.code}"
    except Exception as exc:  # noqa: BLE001 - 传输失败不代表账号失效
        out["status"] = "unknown"
        out["error_code"] = type(exc).__name__

    out["ms"] = int((time.time() - t0) * 1000)
    if diagnostics is not None:
        diagnostics.clear()
        diagnostics.update(out)
    return out


def _rotate_sentinel(hdrs: dict, cookie: str) -> dict:
    """纯协议换 token（2026-08-25 全链击穿）:
    prepare → 纯算法 p → req({p, id, flow}) → E → 组装 {"p": p, "c": E}。
    无需 t/requirements_p/浏览器/捕获文件。"""
    def report(outcome: str, **fields) -> None:
        value = {"outcome": outcome}
        value.update(fields)
        _SENTINEL_TLS.diagnostics = value

    report("started")
    try:
        dev = hdrs.get("oai-device-id", str(uuid.uuid4()))
        ph = {k: v for k, v in hdrs.items()
              if k.lower() in ("authorization", "oai-device-id", "chatgpt-account-id",
                               "oai-session-id", "oai-language", "user-agent",
                               "oai-client-version", "oai-client-build-number")}
        ph["Referer"] = "https://chatgpt.com/"
        # ① prepare
        st, txt = pure_post("https://chatgpt.com/backend-api/sentinel/chat-requirements/prepare",
                            ph, b"{}", cookie)
        if st != 200:
            print(f"[rotate] prepare {st} {txt[:120]}")
            report(_sentinel_http_outcome(st, txt), stage="prepare", http_status=int(st))
            return hdrs
        diff = str((json.loads(txt).get("proofofwork") or {}).get("difficulty", ""))
        if not diff:
            print("[rotate] prepare 无 difficulty")
            report("invalid_response", stage="prepare")
            return hdrs
        # ② 生成 p（内置模板）
        tpl = sentinel_pow.new_cfg_from_template(
            sentinel_pow.default_cfg(hdrs.get("User-Agent", UA), dev))
        p_new, att, hh = sentinel_pow.build_p(tpl, diff, 300000)
        if not p_new:
            print("[rotate] PoW 未解出")
            report("pow_failed", stage="pow")
            return hdrs
        # ③ req（完整 body {p, id, flow}——缺 id/flow 时 E 域不对 → checkout 400）
        req_hdrs = {"User-Agent": hdrs.get("User-Agent", UA),
                    "Referer": "https://chatgpt.com/backend-api/sentinel/frame.html?sv=20260810913b",
                    "Content-Type": "text/plain;charset=UTF-8",
                    "Origin": "https://chatgpt.com"}
        st, txt = pure_post("https://chatgpt.com/backend-api/sentinel/req", req_hdrs,
                            json.dumps({"p": p_new, "id": dev, "flow": "chatgpt_checkout"},
                                        separators=(",", ":")).encode(), cookie)
        if st != 200:
            print(f"[rotate] req {st} {txt[:120]}")
            report(_sentinel_http_outcome(st, txt), stage="req", http_status=int(st))
            return hdrs
        E = (json.loads(txt) or {}).get("token", "")
        if not E:
            print("[rotate] req 无 token")
            report("invalid_response", stage="req")
            return hdrs
        # ④ 组装 {"p": p, "c": E}（t/id/flow 全可省——实测 200）
        new_h = dict(hdrs)
        new_h["openai-sentinel-token"] = json.dumps({"p": p_new, "c": E},
                                                    separators=(",", ":"))
        print(f"[rotate] 纯协议成功 p_len={len(p_new)} attempt={att} c_len={len(E)}")
        report("ok")
        return new_h
    except urllib.error.URLError as e:
        print(f"[rotate] {str(e)[:100]}")
        report("transport_error")
        return hdrs
    except Exception as e:
        print(f"[rotate] {str(e)[:100]}")
        report("error", error_type=type(e).__name__)
        return hdrs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--card", required=True)
    ap.add_argument("--plan", default="plus")
    ap.add_argument("--billing", default="ph", choices=["ph", "my", "us"],
                    help="账单区域（ph=菲区 PHP，my=马来 MY/PHP【本机 10808 MY 出口用】，us=美国 USD）")
    ap.add_argument("--poll", type=int, default=150)
    ap.add_argument("--bill-name", default="",
                    help="账单名字（默认随机生成；不传则每次支付随机）")
    ap.add_argument("--no-approve-cookie", action="store_true", help="approve 不带 cookie（异常时再试）")
    ap.add_argument("--no-renew", action="store_true",
                    help="支付成功后同进程自动取消自动续费（抢扣款后会话窗口；取消失败不翻转支付结果）")
    ap.add_argument("--keep", action="store_true",
                    help="支付结束后保留账号 JSON/支付记录（默认自动删除防泄露）")
    ap.add_argument("--session", required=True, help="账号 session JSON（sessionToken+accessToken）")
    # 兼容保留（已废弃：不再需要浏览器刷新）
    ap.add_argument("--refresh-env", default="", help="[已废弃] 旧浏览器刷新路径")
    ap.add_argument("--refresh-session", default="", help="[已废弃]")
    args = ap.parse_args()

    sensitive = [args.session]  # 支付结束（无论成败）自动删除：账号 JSON + 支付记录
    out = ""
    try:
        return _pay_main(args, sensitive, out)
    finally:
        if not args.keep:
            for f in list(sensitive):
                if f and os.path.exists(f):
                    try:
                        os.unlink(f)
                        print(f"[clean] 已删除 {f}")
                    except OSError as exc:
                        print(f"[clean] 删除失败 {f}: {exc}")


def _pay_main(args, sensitive: list, out: str) -> int:
    # 每次支付换全新 PH IP（ChatGPT + Stripe 同 IP）
    if not rotate_proxy():
        print("[!] 暂无通过健康检查的 PH 代理，支付未开始")
        return 2

    acct = json.load(open(args.session, encoding="utf-8"))
    # 纯协议自动续期（快照旧了也不怕；失败用原值，建单 401 会暴露）
    acct = refresh_session(acct)
    hdrs, cookie = build_account_env(acct)
    print(f"[env] 账号 {((acct.get('user') or {}).get('email', ''))} AT_len={len(acct.get('accessToken', ''))}")

    # 账单 email 固定取账号 JSON 的 user.email（被指定，不可覆盖/不随机）
    email = (acct.get("user") or {}).get("email", "")
    if not email:
        print("[!] 账号 JSON 缺少 user.email，无法确定账单邮箱（账单 email 固定取账号 JSON）")
        return 1
    bill_name = args.bill_name or dpr_lib.random_bill_name()

    # 每次支付自动换新 token（纯协议，零捕获）；失败立即中止，避免无效建单
    hdrs = _rotate_sentinel(hdrs, cookie)
    tok = hdrs.get('openai-sentinel-token', '')
    print("[sentinel] token len=", len(tok))
    if not tok:
        print("[!] sentinel 换 token 失败，中止")
        return 1

    plan_api = ({"plus": "chatgptplusplan", "pro": "chatgptpro", "pro20": "chatgptpro",
                "go": "chatgptgoplan", "pro5": "chatgptprolite"}.get(args.plan)
                or "chatgptplusplan")
    cc, exp, cvc = [p.strip() for p in args.card.split("|")]
    mm, yy = exp.split("/")
    card = {"number": cc.replace(" ", ""), "exp_month": int(mm),
            "exp_year": (2000 + int(yy)) if int(yy) < 100 else int(yy), "cvc": cvc}

    # 出口自检
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler(
                {"http": _active_proxy(), "https": _active_proxy()})).open("https://api.ipify.org", timeout=25) as r:
            print("[ip]", r.read().decode().strip()[:30])
    except Exception as e:
        print("[ip err]", str(e)[:80])

    print("\n=== ① 纯协议建单 ===")
    # 统一入口：direct_purchase_redirect + promo_code:''（压掉账户级 plus-1-month-free 促销）
    # + checkout_ui_mode=custom（与 dpr_google_pay/dpr_processor 完全一致）
    base = {"entry_point": "direct_purchase_redirect",
            "checkout_ui_mode": "custom", "promo_code": ""}
    if args.billing == "ph":
        body = json.dumps({**base, "plan_name": plan_api,
                           "billing_details": {"country": "PH", "currency": "PHP",
                                               "shouldUsePaidSubscriptionBillingCurrency": True}}).encode()
    elif args.billing == "my":
        body = json.dumps({**base, "plan_name": plan_api,
                           "billing_details": {"country": "MY", "currency": "PHP",
                                               "shouldUsePaidSubscriptionBillingCurrency": True}}).encode()
    else:
        # us：USD 单，不指定 billing_details（默认 USD）；promo_code:'' 与 entry_point 必须保留
        body = json.dumps({**base, "plan_name": plan_api}).encode()
    chdrs = dict(hdrs)
    chdrs["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
    chdrs["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
    st, txt = pure_post("https://chatgpt.com/backend-api/payments/checkout", chdrs, body, cookie)
    if st != 200:
        print("[!]", st, txt[:200])
        return 1
    j = json.loads(txt)
    cs, pk = j["checkout_session_id"], j.get("publishable_key", "")
    print(f"[ok] cs={cs[:32]} | plan={j.get('plan_name')} | billing={j.get('billing_details')}")

    sid = str(uuid.uuid4())
    print("\n=== ② init ===")
    init = dpr_lib.init_payment_page(cs, pk, sid)
    if init.get("_http_error") or not init.get("config_id"):
        print("FAIL:", init.get("_http_error"), str(init.get("_body", ""))[:200])
        return 1
    print(f"  config_id={init['config_id'][:36]}")

    print("\n=== ③ tax (mx 免税) ===")
    due = dpr_lib.tax_region_mx(cs, pk, sid)
    print(f"  due={due} ({(due or 0)/100:.2f})")

    print("\n=== ④ confirm ===")
    print(f"  bill: name={bill_name} email={email}")
    conf = dpr_lib.build_confirm(cs, pk, card, email, sid,
                                 init["config_id"], init["init_checksum"], due, p1="",
                                 bill_name=bill_name)
    conf.pop("passive_captcha_token", None)
    resp = dpr_lib.do_confirm(cs, pk, conf)
    sa = resp.get("submission_attempt") or {}
    print(f"  status={resp.get('status')} sub={sa.get('state')}")
    if sa.get("state") != "requires_approval":
        print("[!]", json.dumps(resp, ensure_ascii=False)[:400])
        return 1

    print("\n=== ⑤ 纯协议 approve ===")
    abody = json.dumps({"checkout_session_id": cs, "processor_entity": "openai_llc"}).encode()
    st, txt = pure_post("https://chatgpt.com/backend-api/payments/checkout/approve",
                        hdrs, abody, "" if args.no_approve_cookie else cookie)
    print(f"  [{st}] {txt[:150]}")
    if "approved" not in txt:
        st, txt = pure_post("https://chatgpt.com/backend-api/payments/checkout/approve",
                            hdrs, abody, cookie)
        print(f"  [带cookie重试] [{st}] {txt[:150]}")
        if "approved" not in txt:
            print("[!] approve 未通过")
            return 1

    print(f"\n=== ⑥ poll ({args.poll}s) ===")
    stt = dpr_lib.poll_payment_page(cs, pk, seconds=args.poll)
    print("RESULT:", stt)

    # ⑦ 支付成功 → 同进程自动取消自动续费（--no-renew）
    # 参考边界：取消失败绝不翻转支付结果；404 未落库不算失败；401 换 AT 后仍失败则交人工
    # 注：2026-08-30 bda356a 实证——支付后 AT 吊销为临时态/落库窗口，等落库后退避取消即可，
    #     抢窗口(⑤.5)必输 poll 竞态且已删除；退避链 (0,15,30,60)s 见 cancel_renew.cancel_auto_renew
    if args.no_renew and stt and stt[0] == "succeeded":
        print("\n=== ⑦ 自动取消自动续费（succeeded→立即抢窗口） ===")
        try:
            from cancel_renew import cancel_auto_renew
            aid = jwt_payload(acct["accessToken"]).get(
                "https://api.openai.com/auth", {}).get("chatgpt_account_id", "")
            confirmed, _ = cancel_auto_renew(acct, aid, log=print)
            if confirmed:
                print("[no-renew] ✅ 自动续费已取消（到期不再扣款）")
            else:
                print("[no-renew] ⚠️ 未确认关闭——支付结果不受影响，"
                      "如需取消请重新登录抓 JSON 后 cancel_renewal_chatgpt.py --yes")
        except Exception as exc:  # 取消链故障不影响支付回报
            print(f"[no-renew] ✗ 取消链异常（{type(exc).__name__}: {str(exc)[:120]}），支付结果不受影响")

    out_dir = os.path.join(HERE, "..", "work")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, f"pure-pay-{cs[:16]}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"cs": cs, "pk": pk, "due": due, "confirm": resp,
                   "approve": txt, "poll": list(stt)}, f, ensure_ascii=False, indent=2)
    print(f"[saved] {out}")
    sensitive.append(out)  # 登记：支付结束后一并删除
    return 0


if __name__ == "__main__":
    sys.exit(main())
