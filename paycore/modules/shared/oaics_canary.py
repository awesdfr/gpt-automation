#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""oaics 纯协议 · 定时可用性探针（canary）——2026-09-11。

在**不扣款、不碰卡**的前提下，定时验证 oaics 主链里"合成部分"仍然可用。

T0（默认，无账号，可高频 ~10-30min）：
  egress_ph    proxyhub PH 家宽出口可达 chatgpt.com 且 Cloudflare loc=PH
  sentinel     prepare → 纯算法 PoW p → req({p,id,flow}) → E → {"p":p,"c":E}
               （p/E 全为程序合成，无账号无 cookie；这是主链最脆的一环）
  auth_shape   checkout / taxes / confirm 匿名应 401（路径未变、CF 不拦）
  stripe_api   api.stripe.com 匿名应 401（Stripe 侧出口可达）
  stripe_js    js.stripe.com mainRevision vs 代码运行时用值（漂移预警/升级）
  outcomes     生产实况只读：最近 processor-log 成败分类（缺省静默跳过）

T1（需一个**无订阅**账号，0 扣款，日频）：
  session_refresh  解冻刷新（换发 AT / 滚动 ST，见 pure_pay.refresh_session）
  sentinel_auth    带账号上下文的 sentinel 全合成
  checkout_create  建单必须返回 oaics_* 内部单
  taxes_due        US AK 免税 due == 套餐净价（plus 98214）
  → 到此为止：不建 ctoken、不 confirm、不建 PI。账号无订阅时全程 0 扣款。

输出：状态 JSON（只含池名/网段指纹/检查结论，不含账号、卡、代理地址）+ 退出码：
  0 全过（或 warn）· 2 有 fail · 3 跳过（T1 未配账号）· 4 出口不可用
状态翻转（ok→fail / fail→ok）时可选 webhook 告警（OAICS_CANARY_WEBHOOK）。

用法：
  /opt/dpr/venv/bin/python oaics_canary.py --tier 0
  /opt/dpr/venv/bin/python oaics_canary.py --tier 1 --session /opt/dpr/canary/account.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ.setdefault("DPR_FRONT", "")  # Stripe 侧永远直连（与生产一致）

import dpr_lib  # noqa: E402
import pure_pay  # noqa: E402
from payment_runtime import open_request  # noqa: E402
from proxy_prefetch import proxy_network_fingerprint  # noqa: E402

CST = timezone(timedelta(hours=8))
DEFAULT_STATE = os.environ.get("OAICS_CANARY_STATE", "/var/lib/oaics-canary/state.json")
DEFAULT_LOG_DIR = os.environ.get("OAICS_CANARY_LOG_DIR", "/var/lib/dpr-worker/processor-log")
PLAN_API = {"plus": "chatgptplusplan", "go": "chatgptgoplan",
            "pro5": "chatgptprolite", "pro20": "chatgptpro"}
PLAN_NET_PHP = {"go": 26786, "plus": 98214, "pro5": 579464, "pro20": 891964}
BILL_AK = {"line1": "120 4th St", "city": "Juneau", "country": "US",
           "postal_code": "99801", "state": "AK"}
SHAPE_ENDPOINTS = (
    ("checkout_auth_shape", "https://chatgpt.com/backend-api/payments/checkout"),
    ("taxes_auth_shape", "https://chatgpt.com/backend-api/payments/checkout/taxes"),
    ("confirm_auth_shape", "https://chatgpt.com/backend-api/payments/checkout/confirm"),
)


def now_iso() -> str:
    return datetime.now(CST).strftime("%Y-%m-%dT%H:%M:%S%z")


def mask_email(value: str) -> str:
    value = str(value or "")
    if "@" not in value:
        return "(none)"
    head, _, domain = value.partition("@")
    return (head[:2] + "***@" + domain) if head else "(none)"


# ---------------------------------------------------------------- state

def _load_state(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            value = json.load(fh)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _atomic_write(path: str, state: dict) -> None:
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = os.path.join(parent, ".%s.tmp%d" % (os.path.basename(path), os.getpid()))
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, separators=(",", ":"))
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _update_state(path: str, tier: str, payload: dict) -> dict:
    """Read-modify-write under a lock so T0/T1 timers never clobber each other."""
    lock = path + ".lock"
    try:
        import fcntl
        handle = open(lock, "a+b")
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    except (ImportError, OSError):
        handle = None
    try:
        state = _load_state(path)
        state["version"] = 1
        state["updated_at"] = payload.get("ts")
        state[tier] = payload
        history = state.get("history")
        if not isinstance(history, list):
            history = []
        history.append({
            "ts": payload.get("ts"), "tier": tier, "status": payload.get("status"),
            "failed": [c.get("name") for c in payload.get("checks", [])
                       if c.get("status") == "fail"],
            "ms": payload.get("ms"),
        })
        state["history"] = history[-40:]
        _atomic_write(path, state)
        return state
    finally:
        if handle is not None:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            handle.close()


# ---------------------------------------------------------------- proxy

def _config_path() -> str:
    return os.path.join(os.path.dirname(HERE), "config", "config.json")


def _canary_regions() -> tuple[str, ...]:
    """Regions the exchange Worker currently keeps pre-verified (PH always)."""
    try:
        from proxy_prefetch import enabled_regions
        regions = tuple(enabled_regions())
    except Exception:
        regions = ("ph",)
    return regions or ("ph",)


def _canary_proxy(*, rotate: bool = False, region: str = "ph") -> tuple[str, str]:
    """Pick an egress without touching production prefetch inventory.

    1) --proxy / OAICS_CANARY_PROXY(_EG / _CL)
    2) proxyhub 账密模板 + canary 会话名（trace 验证通过才用；不消耗 /gen 提取配额；
       proxyhub 无 CL 出口，CL 跳过模板法）
    3) provider 提取（extract_named_pool，pool id 形如 b2proxy-cl）
    4) 最后才动生产 prefetch 库存（仅 PH）
    """
    expected = str(region).strip().lower()
    if expected not in ("ph", "eg", "cl"):
        expected = "ph"
    env_key = ("OAICS_CANARY_PROXY" if expected == "ph"
               else "OAICS_CANARY_PROXY_%s" % expected.upper())
    explicit = str(os.environ.get(env_key) or "").strip()
    if explicit:
        return explicit, "custom-%s" % expected
    names: list[str] = [] if rotate else ["canary"]
    names.append("pay%d%04d" % (int(time.time()), int.from_bytes(os.urandom(2), "big")))
    # 被允许名单停用的供应商（如 2026-09-17 起的 proxyhub）连账密模板也不试。
    template_enabled = True
    try:
        import proxy_prefetch as _pp
        template_enabled = bool(_pp._pool_enabled("proxyhub"))
    except Exception:
        template_enabled = True
    # proxyhub 无 CL 出口（2026-09-20 实测 region-CL 被远端关闭）
    if expected == "cl":
        template_enabled = False
    if template_enabled:
      try:
        cfg = json.load(open(_config_path(), encoding="utf-8"))
        pp = cfg.get("proxy_pool") or {}
        base = str(pp.get("session") or "canary")
        for name in names:
            user = (pp.get("username_template") or "").replace(
                "region-PH", "region-%s" % expected.upper()
            ).replace("{session}", base + "-" + name)
            user = user.replace("sessTime-5", "sessTime-%s" % pp.get("sessTime", 30))
            if user and pp.get("host") and pp.get("port") and pp.get("password"):
                proxy = ("%s://%s:%s@%s:%s" % (pp.get("type", "http"), user, pp["password"],
                                               pp["host"], pp["port"]))
                # 2026-09-17：proxyhub 账密模板可能 407（账号/会话侧变化）；先用一次
                # 轻量 trace 验证，失败则回退白名单提取（否则 PH/EG 出口检查全盲）。
                if _probe_get("https://chatgpt.com/cdn-cgi/trace", proxy, 12)[0] == 200:
                    return proxy, "proxyhub-%s" % expected
                print("[canary] proxyhub 账密模板不可用（trace 非 200），改走白名单提取")
      except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        import proxy_prefetch
        prefix = "" if expected == "ph" else "-%s" % expected
        candidates = ["b2proxy%s" % prefix, "novproxy%s" % prefix]
        if expected != "cl":  # proxyhub 无 CL 出口
            candidates.append("proxyhub%s" % prefix)
        for pool_id in candidates:
            # 熔断中的池不再浪费提取配额（如 2026-09-17 起 proxyhub 全池 407）。
            if proxy_prefetch.pool_circuit_open(pool_id):
                continue
            url = proxy_prefetch.extract_named_pool(pool_id) or ""
            if url and _probe_get("https://chatgpt.com/cdn-cgi/trace", url, 12)[0] == 200:
                return url, pool_id
    except Exception:
        pass
    if expected != "ph":
        return "", ""
    try:
        url = pure_pay.rotate_proxy()
        if url:
            return url, "prefetch"
    except Exception:
        pass
    return "", ""


def _probe_get(url: str, proxy: str, timeout: float, headers: dict | None = None):
    h = {"User-Agent": pure_pay.UA, "Accept": "application/json, text/plain, */*"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h)
    started = time.time()
    try:
        with open_request(req, proxy, timeout=timeout) as resp:
            return resp.status, resp.read(4000).decode(errors="replace"), (time.time() - started) * 1000
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4000).decode(errors="replace"), (time.time() - started) * 1000
    except Exception as exc:
        return -1, "%s: %s" % (type(exc).__name__, exc), (time.time() - started) * 1000


def _result(name: str, status: str, detail: str = "", ms: float | None = None) -> dict:
    item = {"name": name, "status": status}
    if detail:
        item["detail"] = detail[:220]
    if ms is not None:
        item["ms"] = round(float(ms), 1)
    return item


# ---------------------------------------------------------------- checks

def _check_trace(proxy: str, timeout: float, region: str = "ph") -> dict:
    expected = str(region).strip().lower().upper() or "PH"
    name = "egress_%s" % expected.lower()
    st, txt, ms = _probe_get("https://chatgpt.com/cdn-cgi/trace", proxy, timeout)
    if st != 200:
        return _result(name, "fail", "trace HTTP %s %s" % (st, txt[:80]), ms)
    fields = dict(line.split("=", 1) for line in txt.splitlines() if "=" in line)
    loc = fields.get("loc", "")
    if loc != expected:
        return _result(name, "fail", "loc=%s（应为 %s）" % (loc or "?", expected), ms)
    return _result(name, "ok", "loc=%s colo=%s" % (expected, fields.get("colo", "?")), ms)


def _synthetic_headers() -> dict:
    return {
        "oai-device-id": str(uuid.uuid4()),
        "oai-session-id": str(uuid.uuid4()),
        "oai-language": "en-US",
        "User-Agent": pure_pay.UA,
        "oai-client-version": pure_pay.CLIENT_VERSION,
        "oai-client-build-number": pure_pay.BUILD_NUMBER,
        "x-oai-is-client-observation": "v1.r.m",
        "Referer": "https://chatgpt.com/",
    }


def _check_sentinel(proxy: str, hdrs: dict, cookie: str) -> tuple[dict, dict]:
    """Returns (result, rotated_headers)。rotated_headers 带 openai-sentinel-token，
    与生产一致需用于后续 checkout/taxes（不落状态文件）。"""
    started = time.time()
    out = pure_pay._rotate_sentinel(dict(hdrs), cookie)
    ms = (time.time() - started) * 1000
    token = out.get("openai-sentinel-token", "")
    diag = pure_pay.last_sentinel_diagnostics()
    if not token:
        return _result("sentinel", "fail", "diag=%s" % json.dumps(diag, ensure_ascii=False), ms), out
    try:
        parsed = json.loads(token)
        p_len, c_len = len(parsed.get("p", "")), len(parsed.get("c", ""))
    except ValueError:
        p_len = c_len = 0
    return _result("sentinel", "ok", "p=%d c=%d" % (p_len, c_len), ms), out


def _check_auth_shapes(proxy: str, timeout: float, base_hdrs: dict) -> list[dict]:
    """带合成 sentinel token（与生产同构）、不带 AT：预期 401。
    403=CF 对匿名探针发挑战（warn）；404/5xx=路径/服务面变化（fail）。"""
    checks = []
    for name, url in SHAPE_ENDPOINTS:
        hdrs = dict(base_hdrs)
        hdrs["Referer"] = "https://chatgpt.com/"
        started = time.time()
        st, txt = pure_pay.pure_post(url, hdrs, b"{}", "", timeout=timeout)
        ms = (time.time() - started) * 1000
        if st == 401:
            checks.append(_result(name, "ok", "401 未授权（端点在线）", ms))
        elif st == 403:
            checks.append(_result(name, "warn", "403 CF 挑战（匿名探针；生产带 AT 不受影响）", ms))
        elif st == 404 or st >= 500:
            checks.append(_result(name, "fail", "HTTP %s %s" % (st, txt[:100]), ms))
        else:
            checks.append(_result(name, "warn", "HTTP %s %s" % (st, txt[:100]), ms))
    return checks


def _check_stripe_api(proxy: str, timeout: float) -> dict:
    st, txt, ms = _probe_get("https://api.stripe.com/v1/payment_intents/oaics_canary_probe",
                             proxy, timeout)
    if st == 401:
        return _result("stripe_api", "ok", "401 api_key_required（出口可达）", ms)
    if st == -1:
        return _result("stripe_api", "fail", "transport: %s" % txt[:100], ms)
    return _result("stripe_api", "warn", "HTTP %s %s" % (st, txt[:80]), ms)


def _fetch_json(url: str, timeout: float = 15) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _check_stripe_js(state: dict) -> tuple[dict, dict]:
    """Compare js.stripe.com deployment with the value the payment code uses."""
    meta = {"in_use": str(getattr(dpr_lib, "VERSION", "") or ""), "latest": ""}
    try:
        deploy = _fetch_json("https://js.stripe.com/v3/.deploy_status.json")
        main_rev = str(deploy.get("mainRevision") or "")
        latest = main_rev[:10] if len(main_rev) == 40 else ""
        meta["latest"] = latest
        try:
            henson = _fetch_json("https://js.stripe.com/v3/.deploy_status_henson.json")
            meta["canary"] = henson.get("canaryPercentage")
            revs = [str(x) for x in (henson.get("deployedRevisions") or [])]
            meta["henson_head"] = revs[0][:10] if revs else ""
        except Exception:
            pass
    except Exception as exc:
        return _result("stripe_js", "fail", "部署版本查询失败: %s" % type(exc).__name__), meta
    in_use, latest = meta["in_use"], meta["latest"]
    if not latest:
        return _result("stripe_js", "fail", "mainRevision 格式异常"), meta
    if in_use == latest:
        note = "" if not meta.get("canary") else "（灰度 canary=%s 部署中）" % meta["canary"]
        return _result("stripe_js", "ok", "version=%s%s" % (latest, note)), meta
    drift_since = state.get("stripe_js_drift_since") or ""
    if not drift_since:
        drift_since = now_iso()
        meta["drift_since"] = drift_since
    else:
        meta["drift_since"] = drift_since
    meta["drift"] = True
    return (_result("stripe_js", "fail" if state.get("stripe_js_drift_runs", 0) >= 2 else "warn",
                    "代码用 %s，线上 %s（stripe-version-check.timer 每 6h 自动回写 dpr_lib；"
                    "主链运行时读取）" % (in_use, latest))), meta


def _check_outcomes(log_dir: str, window_hours: float = 24.0) -> dict:
    """Read-only production reality check (best effort).

    按 processor-log 语义分类：协议错误 = 建单/ctoken/OpenAI confirm/taxes/refresh
    出现非 200；卡侧/已达发卡行 = PI confirm 200 或 402；blocked = 卡/账号被标记；
    fallback = cs_live 外部单转 DPR（链路仍通）；other = 无终态（可能被中断）。
    """
    try:
        names = [n for n in os.listdir(log_dir) if n.endswith(".log")]
    except OSError:
        return _result("outcomes", "skipped", "无 processor-log 目录")
    cutoff = time.time() - window_hours * 3600
    paths = [os.path.join(log_dir, n) for n in names]
    paths = [p for p in paths if os.path.getmtime(p) >= cutoff]
    paths = sorted(paths, key=os.path.getmtime)[-40:]
    if not paths:
        return _result("outcomes", "skipped", "近 %.0fh 无日志" % window_hours)
    protocol_re = re.compile(
        r"\[(?:refresh\] HTTP|oaics\] (?:建单|confirm|ctoken) HTTP|oaics\] taxes\([^)]*\) HTTP [45])")
    ok = card = blocked = fallback = other = 0
    examples: list[str] = []
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            continue
        if "PI confirm HTTP 200" in body:
            ok += 1
        elif protocol_re.search(body):
            examples.append(os.path.basename(path)[:26])
        elif "confirm blocked" in body:
            blocked += 1
        elif "PI confirm 402" in body or "requires_action" in body:
            card += 1
        elif "checkout family=external" in body:
            fallback += 1
        else:
            other += 1
    protocol = len(examples)
    detail = "n=%d 成功=%d 协议错误=%d 卡侧/3DS=%d blocked=%d fallback=%d 无终态=%d" % (
        len(paths), ok, protocol, card, blocked, fallback, other)
    if protocol > 0:
        detail += " 例=" + ",".join(examples[:3])
    if protocol >= 3:
        return _result("outcomes", "fail", detail)
    if protocol >= 1 or (ok == 0 and len(paths) >= 3):
        return _result("outcomes", "warn", detail)
    return _result("outcomes", "ok", detail)


# ---------------------------------------------------------------- tiers

def _finalize(tier: str, checks: list[dict], extra: dict, started: float) -> tuple[str, dict]:
    failed = [c["name"] for c in checks if c["status"] == "fail"]
    if failed:
        status = "fail"
    elif checks and all(c["status"] == "skipped" for c in checks):
        status = "skipped"
    elif any(c["status"] == "warn" for c in checks):
        status = "warn"
    else:
        status = "ok"
    payload = {
        "ts": now_iso(), "tier": tier, "status": status,
        "checks": checks, "ms": round((time.time() - started) * 1000, 1),
    }
    payload.update(extra)
    return status, payload


def run_tier0(args, state: dict) -> tuple[int, str, dict]:
    started = time.time()
    checks: list[dict] = []
    proxy, pool = _canary_proxy()
    if not proxy:
        checks.append(_result("proxy", "fail", "无可用出口（proxyhub 配置缺失且 prefetch 为空）"))
        status, payload = _finalize("t0", checks, {}, started)
        return 4, status, payload
    pure_pay._bind_payment_proxy(proxy)
    net = proxy_network_fingerprint(proxy)
    extra = {"proxy": {"pool": pool, "net": net}}

    trace = _check_trace(proxy, args.timeout)
    if trace["status"] == "fail":
        # 换一条全新 proxyhub 会话再判一次，排除单 IP/单会话瞬态
        proxy2, pool2 = _canary_proxy(rotate=True)
        if proxy2 and proxy2 != proxy:
            pure_pay._bind_payment_proxy(proxy2)
            retry = _check_trace(proxy2, args.timeout)
            if retry["status"] == "ok":
                proxy, pool, net, trace = proxy2, pool2, proxy_network_fingerprint(proxy2), retry
                extra["proxy"] = {"pool": pool, "net": net, "rotated": True}
            else:
                retry["detail"] = (retry.get("detail", "") + " / 首次: " + trace.get("detail", ""))[:220]
                trace = retry
    checks.append(trace)

    # Admin 把 PRO5 切到 EG/CL 后，预取库存必须同时包含对应 loc 的住宅出口。
    for region in [r for r in _canary_regions() if r in ("eg", "cl")]:
        alt_proxy, alt_pool = _canary_proxy(rotate=True, region=region)
        if alt_proxy:
            pure_pay._bind_payment_proxy(alt_proxy)
            alt_trace = _check_trace(alt_proxy, args.timeout, region=region)
            checks.append(alt_trace)
            extra["proxy_%s" % region] = {
                "pool": alt_pool,
                "net": proxy_network_fingerprint(alt_proxy),
            }
            pure_pay._bind_payment_proxy(proxy)
        else:
            checks.append(_result("egress_%s" % region, "fail",
                                  "%s 已启用但无可用出口" % region.upper()))

    if trace["status"] == "ok":
        sentinel, rotated = _check_sentinel(proxy, _synthetic_headers(), "")
        if sentinel["status"] == "fail":
            proxy2, pool2 = _canary_proxy(rotate=True)
            if proxy2 and proxy2 != proxy:
                pure_pay._bind_payment_proxy(proxy2)
                retry, retry_hdrs = _check_sentinel(proxy2, _synthetic_headers(), "")
                if retry["status"] == "ok":
                    retry["detail"] = (retry.get("detail", "") + "（换会话重试成功）")[:220]
                    sentinel, rotated = retry, retry_hdrs
                    extra["proxy"] = {"pool": pool2, "net": proxy_network_fingerprint(proxy2),
                                      "rotated": True}
        checks.append(sentinel)
        checks.extend(_check_auth_shapes(proxy, args.timeout, rotated))
        checks.append(_check_stripe_api(proxy, args.timeout))
    else:
        checks.append(_result("sentinel", "skipped", "出口不可用，未执行"))
        checks.extend(_result(n, "skipped", "出口不可用") for n, _ in SHAPE_ENDPOINTS)
        checks.append(_result("stripe_api", "skipped", "出口不可用"))

    stripe_js, meta = _check_stripe_js(state)
    checks.append(stripe_js)
    extra["stripe_js"] = meta
    checks.append(_check_outcomes(args.log_dir))
    status, payload = _finalize("t0", checks, extra, started)
    code = 2 if status == "fail" else 0
    return code, status, payload


def run_tier1(args, state: dict) -> tuple[int, str, dict]:
    started = time.time()
    path = args.session or os.environ.get("OAICS_CANARY_SESSION", "")
    if not path or not os.path.exists(path):
        checks = [_result("session", "skipped", "未配置 canary 账号（--session / OAICS_CANARY_SESSION）")]
        status, payload = _finalize("t1", checks, {}, started)
        return 3, status, payload
    checks: list[dict] = []
    try:
        with open(path, encoding="utf-8") as fh:
            acct = json.load(fh)
    except (OSError, ValueError) as exc:
        checks.append(_result("session", "fail", "账号 JSON 读取失败: %s" % type(exc).__name__))
        status, payload = _finalize("t1", checks, {}, started)
        return 2, status, payload
    email = str((acct.get("user") or {}).get("email") or "")
    if not email:
        checks.append(_result("session", "fail", "账号 JSON 缺少 user.email"))
        status, payload = _finalize("t1", checks, {}, started)
        return 2, status, payload
    extra = {"account": mask_email(email), "plan": args.plan}

    proxy, pool = _canary_proxy(rotate=True)
    if not proxy:
        checks.append(_result("proxy", "fail", "无可用出口"))
        status, payload = _finalize("t1", checks, extra, started)
        return 4, status, payload
    pure_pay._bind_payment_proxy(proxy)
    extra["proxy"] = {"pool": pool, "net": proxy_network_fingerprint(proxy)}

    # ① 解冻刷新（换发 AT / 滚动 ST）
    diag: dict = {}
    before_st = str(acct.get("sessionToken") or "")
    refreshed = pure_pay.refresh_session(acct, diagnostics=diag)
    if diag.get("outcome") == "ok":
        checks.append(_result("session_refresh", "ok", "AT 换发/续期正常"))
    elif diag.get("outcome") == "skipped":
        checks.append(_result("session_refresh", "fail", "账号 JSON 缺 sessionToken"))
    else:
        checks.append(_result("session_refresh", "fail", "diag=%s" % json.dumps(diag, ensure_ascii=False)))
    if args.save_session and str(refreshed.get("sessionToken") or "") not in ("", before_st):
        try:
            tmp = path + ".tmp%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(refreshed, fh, ensure_ascii=False, separators=(",", ":"))
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            checks.append(_result("session_rotate", "ok", "滚动 ST 已同步回 canary 账号文件"))
        except OSError as exc:
            checks.append(_result("session_rotate", "warn", "滚动 ST 写回失败: %s" % type(exc).__name__))

    # ② sentinel（带账号上下文；返回的旋转 headers 供后续 checkout/taxes 使用，与生产一致）
    hdrs, cookie = pure_pay.build_account_env(refreshed)
    sentinel, rotated = _check_sentinel(proxy, hdrs, cookie)
    checks.append(sentinel)
    if sentinel["status"] == "ok":
        hdrs = rotated

    # ③ 建单（0 扣款）
    cs = ""
    if checks[-1]["status"] == "ok":
        body = json.dumps({"entry_point": "all_plans_pricing_modal",
                           "plan_name": PLAN_API.get(args.plan, "chatgptplusplan"),
                           "billing_details": {"country": "PH", "currency": "PHP"},
                           "checkout_ui_mode": "custom"}).encode()
        chdrs = dict(hdrs)
        chdrs["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
        chdrs["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
        started_call = time.time()
        st, txt = pure_pay.pure_post("https://chatgpt.com/backend-api/payments/checkout",
                                     chdrs, body, cookie, timeout=args.timeout)
        call_ms = (time.time() - started_call) * 1000
        if st == 200:
            try:
                cs = str(json.loads(txt).get("checkout_session_id") or "")
            except ValueError:
                cs = ""
            if cs.startswith("oaics_"):
                checks.append(_result("checkout_create", "ok", "cs=oaics_***（内部单）", call_ms))
            elif cs.startswith("cs_live") or cs.startswith("cs_test"):
                checks.append(_result("checkout_create", "fail",
                                      "返回外部单 cs_***（DPR 兜底生效；oaics 主链形态变化）", call_ms))
            else:
                checks.append(_result("checkout_create", "fail", "无 checkout_session_id", call_ms))
        elif st == 401:
            checks.append(_result("checkout_create", "fail", "401 token_expired（需重新登录抓账号）", call_ms))
        elif st == 429:
            checks.append(_result("checkout_create", "warn", "429 建单频率限制", call_ms))
        else:
            checks.append(_result("checkout_create", "fail", "HTTP %s %s" % (st, txt[:120]), call_ms))
    else:
        checks.append(_result("checkout_create", "skipped", "sentinel 未通过"))

    # ④ taxes 免税与金额（0 扣款）
    if cs:
        bill = dict(BILL_AK)
        bill["name"] = dpr_lib.random_bill_name()
        tax_body = json.dumps({
            "checkout_session_id": cs, "checkout_email": email,
            "billing_country": bill["country"], "billing_name": bill["name"],
            "currency": "php", "processor_entity": "openai_llc",
            "billing_address": {"line1": bill["line1"], "city": bill["city"],
                                "country": bill["country"], "postal_code": bill["postal_code"],
                                "state": bill["state"]},
        }).encode()
        th = dict(hdrs)
        th["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout/taxes"
        th["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout/taxes"
        st, txt = pure_pay.pure_post("https://chatgpt.com/backend-api/payments/checkout/taxes",
                                     th, tax_body, cookie, timeout=args.timeout)
        due = None
        try:
            outer = json.loads(txt)
            inner = outer.get("checkout_session") or {}
            if isinstance(inner, str):
                inner = json.loads(inner)

            def _minor(node):
                if isinstance(node, dict):
                    v = node.get("minorUnitsAmount")
                    if isinstance(v, int) and v > 0:
                        return v
                return None

            raw = inner.get("amount_total")
            due = int(raw) if str(raw).strip().isdigit() else None
            if due is None:
                # 2026-10-15：taxes 响应不再在顶层给 amount_total，金额改到
                # checkout_state.total.{total,subtotal}.minorUnitsAmount。
                # 与 redeem_processor/oaics_processor._extract_tax_due 保持同口径，
                # 否则探针会跟着生产一起误报 TAX_PRESENT。
                state = inner.get("checkout_state") or {}
                if isinstance(state, str):
                    try:
                        state = json.loads(state)
                    except ValueError:
                        state = {}
                if isinstance(state, dict):
                    total = state.get("total")
                    if isinstance(total, dict):
                        for node in (total, total.get("total"), total.get("subtotal")):
                            got = _minor(node)
                            if got:
                                due = got
                                break
                    if due is None:
                        items = state.get("lineItems") or state.get("line_items") or []
                        if items and isinstance(items[0], dict):
                            for key in ("subtotal", "total", "unitAmount"):
                                got = _minor(items[0].get(key))
                                if got:
                                    due = got
                                    break
        except (ValueError, TypeError):
            due = None
        expected = PLAN_NET_PHP.get(args.plan, PLAN_NET_PHP["plus"])
        if st == 200 and due == expected:
            checks.append(_result("taxes_due", "ok", "amount_total=%d 免税" % due))
        elif st == 200:
            checks.append(_result("taxes_due", "fail",
                                  "amount_total=%s 应为 %d（TAX_PRESENT/价格变化）" % (due, expected)))
        else:
            checks.append(_result("taxes_due", "fail", "HTTP %s %s" % (st, txt[:120])))
    else:
        checks.append(_result("taxes_due", "skipped", "无内部单"))
    checks.append(_result("stop_before_charge", "ok", "未创建 ctoken/PI（0 扣款）"))

    status, payload = _finalize("t1", checks, extra, started)
    code = 2 if status == "fail" else 0
    return code, status, payload


# ---------------------------------------------------------------- alert

def _maybe_alert(args, tier: str, status: str, payload: dict, previous: dict) -> None:
    url = args.webhook or os.environ.get("OAICS_CANARY_WEBHOOK", "")
    if not url:
        return
    prev = str((previous.get(tier) or {}).get("status") or "")
    if prev == status:
        return
    if prev and not (prev == "ok" and status == "fail") and not (prev == "fail" and status == "ok"):
        return
    message = {
        "source": "oaics-canary", "tier": tier, "status": status,
        "previous": prev or "(none)", "ts": payload.get("ts"),
        "failed": [c["name"] for c in payload.get("checks", []) if c["status"] == "fail"],
        "checks": [{k: c[k] for k in ("name", "status", "detail") if k in c}
                   for c in payload.get("checks", [])],
    }
    try:
        body = json.dumps(message, ensure_ascii=False).encode()
        req = urllib.request.Request(url, data=body,
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "oaics-canary/1"})
        urllib.request.urlopen(req, timeout=10).read()
    except Exception:
        pass


# ---------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description="oaics 纯协议定时可用性探针")
    ap.add_argument("--tier", choices=["0", "1"], default="0")
    ap.add_argument("--plan", default="plus", choices=sorted(PLAN_API))
    ap.add_argument("--session", default="", help="T1 canary 账号 JSON（无订阅）")
    ap.add_argument("--state", default=DEFAULT_STATE)
    ap.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--webhook", default="")
    ap.add_argument("--no-save-session", dest="save_session", action="store_false")
    ap.add_argument("--json", action="store_true", help="stdout 输出完整状态 JSON")
    ap.set_defaults(save_session=True)
    args = ap.parse_args()

    previous = _load_state(args.state)
    dispatch_started = time.time()
    try:
        if args.tier == "0":
            code, status, payload = run_tier0(args, previous)
        else:
            code, status, payload = run_tier1(args, previous)
    except Exception as exc:
        # A proxy/upstream outage must become a durable failed probe rather
        # than an unrecorded traceback. This keeps state transitions and
        # webhook alerts reliable while preserving a non-zero exit code.
        checks = [_result("probe_exception", "fail",
                          "%s: %s" % (type(exc).__name__, str(exc)[:160]))]
        status, payload = _finalize("t" + args.tier, checks, {}, dispatch_started)
        code = 2
    state = _update_state(args.state, "t" + args.tier, payload)
    if "stripe_js" in payload:  # 仅 T0 维护漂移计数，T1 不得清零
        if payload["stripe_js"].get("drift"):
            state["stripe_js_drift_runs"] = int(state.get("stripe_js_drift_runs") or 0) + 1
            state["stripe_js_drift_since"] = (payload["stripe_js"].get("drift_since")
                                              or state.get("stripe_js_drift_since") or payload["ts"])
        else:
            state["stripe_js_drift_runs"] = 0
            state.pop("stripe_js_drift_since", None)
        _atomic_write(args.state, state)

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        marks = {"ok": "✓", "warn": "!", "fail": "✗", "skipped": "-"}
        print("[canary] tier=%s status=%s %s" % (args.tier, status, payload.get("ts", "")))
        for check in payload.get("checks", []):
            print("  %s %-18s %s" % (marks.get(check["status"], "?"), check["name"],
                                     check.get("detail", "")))
    _maybe_alert(args, "t" + args.tier, status, payload, previous)
    return code


if __name__ == "__main__":
    sys.exit(main())
