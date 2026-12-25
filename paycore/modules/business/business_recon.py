#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ChatGPT Business（团队版）侦察：只读 + plan_name 枚举建单（零成本，不碰卡）。

步骤：
  1. /backend-api/me                    账号与 org 信息
  2. /backend-api/subscriptions         座位 / business 字段（seats、business_maximum_seats）
  3. POST /backend-api/payments/checkout 枚举候选 plan_name（只建单，不 init / 不 confirm）

对照 /opt/dpr/promax/scripts/promax_probe.py 的口径：
  - 会话刷新：pure_pay.refresh_session
  - 出口：oaics_canary._canary_proxy(region)（建单前用 cdn-cgi/trace 校验 loc）
  - 敏感头脱敏后落盘

用法（VPS）：
  cd /opt/dpr/business && DPR_FRONT='' /opt/dpr/venv/bin/python scripts/business_recon.py \
      --session sessions/account.json --region ph \
      --plans chatgptbusiness,chatgptbusinessplan,chatgptteam,chatgptteamplan,chatgptteams

仅枚举候选名、验证枚举有效性：加 --no-dpr；默认对 200 且 cs_live 的单只记录字段，不做 Stripe 链路。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)

sys.path.insert(0, BASE)
sys.path.insert(0, "/opt/dpr/菲区充值")
os.environ.setdefault("DPR_FRONT", "")

import pure_pay        # noqa: E402
import oaics_canary    # noqa: E402

RESULTS = os.path.join(BASE, "results")
CHECKOUT_URL = "https://chatgpt.com/backend-api/payments/checkout"
ME_URL = "https://chatgpt.com/backend-api/me"
SUBS_URL = "https://chatgpt.com/backend-api/subscriptions"
REGION = {
    "ph": ("PH", "PHP", "php"),
    "eg": ("EG", "EGP", "egp"),
    "cl": ("CL", "CLP", "clp"),
    "us": ("US", "USD", "usd"),
}
DEFAULT_PLANS = (
    "chatgptbusiness", "chatgptbusinessplan", "chatgptbusinessmonthly",
    "chatgptbusinessannual", "chatgptteam", "chatgptteamplan", "chatgptteams",
    "chatgptenterprise", "chatgptbusinessplus", "chatgptplusplan",
)
REDACT = ("authorization", "cookie", "chatgpt-account-id", "oai-device-id",
          "oai-session-id", "openai-sentinel-token", "set-cookie")


def log(msg: str) -> None:
    print(msg, flush=True)


class Capture:
    def __init__(self, label: str, region: str, plan: str):
        self.label = label
        self.region = region
        self.proxy_pool = ""
        self.steps: list[dict] = []
        self.plan = plan

    def _record(self, tag, method, url, headers, body, status, resp, ms):
        safe = {k: ("<redacted>" if k.lower() in REDACT else v)
                for k, v in (headers or {}).items()}
        self.steps.append({
            "ts": round(time.time(), 3), "tag": tag, "method": method, "url": url,
            "request_headers": safe,
            "request_body": body if isinstance(body, str) else (body or b"").decode("utf-8", "replace"),
            "status": status,
            "response_body": (resp or "")[:120000],
            "ms": round(ms, 1),
        })

    def get(self, tag, url, headers, proxy=None, timeout=45):
        req = urllib.request.Request(url, headers=headers, method="GET")
        t0 = time.time()
        try:
            with pure_pay.open_request(req, proxy or pure_pay._active_proxy(), timeout=timeout) as r:
                st, txt = r.status, r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            st, txt = e.code, e.read().decode(errors="replace")
        except Exception as exc:  # noqa: BLE001
            st, txt = -1, f"{type(exc).__name__}: {exc}"
        self._record(tag, "GET", url, headers, None, st, txt, (time.time() - t0) * 1000)
        return st, txt

    def post(self, tag, url, headers, body: bytes, cookie: str = "", proxy=None, timeout=45):
        h = {k: v for k, v in headers.items()
             if k.lower() not in ("content-length", "host", "connection",
                                  "accept-encoding", "cookie")}
        h["Content-Type"] = "application/json"
        if cookie:
            h["Cookie"] = cookie
        req = urllib.request.Request(url, data=body, headers=h, method="POST")
        t0 = time.time()
        try:
            with pure_pay.open_request(req, proxy or pure_pay._active_proxy(), timeout=timeout) as r:
                st, txt = r.status, r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            st, txt = e.code, e.read().decode(errors="replace")
        except Exception as exc:  # noqa: BLE001
            st, txt = -1, f"{type(exc).__name__}: {exc}"
        self._record(tag, "POST", url, h, body, st, txt, (time.time() - t0) * 1000)
        return st, txt

    def save(self):
        os.makedirs(RESULTS, exist_ok=True)
        out = os.path.join(RESULTS, "business-recon-%s-%s.json" % (
            self.label, time.strftime("%Y%m%d-%H%M%S")))
        with open(out, "w", encoding="utf-8") as fh:
            json.dump({"label": self.label, "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                       "region": self.region, "pool": self.proxy_pool,
                       "session_email": self.plan, "steps": self.steps},
                      fh, ensure_ascii=False, indent=2)
        log("[save] %s" % out)
        return out


def pick_proxy(region: str):
    """复用 canary 提取出口；校验地区 trace。"""
    proxy, pool = oaics_canary._canary_proxy(region=region)
    if not proxy:
        return "", "no-egress"
    st, txt, _ = oaics_canary._probe_get("https://chatgpt.com/cdn-cgi/trace", proxy, 15)
    loc = ""
    if st == 200:
        for line in txt.splitlines():
            if line.startswith("loc="):
                loc = line.split("=", 1)[1]
    if loc != region.upper():
        log("[net] 出口不合格 loc=%s（期望 %s）" % (loc or "?", region.upper()))
        return "", "loc-mismatch"
    return proxy, pool


def build_session(proxy: str, session_path: str):
    pure_pay._bind_payment_proxy(proxy)
    acct = json.load(open(session_path, encoding="utf-8"))
    diag: dict = {}
    for _i in range(3):
        acct = pure_pay.refresh_session(acct, diagnostics=diag)
        if diag.get("outcome") in ("ok", "skipped"):
            break
        log("[refresh] 重试: %s" % diag.get("outcome"))
    if diag.get("outcome") not in ("ok", "skipped"):
        raise RuntimeError("refresh 失败: %s" % json.dumps(diag, ensure_ascii=False))
    log("[refresh] %s" % diag.get("outcome"))
    hdrs, cookie = pure_pay.build_account_env(acct)
    hdrs = pure_pay._rotate_sentinel(hdrs, cookie)
    log("[sentinel] %s" % ("ok" if hdrs.get("openai-sentinel-token") else "无 token"))
    return acct, hdrs, cookie


def read_account(cap: Capture, hdrs, cookie, acct: dict):
    email = (acct.get("user") or {}).get("email") or "?"
    account_id = (acct.get("account") or {}).get("id") or ""
    h = dict(hdrs)
    h["Accept"] = "application/json"
    st, txt = cap.get("me", ME_URL, h, proxy=None)
    log("[me] HTTP %s email=%s" % (st, email))
    if account_id:
        st2, txt2 = cap.get("subscriptions", "%s?account_id=%s" % (SUBS_URL, account_id), h, proxy=None)
        seats = {}
        try:
            j = json.loads(txt2)
            seats = {k: j.get(k) for k in (
                "plan_type", "is_active", "seats_in_use", "seats_entitled",
                "seat_capacity", "assigned", "subscription_plan", "business_maximum_seats")}
        except ValueError:
            pass
        log("[subscriptions] HTTP %s %s" % (st2, json.dumps(seats, ensure_ascii=False)[:300]))


def probe_plan(cap: Capture, hdrs, cookie, plan_name: str, region: str, extra: dict | None = None):
    country, currency, _cur_l = REGION[region]
    payload = {"entry_point": "all_plans_pricing_modal", "plan_name": plan_name,
               "billing_details": {"country": country, "currency": currency},
               "checkout_ui_mode": "custom"}
    if extra:
        payload.update(extra)
    body = json.dumps(payload).encode()
    chdrs = dict(hdrs)
    chdrs["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
    chdrs["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
    st, txt = cap.post("checkout:%s" % plan_name, CHECKOUT_URL, chdrs, body, cookie)
    result = {"plan_name": plan_name, "checkout_status": st}
    try:
        j = json.loads(txt)
    except ValueError:
        j = {}
    if st == 200:
        cs = str(j.get("checkout_session_id") or "")
        result.update({
            "checkout_session_id": cs[:80],
            "family": ("external" if cs.startswith(("cs_live_", "cs_test_"))
                       else "internal" if cs.startswith("oaics_") else "unknown"),
            "plan_name_returned": j.get("plan_name"),
            "business_maximum_seats": j.get("business_maximum_seats"),
            "automatic_tax_enabled": j.get("automatic_tax_enabled"),
            "requires_manual_approval": j.get("requires_manual_approval"),
            "payment_method_collection": j.get("payment_method_collection"),
            "reactivation_member_management": j.get("reactivation_member_management"),
        })
        log("[checkout %-24s] HTTP 200 family=%s max_seats=%s plan=%s" % (
            plan_name, result["family"], result["business_maximum_seats"],
            result.get("plan_name_returned")))
    else:
        result["detail"] = txt[:300].replace("\n", " ")
        log("[checkout %-24s] HTTP %s %s" % (plan_name, st, result["detail"]))
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--session", required=True)
    ap.add_argument("--region", default="ph", choices=sorted(REGION))
    ap.add_argument("--plans", default=",".join(DEFAULT_PLANS))
    ap.add_argument("--label", default="")
    ap.add_argument("--skip-account", action="store_true", help="跳过 /me 与 /subscriptions")
    ap.add_argument("--extra-json", default="", help="合并进 checkout 请求体的额外 JSON，如 '{\"team_plan_data\":{\"seats\":2}}'")
    args = ap.parse_args()

    extra = json.loads(args.extra_json) if args.extra_json.strip() else None

    plans = [p.strip() for p in args.plans.split(",") if p.strip()]
    proxy, pool = pick_proxy(args.region)
    if not proxy:
        log("[x] 无可用出口: %s" % pool)
        return 4

    acct, hdrs, cookie = build_session(proxy, args.session)
    email = (acct.get("user") or {}).get("email") or "?"
    cap = Capture(args.label or os.path.splitext(os.path.basename(args.session))[0],
                  args.region, email)
    cap.proxy_pool = pool
    log("[net] pool=%s email=%s" % (pool, email))

    if not args.skip_account:
        read_account(cap, hdrs, cookie, acct)
    for plan in plans:
        probe_plan(cap, hdrs, cookie, plan, args.region, extra)
    cap.save()
    return 0


if __name__ == "__main__":
    sys.exit(main())
