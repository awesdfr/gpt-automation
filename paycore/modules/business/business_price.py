#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ChatGPT Business（chatgptteamplan）免税价探测（零成本：只建单 + Stripe init/tax_region，不碰卡）。

链路（与 PRO MAX/GO 研究同口径）：
  1. POST /backend-api/payments/checkout
     body: plan_name=chatgptteamplan
           team_plan_data={workspace_name, price_interval: month|year, seat_quantity>=2}
  2. 若返回 cs_live_*（external）：
     POST api.stripe.com/v1/payment_pages/{cs}/init          （读 line_items / total_summary）
     POST api.stripe.com/v1/payment_pages/{cs}  tax_region[US AK]（免税后 due）

用法（VPS）：
  cd /opt/dpr/business && DPR_FRONT='' /opt/dpr/venv/bin/python scripts/business_price.py \
      --session sessions/promax_research.json --region ph --interval month --seats 2

可选 --interval year、--seats 2，--region ph/eg/cl/us。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)

sys.path.insert(0, BASE)
sys.path.insert(0, "/opt/dpr/菲区充值")
os.environ.setdefault("DPR_FRONT", "")

import pure_pay        # noqa: E402
import oaics_canary    # noqa: E402
import dpr_lib         # noqa: E402

RESULTS = os.path.join(BASE, "results")
STRIPE = "https://api.stripe.com/v1"
SV = str(getattr(dpr_lib, "SV", "2025-03-31.basil"))
CHECKOUT_URL = "https://chatgpt.com/backend-api/payments/checkout"
REGION = {
    "ph": ("PH", "PHP", "php"),
    "eg": ("EG", "EGP", "egp"),
    "cl": ("CL", "CLP", "clp"),
    "us": ("US", "USD", "usd"),
}
REDACT = ("authorization", "cookie", "chatgpt-account-id", "oai-device-id",
          "oai-session-id", "openai-sentinel-token", "set-cookie")


def log(msg: str) -> None:
    print(msg, flush=True)


class Capture:
    def __init__(self, region: str, interval: str, seats: int):
        self.region = region
        self.interval = interval
        self.seats = seats
        self.pool = ""
        self.steps: list[dict] = []

    def _record(self, tag, method, url, headers, body, status, resp, ms):
        safe = {k: ("<redacted>" if k.lower() in REDACT else v)
                for k, v in (headers or {}).items()}
        self.steps.append({
            "ts": round(time.time(), 3), "tag": tag, "method": method, "url": url,
            "request_headers": safe,
            "request_body": body if isinstance(body, str) else (body or b"").decode("utf-8", "replace"),
            "status": status, "response_body": (resp or "")[:120000], "ms": round(ms, 1),
        })

    def post_json(self, tag, url, headers, body: bytes, cookie: str = "", timeout=45):
        h = {k: v for k, v in headers.items()
             if k.lower() not in ("content-length", "host", "connection",
                                  "accept-encoding", "cookie")}
        h["Content-Type"] = "application/json"
        if cookie:
            h["Cookie"] = cookie
        req = urllib.request.Request(url, data=body, headers=h, method="POST")
        t0 = time.time()
        try:
            with pure_pay.open_request(req, pure_pay._active_proxy(), timeout=timeout) as r:
                st, txt = r.status, r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            st, txt = e.code, e.read().decode(errors="replace")
        except Exception as exc:  # noqa: BLE001
            st, txt = -1, f"{type(exc).__name__}: {exc}"
        self._record(tag, "POST", url, h, body, st, txt, (time.time() - t0) * 1000)
        return st, txt

    def form(self, tag, url, data: dict, timeout=45):
        body = urllib.parse.urlencode(data).encode()
        h = {"User-Agent": pure_pay.UA, "Accept": "application/json",
             "Content-Type": "application/x-www-form-urlencoded",
             "Origin": "https://js.stripe.com", "Referer": "https://js.stripe.com/"}
        req = urllib.request.Request(url, data=body, headers=h, method="POST")
        t0 = time.time()
        try:
            with pure_pay.open_request(req, pure_pay._active_proxy(), timeout=timeout) as r:
                st, txt = r.status, r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            st, txt = e.code, e.read().decode(errors="replace")
        except Exception as exc:  # noqa: BLE001
            st, txt = -1, f"{type(exc).__name__}: {exc}"
        self._record(tag, "POST", url, h, urllib.parse.urlencode(data), st, txt,
                     (time.time() - t0) * 1000)
        return st, txt

    def save(self):
        os.makedirs(RESULTS, exist_ok=True)
        out = os.path.join(RESULTS, "business-price-%s-%s-%ss-%s.json" % (
            self.region, self.interval, self.seats, time.strftime("%Y%m%d-%H%M%S")))
        with open(out, "w", encoding="utf-8") as fh:
            json.dump({"region": self.region, "interval": self.interval,
                       "seats": self.seats, "pool": self.pool,
                       "ts": time.strftime("%Y-%m-%d %H:%M:%S"), "steps": self.steps},
                      fh, ensure_ascii=False, indent=2)
        log("[save] %s" % out)
        return out


def pick_proxy(region: str):
    if region == "cl":
        try:
            sys.path.insert(0, "/opt/dpr/pro5-clp/scripts")
            import cl_region_pay as CL  # noqa: E402
            for provider in ("b2proxy", "novproxy", "1024"):
                proxy, trace = CL.build_region_proxy_checked("CL", provider=provider)
                if proxy:
                    log("[net] pool=%s ip=%s loc=%s" % (provider, trace.get("ip"), trace.get("loc")))
                    return proxy, provider
        except Exception as exc:  # noqa: BLE001
            log("[net] cl_region_pay 不可用: %s: %s" % (type(exc).__name__, exc))
        return "", "cl-no-egress"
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


def stripe_taxfree(cap: Capture, cs: str, pk: str) -> dict:
    """DPR 兜底链：init → tax_region US AK，返回免税应付与 line_items。"""
    sid = str(uuid.uuid4())
    out: dict = {"stripe_js_id": sid}
    init = cap.form("dpr-init:%s" % cs[:18], "%s/payment_pages/%s/init" % (STRIPE, cs), {
        "browser_locale": "ms", "browser_timezone": "Asia/Kuala_Lumpur",
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[stripe_js_id]": sid,
        "elements_session_client[locale]": "ms",
        "elements_session_client[is_aggregation_expected]": "false",
        "elements_options_client[saved_payment_method][enable_save]": "auto",
        "elements_options_client[saved_payment_method][enable_redisplay]": "auto",
        "key": pk, "_stripe_version": SV,
    })
    try:
        init_j = json.loads(init[1])
        out["init_status"] = init[0]
        out["config_id"] = init_j.get("config_id", "")
        out["init_checksum"] = init_j.get("init_checksum", "")
        out["session_total"] = (init_j.get("total_summary") or {}).get("total")
        out["line_items"] = [
            {k: it.get(k) for k in ("id", "description", "quantity", "amount",
                                    "currency", "unit_amount", "unit_amount_decimal")}
            for it in (init_j.get("line_items") or [])
        ]
        out["line_item_grouping_key"] = init_j.get("line_item_grouping_key")
        log("[dpr-init  %-18s] HTTP %s total_summary=%s" % (
            cs[:12], init[0], json.dumps(init_j.get("total_summary") or {})[:200]))
        if out["line_items"]:
            log("[dpr-init  line_items] %s" % json.dumps(out["line_items"])[:300])
    except ValueError:
        out["init_status"] = init[0]
        log("[dpr-init  %-18s] HTTP %s 解析失败 %s" % (cs[:12], init[0], init[1][:180]))
        return out
    tax = cap.form("dpr-tax_region-us %s" % cs[:18], "%s/payment_pages/%s" % (STRIPE, cs), {
        "eid": "NA", "key": pk,
        "tax_region[country]": "US", "tax_region[state]": "AK",
        "tax_region[postal_code]": "99801", "tax_region[line1]": "120 4th St",
        "tax_region[city]": "Juneau",
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": "elements_session_placeholder",
        "elements_session_client[stripe_js_id]": sid,
        "elements_session_client[locale]": "ms",
    })
    try:
        tax_j = json.loads(tax[1])
        ts = tax_j.get("total_summary") or {}
        due = ts.get("due")
        if due is None:
            due = tax_j.get("amount_total")
        out["tax_region_status"] = tax[0]
        out["due"] = due
        out["currency"] = tax_j.get("currency") or ts.get("currency")
        out["total_summary"] = ts
        log("[dpr-taxfree %-15s] HTTP %s due=%s currency=%s" % (
            cs[:12], tax[0], due, out["currency"]))
    except ValueError:
        out["tax_region_status"] = tax[0]
        log("[dpr-taxfree %-15s] HTTP %s 解析失败 %s" % (cs[:12], tax[0], tax[1][:180]))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--session", required=True)
    ap.add_argument("--region", default="ph", choices=sorted(REGION))
    ap.add_argument("--interval", default="month", choices=("month", "year"))
    ap.add_argument("--seats", type=int, default=2)
    ap.add_argument("--workspace", default="Business Research")
    ap.add_argument("--team-json", default="", help="完整替换 team_plan_data 的 JSON")
    args = ap.parse_args()

    proxy, pool = pick_proxy(args.region)
    if not proxy:
        log("[x] 无可用出口: %s" % pool)
        return 4
    acct, hdrs, cookie = build_session(proxy, args.session)
    cap = Capture(args.region, args.interval, args.seats)
    cap.pool = pool
    log("[net] pool=%s email=%s" % (pool, (acct.get("user") or {}).get("email")))

    country, currency, _ = REGION[args.region]
    if args.team_json.strip():
        team_plan_data = json.loads(args.team_json)
    else:
        team_plan_data = {"workspace_name": args.workspace,
                          "price_interval": args.interval,
                          "seat_quantity": args.seats}
    body = json.dumps({
        "entry_point": "all_plans_pricing_modal", "plan_name": "chatgptteamplan",
        "billing_details": {"country": country, "currency": currency},
        "checkout_ui_mode": "custom",
        "team_plan_data": team_plan_data,
    }).encode()
    chdrs = dict(hdrs)
    chdrs["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
    chdrs["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
    st, txt = cap.post_json("checkout:chatgptteamplan", CHECKOUT_URL, chdrs, body, cookie)
    if st != 200:
        log("[checkout] HTTP %s %s" % (st, txt[:300].replace("\n", " ")))
        cap.save()
        return 2
    j = json.loads(txt)
    cs = str(j.get("checkout_session_id") or "")
    pk = str(j.get("publishable_key") or "")
    family = ("external" if cs.startswith(("cs_live_", "cs_test_"))
              else "internal" if cs.startswith("oaics_") else "unknown")
    log("[checkout] HTTP 200 cs=%s family=%s max_seats=%s pmt_collection=%s" % (
        cs[:40] + "...", family, j.get("business_maximum_seats"),
        j.get("payment_method_collection")))
    log("[checkout] info_by_stripe_line_item_id=%s" % json.dumps(
        j.get("info_by_stripe_line_item_id"), ensure_ascii=False))
    log("[checkout] checkout_provider=%s confirm_return_url=%s" % (
        j.get("checkout_provider"), j.get("confirm_return_url")))
    if not (cs.startswith(("cs_live_", "cs_test_")) and pk):
        log("[x] 非 external 单或缺少 pk，无法走 Stripe 免税链")
        cap.save()
        return 3
    out = stripe_taxfree(cap, cs, pk)
    cap.save()
    log("[done] due=%s currency=%s line_items=%s" % (
        out.get("due"), out.get("currency"), json.dumps(out.get("line_items"))[:200]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
