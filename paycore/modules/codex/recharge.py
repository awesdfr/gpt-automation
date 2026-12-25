#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Codex 额度充值工具（纯协议，无浏览器）
======================================
通过 ChatGPT 账号 JSON 直接创建 Codex / Work credits 充值订单（standalone_credit），
对应网页端「个性化 -> 使用情况 -> 额度 -> 添加更多」流程。

抓包确认的协议（2026-09）:
  1. GET  /backend-api/wham/usage                      当前余额/限额（充值前快照）
  2. GET  /backend-api/subscriptions?account_id=       计费币种
  3. GET  /backend-api/subscriptions/credits/discount-offer    批量折扣
  4. POST /backend-api/payments/checkout               创建 credits 订单
       body: {
         "checkout_ui_mode": "custom",
         "entry_point": "codex_credit_purchase_modal",
         "credit_purchase_data": {
           "quantity": 500, "unit": "credit",
           "account_id": "<chatgpt account id>",
           "discount_offer_id": "credit-volume-v1"   // 可选，走批量折扣
         },
         "billing_details": {"country": "PH", "currency": "PHP"},
         "cancel_url": "https://chatgpt.com/settings/usage"
       }
     -> cs_live_* checkout_session_id（tag=custom_checkout_session, checkout_kind=standalone_credit）
  5. GET  /backend-api/payments/checkout/openai_llc/{cs}  校验金额 credit_payment_state.amount_total

  支付（可选，需卡）：创建 Stripe ConfirmationToken ->
  POST /backend-api/payments/checkout/confirm ->
  POST api.stripe.com/v1/payment_intents/{pi}/confirm（参考 us_taxfree_lib.py 同款参数）

用法:
  python recharge.py 账号.json                      # 查额度并创建 500 credits 订单
  python recharge.py 账号.json --quantity 2500      # 指定数量（250 步进）
  python recharge.py 账号.json --no-discount        # 不使用批量折扣 offer
  python recharge.py 账号.json --country PH --currency PHP   # 覆盖计费国家/币种
  python recharge.py "账号目录"                     # 批量建单（每个账号 500 credits）
"""
import argparse
import glob
import json
import os
import sys
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
import plus_checkout as pc

ENDPOINT_CHECKOUT = "https://chatgpt.com/backend-api/payments/checkout"
ENDPOINT_USAGE = "https://chatgpt.com/backend-api/wham/usage"

# 网页档位（前端 JS 常量），数量可自定义（250 步进，金额 >= $10）
QUANTITY_STEP = 250
MIN_MINOR_UNITS = 1000


class RechargeError(RuntimeError):
    pass


def _req(url, at, cookies, payload=None):
    headers = {"User-Agent": pc.UA, "Authorization": f"Bearer {at}",
               "Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items()),
               "Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
        return urllib.request.Request(url, data=json.dumps(payload).encode(),
                                      headers=headers, method="POST")
    return urllib.request.Request(url, headers=headers, method="GET")


def _open(req):
    try:
        return urllib.request.urlopen(req, timeout=35)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        raise RechargeError(f"HTTP {e.code} {req.full_url[:100]} -> {body[:400]}")


def _get(url, at, cookies):
    with _open(_req(url, at, cookies)) as r:
        return json.loads(r.read().decode())


def _post(url, at, cookies, payload):
    with _open(_req(url, at, cookies, payload)) as r:
        return json.loads(r.read().decode())


def pick_proxy(at):
    """依次尝试 7895/7897，选首个能连通 chatgpt.com 的。"""
    for p in ("http://127.0.0.1:7895", "http://127.0.0.1:7897"):
        pc.ensure_proxy(p)
        try:
            req = _req(ENDPOINT_USAGE, at, {})
            urllib.request.urlopen(req, timeout=8).read(128)
            return p
        except Exception:
            continue
    return None


def human_duration(seconds):
    if seconds is None:
        return "-"
    s = int(seconds)
    if s >= 86400 and s % 86400 == 0:
        return f"{s // 86400} 天"
    if s % 3600 == 0:
        return f"{s // 3600} 小时"
    return f"{s // 60} 分钟"


def process_account(f, data, cf, args):
    at = data.get("accessToken")
    email = ((data.get("user") or {}).get("email")) or f
    acct = (data.get("account") or {}).get("id", "?")
    plan = (data.get("account") or {}).get("planType", "?")
    print(f"\n===== {email}  [plan={plan}] =====")

    # 0) 充值前快照
    try:
        u = _get(ENDPOINT_USAGE, at, cf)
        rl = u.get("rate_limit") or {}
        crd = u.get("credits") or {}
        bal = crd.get("balance")
        print(f"  当前: 已上限={rl.get('limit_reached')} "
              f"主窗口已用 {((rl.get('primary_window') or {}).get('used_percent'))}% "
              f"| credits 余额={bal}")
    except Exception as e:
        print(f"  [!] 快照失败（继续）: {e}")

    # 1) 计费国家/币种
    country, currency = args.country, args.currency
    if not country:
        try:
            me = _get("https://api.openai.com/v1/me", at, {})
            country = me.get("country") or "PH"
        except Exception:
            country = "PH"
    if not currency:
        try:
            sub = _get(f"https://chatgpt.com/backend-api/subscriptions?account_id={acct}",
                       at, cf)
            currency = sub.get("billing_currency") or "PHP"
        except Exception:
            currency = "PHP"
    print(f"  计费: {country} / {currency}")

    # 2) 折扣信息
    offer = None
    try:
        offer = (_get("https://chatgpt.com/backend-api/subscriptions/credits/discount-offer",
                      at, cf).get("offer") or {}).get("one_time") or {}
        print("  批量折扣: " + ", ".join(
            f">={t['minimum_quantity']}cr 减{t['percent_off']}%"
            for t in (offer.get("tiers") or [])))
    except Exception:
        pass

    if args.list:
        print("  （纯协议下 amount_per_credit 仅页面上下文返回；实际价格以建单后 amount_total 为准）")
        return

    q = args.quantity
    if q % QUANTITY_STEP != 0:
        print(f"  [!] 数量必须是 {QUANTITY_STEP} 的整数倍")
        return

    # 3) 建单(注意: entry_point 必须用 credit_purchase_modal ——
    #    codex_credit_purchase_modal 会路由到 oaics_ 内部结账, confirm 被服务端拒(400);
    #    credit_purchase_modal 路由到 cs_live_(Stripe 自管), 支付链可通)
    payload = {
        "checkout_ui_mode": "custom",
        "entry_point": "credit_purchase_modal",
        "credit_purchase_data": {"quantity": q, "unit": "credit", "account_id": acct},
        "billing_details": {"country": country, "currency": currency},
        "cancel_url": "https://chatgpt.com/settings/usage",
    }
    if not args.no_discount:
        payload["credit_purchase_data"]["discount_offer_id"] = "credit-volume-v1"
    d = _post(ENDPOINT_CHECKOUT, at, cf, payload)
    cs = d.get("checkout_session_id") or ""
    if not cs or d.get("tag") != "custom_checkout_session":
        raise RechargeError(f"建单失败: {json.dumps(d, ensure_ascii=False)[:400]}")
    print(f"  [建单 OK] quantity={q} credits | checkout_kind={d.get('checkout_kind')}")

    # 4) 金额校验
    sess = _get(f"https://chatgpt.com/backend-api/payments/checkout/openai_llc/{cs}",
                at, cf)
    total = ((sess.get("credit_payment_state") or {}).get("amount_total"))
    print(f"  checkout_session_id: {cs}")
    if total:
        print(f"  应付: {total/100:.2f} {currency}（{q} credits）"
              f"  status={sess.get('status')}")
    else:
        print(f"  session status={sess.get('status')} payment_status={sess.get('payment_status')}")
    print(f"  confirm_return_url: {d.get('confirm_return_url')}")
    print(f"  client_secret: {d.get('client_secret')}")
    print("  支付: 浏览器打开 confirm_return_url 完成 Stripe 支付"
          "（或接 us_taxfree_lib 同款纯协议 CT/confirm 流程）")


def main():
    ap = argparse.ArgumentParser(description="Codex credits 充值（纯协议建单）")
    ap.add_argument("paths", nargs="+", help="账号 json 文件或目录")
    ap.add_argument("--quantity", type=int, default=500, help="credits 数量（默认 500，步进 250）")
    ap.add_argument("--list", action="store_true", help="仅查快照/折扣，不建单")
    ap.add_argument("--country", default="", help="计费国家（默认自动探测）")
    ap.add_argument("--currency", default="", help="计费币种（默认自动探测）")
    ap.add_argument("--no-discount", action="store_true", help="不使用批量折扣 offer")
    ap.add_argument("--proxy", default="", help="指定出口代理")
    args = ap.parse_args()

    files = []
    for a in args.paths:
        if os.path.isdir(a):
            files += sorted(glob.glob(os.path.join(a, "*.json")))
        else:
            files.append(a)
    if not files:
        ap.print_help()
        sys.exit(1)

    # 先读第一个账号用于代理探测
    at0 = None
    for f in files:
        try:
            at0 = json.load(open(f, encoding="utf-8")).get("accessToken")
            if at0:
                break
        except Exception:
            continue
    proxy = args.proxy or (pick_proxy(at0) if at0 else None)
    if proxy:
        pc.ensure_proxy(proxy)
    else:
        pc.ensure_proxy("")
    print(f"[*] 出口代理: {proxy or '直连'}")
    cf = pc.get_cf_cookies()
    print(f"[*] CF cookie: {list(cf.keys())}")

    for f in files:
        try:
            data = json.load(open(f, encoding="utf-8"))
            if not data.get("accessToken"):
                raise RechargeError("缺少 accessToken")
            process_account(f, data, cf, args)
        except RechargeError as e:
            print(f"  ✗ {f}: {e}")
        except Exception as e:
            print(f"  ✗ {f}: 未预期异常 {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
