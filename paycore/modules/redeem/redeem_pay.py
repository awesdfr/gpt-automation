#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ChatGPT 兑换协议支付（GO / PLUS，含 PRO5 / PRO20 / PRO MAX）—— 外部 cs_live_* 单全链路。

链路：refresh + sentinel → 建单（direct_purchase_redirect + promo_code:''）
      → init → tax_region（免税）→ due 护栏 → confirm(卡)
      → requires_approval → approve → poll

用法：
    echo '卡号|MM/YY|cvc' | python redeem_pay.py \
        --plan go --region eg --session ./session.json --proxy 'http://user:pass@host:port'

- 卡经 stdin（--card -）一次性读取，不落盘、不回显。
- requires_action（hCaptcha/3DS）时把验证上下文写入 --verify-dir，
  由 verify_server.py 在本人浏览器完成；本脚本不含任何自动验证。
- 结果 JSON 不含卡号/CVV/PI secret。
- 仅处理 external（cs_live_* / cs_test_*）单；oaics_* 内部单不在本链路范围。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid

import dpr_lib
import openai_net as net

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

CHECKOUT_URL = "https://chatgpt.com/backend-api/payments/checkout"
APPROVE_URL = "https://chatgpt.com/backend-api/payments/checkout/approve"

# 兑换站套餐名 → OpenAI 后端 plan_name
PLAN_NAMES = {
    "go": "chatgptgoplan",
    "plus": "chatgptplusplan",
    "pro5": "chatgptprolite",
    "pro20": "chatgptpro",
    "promax": "chatgptpromax",
}

# 地区 →（建单国家, 币种, 默认免税账单地址）；US 需 US 出口 IP
REGIONS = {
    "ph": ("PH", "PHP", "mx"),   # PH：沿用生产的 MX CDMX 免税地址
    "eg": ("EG", "EGP", "us"),   # EG：US AK 免税
    "cl": ("CL", "CLP", "us"),   # CL：US AK 免税
    "us": ("US", "USD", "or"),   # US：OR 免税（2026-10-04 实测 AK/OR/DE/MT/NH 均 0 税）
}

# 免税应付（最小货币单位，扣款前硬护栏）；US 金额 2026-10-04 零成本探测实测
PRICES = {
    "go":    {"ph": (26786, "PHP"), "eg": (19298, "EGP"), "us": (800, "USD")},
    "plus":  {"ph": (98214, "PHP"), "us": (2000, "USD")},
    "pro5":  {"ph": (579464, "PHP"), "eg": (473684, "EGP"), "cl": (86365, "CLP"),
              "us": (10000, "USD")},
    "pro20": {"ph": (891964, "PHP"), "us": (20000, "USD")},
    "promax": {"ph": (2900893, "PHP"), "cl": (428563, "CLP"), "us": (50000, "USD")},
}

# --tax 可选的美国免税州（us = AK，兼容既有行为）
TAX_STATES = {"ak": "AK", "or": "OR", "de": "DE", "mt": "MT", "nh": "NH"}

ZERO_DECIMAL_CURRENCIES = {"CLP"}


def log(msg: str) -> None:
    print(msg, flush=True)


def read_card(spec: str) -> dict:
    """卡号|MM/YY|cvc → dict；卡只存在于进程内存。"""
    raw = sys.stdin.readline().strip() if spec == "-" else spec.strip()
    parts = [p.strip() for p in raw.split("|")]
    if len(parts) != 3:
        raise SystemExit("卡格式应为 卡号|MM/YY|cvc")
    number, expiry, cvc = parts
    try:
        month_s, year_s = expiry.split("/")
        month, year = int(month_s), int(year_s)
    except ValueError:
        raise SystemExit("有效期格式应为 MM/YY")
    number = number.replace(" ", "")
    if not (number.isdigit() and 12 <= len(number) <= 19):
        raise SystemExit("卡号格式无效")
    if not (1 <= month <= 12):
        raise SystemExit("有效期无效")
    if year < 100:
        year += 2000
    elif not (2000 <= year <= 2099):
        raise SystemExit("有效期无效")
    if not (cvc.isdigit() and 3 <= len(cvc) <= 4):
        raise SystemExit("CVV 格式无效")
    return {"number": number, "exp_month": month,
            "exp_year": year, "cvc": cvc}


def create_checkout(headers: dict, cookie: str, country: str, currency: str,
                    plan_name: str) -> tuple:
    """建单：direct_purchase_redirect + promo_code:''（压掉账户级首月免费促销）。"""
    body = json.dumps({
        "entry_point": "direct_purchase_redirect",
        "plan_name": plan_name,
        "billing_details": {"country": country, "currency": currency,
                            "shouldUsePaidSubscriptionBillingCurrency": True},
        "checkout_ui_mode": "custom",
        "promo_code": "",
    }).encode()
    headers = dict(headers)
    headers["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
    headers["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
    status, text = net.pure_post(CHECKOUT_URL, headers, body, cookie)
    if status != 200:
        raise SystemExit(f"建单失败 HTTP {status}: {text[:200]}")
    data = json.loads(text)
    return data["checkout_session_id"], data.get("publishable_key", ""), data


def approve(headers: dict, cookie: str, cs: str) -> str:
    """POST approve；非权威应答重发一次（吸收瞬时抖动），权威拒绝不重发。"""
    body = json.dumps({"checkout_session_id": cs,
                       "processor_entity": "openai_llc"}).encode()
    text = ""
    for _ in range(2):
        status, text = net.pure_post(APPROVE_URL, headers, body, cookie)
        log(f"[approve] HTTP {status} {text[:120].replace(chr(10), ' ')}")
        if "approved" in text:
            break
        if status == 200 and '"result"' in text:
            break  # 结构化权威拒绝（如 subscription_limit）：终态，不再重发
    return text


def poll_payment(cs: str, pk: str, seconds: int, proxy: str) -> tuple:
    """轮询 PI 终态。返回 (status, decline_code, last_error, intent)。"""
    interval = 5
    rounds = max(1, seconds // interval)
    status, decline, last_error, intent = "timeout", "", {}, {}
    for i in range(rounds):
        time.sleep(interval)
        snapshot = dpr_lib.payment_page_snapshot(cs, pk, proxy=proxy)
        intent = snapshot.get("payment_intent") or {}
        status = str(intent.get("status") or "")
        last_error = intent.get("last_payment_error") or {}
        decline = str(last_error.get("decline_code") or "")
        log(f"  [poll {i}] PI={status} code={last_error.get('code', '')} "
            f"decline={decline} msg={str(last_error.get('message', ''))[:80]}")
        if status in ("succeeded", "requires_action",
                      "requires_payment_method", "canceled"):
            break
    return status, decline, last_error, intent


def save_verify_context(plan: str, region: str, plan_name: str, intent: dict,
                        cs: str, pk: str, verify_dir: str) -> dict | None:
    """requires_action → 把 Stripe handleNextAction 上下文落盘（0600）。"""
    secret = str(intent.get("client_secret") or "")
    pi_id = str(intent.get("id") or "")
    if not (secret and pi_id):
        return None
    verify = {
        "ts": time.strftime("%F %T"), "plan": plan, "region": region,
        "plan_name": plan_name, "pi_id": pi_id, "client_secret": secret,
        "action_type": str((intent.get("next_action") or {}).get("type") or ""),
        "next_action": intent.get("next_action") or {},
        "amount": intent.get("amount"), "currency": intent.get("currency"),
        "checkout_session_id": cs, "publishable_key": pk,
    }
    os.makedirs(verify_dir, mode=0o700, exist_ok=True)
    path = os.path.join(verify_dir, "%s-%s-%s.json" % (
        plan, region, time.strftime("%Y%m%d-%H%M%S")))
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(verify, fh, ensure_ascii=False, indent=2)
    os.chmod(path, 0o600)
    log(f"[verify] requires_action type={verify['action_type']} -> {path}")
    return {"pi_id": pi_id, "action_type": verify["action_type"], "saved": path}


def main() -> int:
    parser = argparse.ArgumentParser(description="ChatGPT 兑换协议支付（GO/PLUS 等）")
    parser.add_argument("--card", default="-", help="卡号|MM/YY|cvc；'-' 从 stdin 读")
    parser.add_argument("--plan", default="go", choices=sorted(PLAN_NAMES))
    parser.add_argument("--region", default="ph", choices=sorted(REGIONS))
    parser.add_argument("--session", required=True, help="OpenAI 会话 JSON 路径")
    parser.add_argument("--proxy", default=os.environ.get("REDEEM_PROXY", ""),
                        help="出口代理（国家需与 --region 一致；或设 REDEEM_PROXY）")
    parser.add_argument("--tax", default=None,
                        choices=["mx", "us", *TAX_STATES],
                        help="免税账单地址；默认按地区（ph→mx，eg/cl→us(AK)，us→or）")
    parser.add_argument("--bill-name", default="", help="账单姓名；默认随机小写串")
    parser.add_argument("--poll", type=int, default=60, help="轮询秒数")
    parser.add_argument("--expect-due", type=int, default=0,
                        help="覆盖 due 护栏值（默认取内置金额表）")
    parser.add_argument("--out", default="")
    parser.add_argument("--verify-dir", default="./verify")
    args = parser.parse_args()

    plan, region = args.plan, args.region
    if region not in PRICES[plan]:
        parser.error(f"套餐 {plan} 未登记地区 {region}；可选：{sorted(PRICES[plan])}")
    default_due, currency = PRICES[plan][region]
    expected = args.expect_due or default_due
    country, _, default_tax = REGIONS[region]
    tax_mode = args.tax or default_tax
    if tax_mode == "mx":
        billing = dpr_lib.BILLING_MX
    elif tax_mode in TAX_STATES:
        billing = dpr_lib.BILLING_US_TAXFREE[TAX_STATES[tax_mode]]
    else:  # "us" → AK（兼容旧参数）
        billing = dpr_lib.BILLING_US
    plan_name = PLAN_NAMES[plan]

    net.use_proxy(args.proxy)

    # ① 会话：refresh + sentinel
    account = json.load(open(args.session, encoding="utf-8"))
    for _ in range(3):
        account = net.refresh_session(account)
    headers, cookie = net.build_account_env(account)
    headers = net.rotate_sentinel(headers, cookie)

    # ② 建单（必须为 external cs_live_* 单）
    cs, pk, created = create_checkout(headers, cookie, country, currency, plan_name)
    family = "external" if cs.startswith(("cs_live_", "cs_test_")) else "internal"
    log(f"[checkout] cs={cs} family={family} plan={created.get('plan_name')}")
    if family != "external":
        log("[x] 非外部单（oaics_* internal），本链路不处理；请在站点侧走内部单链路")
        return 1

    # ③ DPR：init → tax_region 免税
    stripe_js_id = str(uuid.uuid4())
    init = dpr_lib.init_payment_page(cs, pk, stripe_js_id, proxy=args.proxy)
    if not init.get("config_id"):
        raw = init.get("raw") or {}
        log(f"[x] init 失败 {raw.get('_http_error')} {str(raw.get('_body', ''))[:200]}")
        return 1
    log(f"[init] config_id={str(init.get('config_id'))[:24]}")
    due = dpr_lib.tax_region_mx(cs, pk, stripe_js_id, proxy=args.proxy, billing=billing)
    log(f"[tax_region] {tax_mode.upper()} due={due}（预期 {expected} / {currency}）")
    if expected and due != expected:
        log("[x] due 护栏不通过，扣款前终止")
        return 1

    # ④ confirm（卡只进内存）
    card = read_card(args.card)
    confirm_data = dpr_lib.build_confirm(
        cs, pk, card, account.get("user", {}).get("email", ""), stripe_js_id,
        init["config_id"], init["init_checksum"], due, p1="",
        billing=billing,
        bill_name=args.bill_name or dpr_lib.random_bill_name())
    confirm_data.pop("passive_captcha_token", None)
    response = dpr_lib.do_confirm(cs, pk, confirm_data, proxy=args.proxy)
    attempt = response.get("submission_attempt") or {}
    state = str(attempt.get("state") or "")
    error = attempt.get("last_payment_error") or {}
    intent = attempt.get("payment_intent") or attempt.get("payment_intent_data") or {}
    log(f"[confirm] HTTP={response.get('_http_error')} state={state} "
        f"code={error.get('code', '')} decline={error.get('decline_code', '')}")
    log(f"          msg={str(error.get('message', ''))[:160]}")

    result = {
        "ts": time.strftime("%F %T"), "plan": plan, "region": region,
        "plan_name": plan_name, "checkout_session_id": cs,
        "due": due, "currency": currency, "tax_region": tax_mode,
        "confirm": {"http_error": response.get("_http_error"), "state": state,
                    "code": error.get("code", ""),
                    "decline_code": error.get("decline_code", ""),
                    "message": str(error.get("message", ""))[:200],
                    "pi_id": intent.get("id", ""),
                    "pi_status": intent.get("status", ""),
                    "amount": intent.get("amount", due)},
    }

    # ⑤ approve + poll（仅 requires_approval）
    poll_status, decline = state, str(error.get("decline_code") or "")
    if state == "requires_action":
        saved = save_verify_context(plan, region, plan_name, intent, cs, pk,
                                    args.verify_dir)
        if saved:
            result["verification"] = saved
    if state == "requires_approval":
        result["approve"] = {"raw": approve(headers, cookie, cs)[:160]}
        poll_status, decline, last_error, intent = poll_payment(
            cs, pk, args.poll, args.proxy)
        if poll_status == "requires_action":
            saved = save_verify_context(plan, region, plan_name, intent, cs, pk,
                                        args.verify_dir)
            if saved:
                result["verification"] = saved
        result["poll"] = {
            "status": poll_status, "code": last_error.get("code", ""),
            "decline_code": decline,
            "message": str(last_error.get("message", ""))[:200],
            "pi_id": intent.get("id", ""),
            "amount": intent.get("amount"), "currency": intent.get("currency")}

    result["final_status"] = poll_status
    result["decline_code"] = decline
    if poll_status in ("succeeded", "requires_payment_method", "canceled"):
        result["payment_done"] = True

    out = args.out or os.path.join("results", "redeem-%s-%s-%s.json" % (
        plan, region, time.strftime("%Y%m%d-%H%M%S")))
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
    os.chmod(out, 0o600)
    log(f"[save] {out}")
    log(f"=== 结果: plan={plan}/{region} state={poll_status} decline={decline} ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
