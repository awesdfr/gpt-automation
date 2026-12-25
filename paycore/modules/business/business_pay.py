#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Business（chatgptteamplan）真实支付验证：external cs_live_* → DPR 兜底链。

链路：refresh+sentinel → checkout(team_plan_data) → init → tax_region US AK
     → due 护栏 → confirm(卡) → requires_approval → approve → poll → 订阅/workspace 复核

卡经 stdin（--card -），不写盘、不回显；结果 JSON 不含卡号/cvc/PI secret。

用法：
  echo '卡号|MM/YY|cvc' | DPR_FRONT='' /opt/dpr/venv/bin/python scripts/business_pay.py \
      --card - --region eg --session sessions/account.json --expect-due 230000 \
      --team-json '{"workspace_name":"Business Research","price_interval":"month","seat_quantities":[{"seat_type":"default","quantity":2}]}'
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
sys.path.insert(0, BASE)
sys.path.insert(0, "/opt/dpr/菲区充值")
os.environ.setdefault("DPR_FRONT", "")

import business_price as BP   # noqa: E402  (pick_proxy / build_session / REGION)
import dpr_lib               # noqa: E402
from pure_pay import pure_post  # noqa: E402

EXPECTED_DUE = {              # 免税应付参考（标准×2 月付；实际护栏按 seat 构成计算）
    ("eg", "default", 2, "month"): 230000,
    ("ph", "default", 2, "month"): 290000,
    ("cl", "default", 2, "month"): 43200,
}


def log(msg: str) -> None:
    print(msg, flush=True)


def read_card(spec: str) -> dict:
    raw = sys.stdin.readline().strip() if spec == "-" else spec.strip()
    parts = [p.strip() for p in raw.split("|")]
    if len(parts) != 3:
        raise SystemExit("卡格式应为 卡号|MM/YY|cvc")
    cc, exp, cvc = parts
    mm, yy = exp.split("/")
    return {"number": cc.replace(" ", ""), "exp_month": int(mm),
            "exp_year": (2000 + int(yy)) if int(yy) < 100 else int(yy), "cvc": cvc}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--card", default="", help="卡号|MM/YY|cvc；'-' 从 stdin 读")
    ap.add_argument("--region", default="eg", choices=sorted(BP.REGION))
    ap.add_argument("--session", required=True)
    ap.add_argument("--plan-name", default="chatgptteamplan")
    ap.add_argument("--team-json", default=json.dumps({
        "workspace_name": "Business Research", "price_interval": "month",
        "seat_quantities": [{"seat_type": "default", "quantity": 2}]}))
    ap.add_argument("--bill-name", default="")
    ap.add_argument("--poll", type=int, default=60)
    ap.add_argument("--expect-due", type=int, default=0)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    team = json.loads(args.team_json)
    interval = str(team.get("price_interval") or "month")
    seat_quantities = team.get("seat_quantities") or []
    std = sum(int(s.get("quantity") or 0) for s in seat_quantities
              if str(s.get("seat_type")) == "default")
    pre = sum(int(s.get("quantity") or 0) for s in seat_quantities
              if str(s.get("seat_type")) == "prolite")
    STD_MONTH = {"ph": 145000, "eg": 115000, "cl": 21600}   # 标准席位月付单价（分）
    expected = args.expect_due
    if not expected and interval == "month" and args.region in STD_MONTH:
        # 高级席位（prolite）= 标准 × 5（三区实测）
        expected = std * STD_MONTH[args.region] + pre * 5 * STD_MONTH[args.region]
    country, currency, cur_l = BP.REGION[args.region]

    proxy, pool = BP.pick_proxy(args.region)
    if not proxy:
        log("[x] 无可用 %s 出口: %s" % (args.region.upper(), pool))
        return 4
    log("[net] pool=%s" % pool)
    acct, hdrs, cookie = BP.build_session(proxy, args.session)
    email = acct.get("user", {}).get("email", "")
    account_id = (acct.get("account") or {}).get("id", "")

    # ① 建单
    body = json.dumps({"entry_point": "all_plans_pricing_modal", "plan_name": args.plan_name,
                       "billing_details": {"country": country, "currency": currency},
                       "checkout_ui_mode": "custom", "team_plan_data": team}).encode()
    chdrs = dict(hdrs)
    chdrs["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
    chdrs["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
    st, txt = pure_post("https://chatgpt.com/backend-api/payments/checkout", chdrs, body, cookie)
    if st != 200:
        log("[x] 建单 HTTP %s %s" % (st, txt[:200]))
        return 1
    j = json.loads(txt)
    cs, pk = j["checkout_session_id"], j.get("publishable_key", "")
    family = "external" if cs.startswith(("cs_live_", "cs_test_")) else "internal"
    log("[①] cs=%s family=%s plan=%s info=%s" % (
        cs, family, j.get("plan_name"), json.dumps(j.get("info_by_stripe_line_item_id") or {})[:160]))
    if family != "external":
        log("[x] 非外部单（internal），本脚本只处理 DPR 兜底链；可用 oaics_processor 原生链")
        return 1

    # ② DPR：init → tax_region(US AK)
    sid = str(uuid.uuid4())
    init = dpr_lib.init_payment_page(cs, pk, sid, proxy=proxy)
    if init.get("_http_error") or not init.get("config_id"):
        log("[x] init 失败 %s %s" % (init.get("_http_error"), str(init.get("_body", ""))[:200]))
        return 1
    log("[②] init config_id=%s" % str(init.get("config_id"))[:24])
    tax_b = dpr_lib.BILLING_US
    due = dpr_lib.tax_region_mx(cs, pk, sid, proxy=proxy, billing=tax_b)
    log("[③] tax_region US-AK due=%s（预期 %s）" % (due, expected))
    if expected and due != expected:
        log("[x] due 护栏不通过，扣款前终止")
        return 1

    # ④ confirm（卡只进内存）
    card = read_card(args.card)
    conf = dpr_lib.build_confirm(cs, pk, card, email, sid, init["config_id"],
                                 init["init_checksum"], due, p1="",
                                 billing=tax_b, bill_name=args.bill_name or dpr_lib.random_bill_name())
    conf.pop("passive_captcha_token", None)
    resp = dpr_lib.do_confirm(cs, pk, conf, proxy=proxy)
    sa = resp.get("submission_attempt") or {}
    state = str(sa.get("state") or "")
    lpe = sa.get("last_payment_error") or {}
    pi = sa.get("payment_intent") or sa.get("payment_intent_data") or {}
    log("[④] confirm HTTP=%s state=%s code=%s decline=%s" % (
        resp.get("_http_error"), state, lpe.get("code", ""), lpe.get("decline_code", "")))
    log("     msg=%s" % str(lpe.get("message", ""))[:160])
    result = {
        "ts": time.strftime("%F %T"), "region": args.region, "plan_name": args.plan_name,
        "team_plan_data": team, "pool": pool, "cs": cs, "email": email, "due": due,
        "info_by_stripe_line_item_id": j.get("info_by_stripe_line_item_id"),
        "confirm": {"http_error": resp.get("_http_error"), "state": state,
                    "code": lpe.get("code", ""), "decline_code": lpe.get("decline_code", ""),
                    "message": str(lpe.get("message", ""))[:200],
                    "pi_id": pi.get("id", ""), "pi_status": pi.get("status", ""),
                    "amount": pi.get("amount", due), "currency": pi.get("currency", currency.lower())},
    }

    # ⑤ approve + poll（仅 requires_approval）
    poll_status, decl = state, lpe.get("decline_code", "")
    if state == "requires_approval":
        abody = json.dumps({"checkout_session_id": cs, "processor_entity": "openai_llc"}).encode()
        atxt = ""
        for _i in range(2):
            ast, atxt = pure_post("https://chatgpt.com/backend-api/payments/checkout/approve",
                                  hdrs, abody, cookie)
            log("[⑤] approve HTTP %s %s" % (ast, atxt[:120].replace("\n", " ")))
            if "approved" in atxt:
                break
        result["approve"] = {"http": ast, "raw": atxt[:160]}
        if "approved" in atxt:
            for i in range(max(1, args.poll // 5)):
                time.sleep(5)
                snap = dpr_lib.payment_page_snapshot(cs, pk, proxy=proxy)
                p = snap.get("payment_intent") or {}
                poll_status = str(p.get("status") or "")
                plpe = p.get("last_payment_error") or {}
                decl = str(plpe.get("decline_code") or "")
                log("  [poll %d] PI=%s code=%s decl=%s msg=%s" % (
                    i, poll_status, plpe.get("code", ""), decl, str(plpe.get("message", ""))[:80]))
                if poll_status == "requires_action":
                    next_action = p.get("next_action") or {}
                    verify = {
                        "ts": time.strftime("%F %T"), "region": args.region,
                        "plan_name": args.plan_name, "pi_id": p.get("id", ""),
                        "client_secret": p.get("client_secret", ""),
                        "action_type": str(next_action.get("type") or ""),
                        "next_action": next_action, "amount": p.get("amount"),
                        "currency": p.get("currency"), "checkout_session_id": cs,
                        "publishable_key": pk,
                    }
                    vdir = os.path.join(BASE, "verify")
                    os.makedirs(vdir, mode=0o700, exist_ok=True)
                    vpath = os.path.join(vdir, "business-%s-%s.json" % (
                        args.region, time.strftime("%Y%m%d-%H%M%S")))
                    fd = os.open(vpath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump(verify, fh, ensure_ascii=False, indent=2)
                    result["verification"] = {"pi_id": verify["pi_id"],
                                              "action_type": verify["action_type"], "saved": vpath}
                    log("[verify] requires_action type=%s pi=%s -> %s" % (
                        verify["action_type"], verify["pi_id"], vpath))
                if poll_status in ("succeeded", "requires_action", "requires_payment_method", "canceled"):
                    result["poll"] = {"status": poll_status, "code": plpe.get("code", ""),
                                      "decline_code": decl, "message": str(plpe.get("message", ""))[:200],
                                      "pi_id": p.get("id", ""), "amount": p.get("amount"),
                                      "currency": p.get("currency")}
                    break

    # ⑥ 成功则复核订阅 / workspace（best-effort）
    if poll_status == "succeeded":
        acct2, hdrs2, cookie2 = BP.build_session(proxy, args.session)
        h = dict(hdrs2)
        h["Accept"] = "application/json"
        aid = account_id or str((acct2.get("account") or {}).get("id") or "")
        import urllib.error
        import urllib.request

        def get_json(url: str):
            req = urllib.request.Request(url, headers=h, method="GET")
            try:
                with BP.pure_pay.open_request(req, BP.pure_pay._active_proxy(), timeout=45) as r:
                    return r.status, r.read().decode(errors="replace")
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode(errors="replace")
            except Exception as exc:  # noqa: BLE001
                return -1, "%s: %s" % (type(exc).__name__, exc)

        stt, bodyt = get_json("https://chatgpt.com/backend-api/me")
        result["me_http"] = stt
        try:
            me = json.loads(bodyt)
            orgs = ((me.get("orgs") or {}).get("data") or [])
            result["orgs"] = [{"id": o.get("id"), "title": o.get("title"),
                               "personal": o.get("personal"), "role": o.get("role")}
                              for o in orgs]
        except ValueError:
            result["me_body"] = bodyt[:300]
        if aid:
            sts, body_s = get_json(
                "https://chatgpt.com/backend-api/subscriptions?account_id=%s" % aid)
            result["subscriptions_http"] = sts
            try:
                sub = json.loads(body_s)
                result["subscription"] = {k: sub.get(k) for k in (
                    "plan_type", "is_active", "seats_in_use", "seats_entitled",
                    "seat_capacity", "subscription_plan", "business_maximum_seats")}
            except ValueError:
                result["subscription_body"] = body_s[:300]

    result["final_status"] = poll_status
    result["decline_code"] = decl
    out = args.out or os.path.join(BASE, "results", "business-pay-%s-%s.json" % (
        args.region, time.strftime("%Y%m%d-%H%M%S")))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump(result, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    os.chmod(out, 0o600)
    log("[save] %s" % out)
    log("=== 结果: state=%s decline=%s ===" % (poll_status, decl))
    return 0


if __name__ == "__main__":
    sys.exit(main())
