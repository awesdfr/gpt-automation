#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Codex credits 纯协议支付探针（无浏览器）

链路（对齐生产订阅纯协议链 dpr_processor + dpr_lib）:
  ① POST /backend-api/payments/checkout   (credit_purchase_modal -> cs_live_*)
  ② POST api.stripe.com/v1/payment_pages/{cs}/init
  ③ POST api.stripe.com/v1/payment_pages/{cs}         (tax_region = PH 账单 -> due)
  ④ POST api.stripe.com/v1/payment_pages/{cs}/confirm (build_confirm 模板, 无 passive_captcha)
  ⑤ POST /backend-api/payments/checkout/approve       (requires_approval 时)
  ⑥ GET  api.stripe.com/v1/payment_pages/{cs}         (轮询 PI 终态)

出口: 运行时注入的 PH 家宽代理(http 认证), ChatGPT 与 Stripe 同 IP。

用法:
  python codex_pure_pay.py 账号.json "卡号|MMYY|cvc" [--quantity 500] [--out 结果json]

币种校准(不支付):
  python codex_pure_pay.py 账号.json "卡号|MMYY|cvc" --currency USD --quote
  # 打印该账号结算币种的 checkout amount_total 与单 credit 最小单位，
  # 用于把新币种写进站/处理器的 CODEX_CREDIT_UNIT_PRICES_MINOR 表。
"""
import argparse
import json
import os
import sys
import time
import urllib.parse
import uuid

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
# 共享运行库（本包布局：<根>/05-共享运行库；原仓库布局：菲区充值）
_DPR = os.environ.get("DPR_MODULE_DIR") or os.path.join(_ROOT, "05-共享运行库")
if not os.path.isdir(_DPR):
    _DPR = os.path.join(_ROOT, "菲区充值")
for _p in (_DPR, _ROOT, _HERE):
    if _p not in sys.path:
        sys.path.insert(0, _P := _p)

import dpr_lib  # noqa: E402
import pure_pay  # noqa: E402

CHECKOUT_PATH = "/backend-api/payments/checkout"
CHECKOUT_URL = "https://chatgpt.com" + CHECKOUT_PATH
APPROVE_URL = "https://chatgpt.com/backend-api/payments/checkout/approve"
USAGE_URL = "https://chatgpt.com/backend-api/wham/usage"

# PH 账单（测试用固定档案；持卡人名可经 CODEX_BILL_NAME 覆盖）
BILL_NAME = os.environ.get("CODEX_BILL_NAME", "Card Holder")
BILLING_PH = {
    "name": BILL_NAME,
    "line1": "120 4th St",
    "city": "Manila",
    "state": "",
    "postal_code": "1000",
    "country": "PH",
}

# 出口代理：全部经环境变量注入，仓库不保存任何供应商主机/账号/密码。
#   1) CODEX_PROXY 直接给完整 URL（http://user:pass@host:port）
#   2) 或 CODEX_PROXY_HOST/PORT + CODEX_PROXY_USER_TEMPLATE + CODEX_PROXY_PASS
PROXY_URL = os.environ.get("CODEX_PROXY", "")
PROXY_HOST = os.environ.get("CODEX_PROXY_HOST", "")
PROXY_PORT = int(os.environ.get("CODEX_PROXY_PORT", "0") or 0)
PROXY_USER_TPL = os.environ.get("CODEX_PROXY_USER_TEMPLATE", "")
PROXY_PASS = os.environ.get("CODEX_PROXY_PASS", "")


def make_proxy() -> str:
    if PROXY_URL:
        return PROXY_URL
    if not (PROXY_HOST and PROXY_PORT and PROXY_USER_TPL and PROXY_PASS):
        raise SystemExit("缺少出口代理配置：设置 CODEX_PROXY 或 CODEX_PROXY_* 环境变量")
    sid = f"p{int(time.time())}{os.getpid() % 100}"
    user = PROXY_USER_TPL.format(s=sid)
    return f"http://{urllib.parse.quote(user)}:{PROXY_PASS}@{PROXY_HOST}:{PROXY_PORT}"


def step(msg: str) -> None:
    print(f"\n=== {msg} ===", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("account", help="账号 session json")
    ap.add_argument("card", help="卡号|MMYY|cvc")
    ap.add_argument("--quantity", type=int, default=500)
    ap.add_argument("--out", default="", help="结果 json 落盘路径")
    ap.add_argument("--dry", action="store_true", help="建单+金额后停止, 不 confirm")
    ap.add_argument("--bill-country", default="PH", help="建单 billing country(默认 PH; 免税候选 US)")
    ap.add_argument("--currency", default="PHP", help="建单币种(跟随账号 billing_currency; 校准用)")
    ap.add_argument("--tax-country", default="", help="tax_region 国家(默认=账单国)")
    ap.add_argument("--tax-state", default="", help="tax_region 州(免税州如 DE/AK/NH/MT/OR)")
    ap.add_argument("--tax-zip", default="", help="tax_region 邮编")
    ap.add_argument("--tax-city", default="", help="tax_region 城市")
    ap.add_argument("--tax-line1", default="", help="tax_region 街道")
    ap.add_argument("--stop-at-tax", action="store_true", help="tax_region 后停止(免税探针, 不 confirm)")
    ap.add_argument("--quote", action="store_true", help="只建单并读 amount_total(币种校准, 不 init/不支付)")
    args = ap.parse_args()

    acct = json.load(open(args.account, encoding="utf-8"))
    email = (acct.get("user") or {}).get("email", "")
    account_id = (acct.get("account") or {}).get("id", "")
    if not email or not account_id:
        print("✗ 账号 json 缺 user.email / account.id")
        return 1
    cc_spec = [p.strip() for p in args.card.split("|")]
    if len(cc_spec) != 3:
        print("✗ 卡参数需 卡号|MMYY|cvc")
        return 1
    number = cc_spec[0].replace(" ", "")
    mm, yy = cc_spec[1].split("/")
    card = {"number": number, "exp_month": int(mm),
            "exp_year": 2000 + int(yy) if int(yy) < 100 else int(yy), "cvc": cc_spec[2]}
    q = args.quantity
    if q % 250 or not 250 <= q <= 250_000:
        print("✗ quantity 必须 250~250000 步进 250")
        return 1

    proxy = make_proxy()
    plan_type = (acct.get("account") or {}).get("planType", "?")
    print(f"[*] 账号 {email} {plan_type} | quantity={q} | 出口=已注入代理", flush=True)
    pure_pay.bind_proxy(proxy)
    dpr_lib.FRONT = proxy

    # 0) AT 有效性探测(401 -> 纯协议续期换发)
    hdrs, cookie = pure_pay.build_account_env(acct)
    hdrs = pure_pay._rotate_sentinel(hdrs, cookie)
    hdrs["Cookie"] = cookie
    try:
        req = dpr_lib.opener(proxy)
        usage = req.open(
            urllib.request.Request(USAGE_URL, headers={
                "Authorization": f"Bearer {acct['accessToken']}",
                "Cookie": cookie, "User-Agent": pure_pay.UA,
                "Accept": "application/json"}), timeout=25)
        pre = json.loads(usage.read().decode())
        crd = pre.get("credits") or {}
        print(f"[0] 充值前快照: credits balance={crd.get('balance')} "
              f"has_credits={crd.get('has_credits')}", flush=True)
    except Exception as e:
        code = getattr(e, "code", None)
        print(f"[0] usage 探测失败 http={code} -> {str(e)[:150]}", flush=True)
        if code == 401:
            print("[0] AT 过期, 纯协议续期…", flush=True)
            acct = pure_pay.refresh_session(acct)
            hdrs, cookie = pure_pay.build_account_env(acct)
            hdrs = pure_pay._rotate_sentinel(hdrs, cookie)
            hdrs["Cookie"] = cookie

    # ① 建单(credit_purchase_modal -> cs_live; 与生产 codex 处理器同 body)
    step("① checkout 建单")
    hdrs["X-OpenAI-Target-Path"] = CHECKOUT_PATH
    hdrs["X-OpenAI-Target-Route"] = CHECKOUT_PATH
    body = {
        "checkout_ui_mode": "custom",
        "entry_point": "credit_purchase_modal",
        "credit_purchase_data": {"quantity": q, "unit": "credit", "account_id": account_id},
        "billing_details": {"country": args.bill_country, "currency": args.currency.upper()},
        "cancel_url": "https://chatgpt.com/settings/usage",
    }
    st, txt = pure_pay.pure_post(CHECKOUT_URL, hdrs, json.dumps(body).encode(), cookie)
    if st != 200:
        print(f"✗ 建单 HTTP {st}: {txt[:300]}", flush=True)
        return 2
    created = json.loads(txt)
    cs = created.get("checkout_session_id") or ""
    pk = created.get("publishable_key") or ""
    if not cs.startswith("cs_live_"):
        print(f"✗ 非 cs_live 会话: {txt[:400]}", flush=True)
        return 2
    print(f"[1] cs_live={cs}", flush=True)
    print(f"[1] publishable_key={pk[:40]}...  confirm_return_url={created.get('confirm_return_url')}", flush=True)

    if args.quote:
        # 币种校准探针：只读取 checkout 的 amount_total（最小货币单位），
        # 不 init、不 confirm、不提交卡。
        quote_url = ("https://chatgpt.com/backend-api/payments/checkout/openai_llc/"
                     + urllib.parse.quote(cs, safe="") + "?payment_state_source=live")
        try:
            with dpr_lib.opener(proxy).open(
                urllib.request.Request(quote_url, headers=dict(hdrs)), timeout=30,
            ) as response:
                quote = json.loads(response.read().decode())
        except Exception as exc:
            print(f"✗ 读取 amount_total 失败: {type(exc).__name__}", flush=True)
            return 3
        total = ((quote.get("credit_payment_state") or {}).get("amount_total"))
        if isinstance(total, bool) or not isinstance(total, int) or total <= 0:
            print(f"✗ 未读到有效 amount_total: {json.dumps(quote, ensure_ascii=False)[:300]}", flush=True)
            return 3
        print(f"[quote] currency={args.currency.upper()} quantity={q} amount_total={total} "
              f"unit_minor={total / q:g}", flush=True)
        return 0

    if args.dry:
        print("[dry] 建单成功, 停止(未支付)", flush=True)
        return 0

    sid = uuid.uuid4().hex
    # ② init
    step("② payment_pages init")
    init = dpr_lib.init_payment_page(cs, pk, sid, proxy=None)
    if not init.get("config_id"):
        print(f"✗ init 失败: {json.dumps(init.get('raw') or init, ensure_ascii=False)[:400]}", flush=True)
        return 3
    print(f"[2] config_id={init['config_id'][:40]}... init_checksum={init['init_checksum'][:40]}...", flush=True)

    # ③ tax_region(默认 PH -> 12% VAT; 免税: --tax-country US --tax-state DE/AK 等)
    tax_country = args.tax_country or args.bill_country
    tax_state = args.tax_state or ""
    tax_zip = args.tax_zip or ("1000" if tax_country == "PH" else "")
    tax_city = args.tax_city or ("Manila" if tax_country == "PH" else "")
    tax_line1 = args.tax_line1 or "120 4th St"
    step(f"③ tax_region {tax_country}/{tax_state or '-'}")
    tax_body = {
        "eid": "NA", "key": pk,
        "tax_region[country]": tax_country,
        "tax_region[postal_code]": tax_zip,
        "tax_region[line1]": tax_line1,
        "tax_region[city]": tax_city,
    }
    if tax_state:
        tax_body["tax_region[state]"] = tax_state
    tax_body.update({
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": "elements_session_placeholder",
        "elements_session_client[stripe_js_id]": sid,
        "elements_session_client[locale]": "ms",
    })
    tax = dpr_lib.stripe_form(f"{dpr_lib.STRIPE}/payment_pages/{cs}", tax_body, proxy=None)
    ts = tax.get("total_summary") or {}
    due = ts.get("due")
    if due is None:
        due = tax.get("amount_total")
    if due is None:
        print(f"✗ tax_region 无 due: {json.dumps(tax, ensure_ascii=False)[:400]}", flush=True)
        return 3
    print(f"[3] {tax_country} tax_region -> due={due} ({due/100:.2f} PHP)", flush=True)
    if args.stop_at_tax:
        print("[stop-at-tax] 探针结束(未支付)", flush=True)
        return 0

    # ④ confirm(完整页面模板; 生产已去掉 passive_captcha_token)
    # 卡 billing 地址: 免税时需与 tax_region 同国(否则 Stripe 按卡地址重新计税 -> PH 12% VAT)
    card_billing = {
        "name": BILL_NAME,
        "line1": tax_line1, "city": tax_city,
        "state": tax_state, "postal_code": tax_zip,
        "country": tax_country,
    }
    step("④ payment_pages confirm")
    conf = dpr_lib.build_confirm(cs, pk, card, email, sid,
                                 init["config_id"], init["init_checksum"], int(due), "",
                                 billing=card_billing)
    conf.pop("passive_captcha_token", None)
    resp = dpr_lib.do_confirm(cs, pk, conf, proxy=None)
    if resp.get("_http_error"):
        print(f"✗ confirm HTTP {resp['_http_error']}: {resp.get('_body', '')[:400]}", flush=True)
        return 4
    sa = resp.get("submission_attempt") or {}
    state = str(sa.get("state") or "")
    lpe = (sa.get("last_payment_error") or {})
    print(f"[4] submission_attempt.state={state}  decline_code={lpe.get('decline_code') or lpe.get('code') or '-'}",
          flush=True)
    if state == "succeeded":
        print("★ confirm 即 succeeded —— 已支付?", flush=True)
        pi = resp.get("payment_intent") or {}
        print(f"[4] PI status={pi.get('status')}", flush=True)
    elif state == "requires_approval":
        print("[4] 需要 approve", flush=True)
        # ⑤ approve(与生产 dpr_processor 相同: rotate 过的 headers + cookie)
        step("⑤ checkout approve")
        abody = json.dumps({"checkout_session_id": cs, "processor_entity": "openai_llc"}).encode()
        st2, txt2 = pure_pay.pure_post(APPROVE_URL, hdrs, abody, cookie)
        if "approved" not in txt2:
            st2, txt2 = pure_pay.pure_post(APPROVE_URL, hdrs, abody, cookie)
        print(f"[5] approve HTTP {st2}: {txt2[:200]}", flush=True)
        if "approved" not in txt2:
            print("✗ approve 未通过", flush=True)
            return 5
        # ⑥ poll PI
        step("⑥ poll payment_pages")
        pi_state, decline, extra = dpr_lib.poll_payment_page(cs, pk, seconds=90, quiet=False, proxy=None)
        print(f"[6] PI state={pi_state} decline={decline}", flush=True)
        outcome = {"state": pi_state, "decline": decline}
    elif state == "requires_action":
        print("⚠ requires_action(3DS) —— 纯协议无法完成挑战", flush=True)
        outcome = {"state": state, "decline": ""}
    elif state == "requires_payment_method":
        print(f"✗ requires_payment_method: {json.dumps(lpe, ensure_ascii=False)[:300]}", flush=True)
        outcome = {"state": state, "decline": lpe.get("decline_code") or lpe.get("code") or ""}
    else:
        # 未知状态/400: 打印响应供诊断(截断, 不含卡)
        print(f"✗ 未知 confirm 状态: {json.dumps(resp, ensure_ascii=False)[:600]}", flush=True)
        outcome = {"state": state or "unknown", "decline": "", "raw": json.dumps(resp, ensure_ascii=False)[:600]}

    amount = due / 100
    outcome.update({"cs": cs, "quantity": q, "amount_php": amount,
                    "currency": args.currency.upper(),
                    "email": email, "plan": plan_type, "proxy": "egress"})
    print("\n==== 结果 ====", flush=True)
    print(json.dumps(outcome, ensure_ascii=False, indent=1), flush=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(outcome, f, ensure_ascii=False, indent=1)
        print(f"[*] 结果已写 {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
