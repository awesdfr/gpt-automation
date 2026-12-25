#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ChatGPT 订阅纯协议升级（Plus/Go → Pro5/Pro20 补差价）一条命令。

链路（全部实证，详见仓库 DOC/OPERATIONS.md）：
  ① GET  /backend-api/subscriptions                       订阅现状
  ② GET  /backend-api/subscriptions/update/preview        差价预览（0 成本，硬停校验）
  ③ [可选] SetupIntent 绑卡（POST /payments/payment_method → /v1/setup_intents/{id}/confirm）
     POST /backend-api/payments/payment_method/default    官方设默认卡
  ④ POST /backend-api/subscriptions/renew                 will_renew=false 时恢复续费
  ⑤ POST /backend-api/subscriptions/update                扣默认卡补差价（可带 payment_method_id）
  ⑥ requires_action → Stripe.js 3DS（upgrade_3ds.py，浏览器）；失败 → cancel_pending + 拒付码分类
  ⑦ GET  /backend-api/subscriptions 轮询确认 plan 切换

用法（研究 VPS）：
  # 0 成本预演（只预览差价）
  /opt/dpr/venv/bin/python upgrade_pure.py --session 账号.json --plan pro20

  # 真实升级：默认卡已就绪
  /opt/dpr/venv/bin/python upgrade_pure.py --session 账号.json --plan pro20 --confirm --auto-3ds

  # 绑新卡 + 设默认 + 升级（一条命令）
  /opt/dpr/venv/bin/python upgrade_pure.py --session 账号.json --plan pro20 --confirm \
      --card "卡号|MM/YY|cvc" --auto-3ds

  # 指定已绑卡
  /opt/dpr/venv/bin/python upgrade_pure.py --session 账号.json --plan pro20 --confirm --pm pm_xxx
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import upgrade_lib as ul  # noqa: E402

MASK_PREFIX = 8


def mask(v: str) -> str:
    s = str(v or "")
    if len(s) <= 12:
        return s
    return s[:MASK_PREFIX] + "…" + s[-4:]


def yuan(v) -> str:
    try:
        return f"{int(v) / 100:,.2f}"
    except (TypeError, ValueError):
        return "?"


def run_3ds(client_secret: str, out_path: str, proxy: str = "", timeout: int = 90) -> dict:
    """调 upgrade_3ds.py（Playwright + Chrome）完成 3DS；返回其 out JSON。"""
    script = os.path.join(HERE, "upgrade_3ds.py")
    if not os.path.isfile(script):
        print("[3ds] 缺少 upgrade_3ds.py（浏览器认证脚本）——请手动完成认证")
        return {}
    cmd = [sys.executable, script, "--client-secret", client_secret,
           "--timeout", str(timeout), "--out", out_path]
    if proxy:
        cmd += ["--proxy", proxy]
    if not os.environ.get("DISPLAY") and shutil.which("xvfb-run"):
        cmd = ["xvfb-run", "-a"] + cmd
    print("[3ds] 运行浏览器 3DS（Stripe.js handleNextAction）…")
    # Never accept a stale result file when the child fails before writing.
    try:
        os.remove(out_path)
    except OSError:
        pass
    completed = subprocess.run(cmd, check=False)
    if completed.returncode not in (0, 2):
        print(f"[3ds] 子进程异常退出: code={completed.returncode}")
        return {}
    try:
        with open(out_path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return {}


def prepare_card(client: ul.UpgradeClient, args) -> tuple[str, str]:
    """准备支付方式。返回 (pm_id, 来源标签)。"""
    # 目标：绑新卡 / 指定 pm / 默认卡
    if args.card:
        card = ul.parse_card_spec(args.card)
        print(f"[3/6] 绑卡：{card['number'][:6]}…{card['number'][-4:]} / {card['exp_month']}/{card['exp_year']}")
        d = client.create_setup_intent()
        seti_cs = d.get("client_secret") or d.get("setup_intent_client_secret") or ""
        if not seti_cs:
            raise ul.UpgradeError(f"创建 SetupIntent 失败: {json.dumps(d, ensure_ascii=False)[:200]}")
        try:
            bi = client.billing_info() if args.billing == "account" else None
        except ul.UpgradeError:
            bi = None
        billing = ul.build_billing(args.billing, bi, args.bill_name)
        print(f"[3/6] 账单地址: {billing['country']}/{billing['state']} {billing['postal_code']} | 持卡人名: {billing['name']}")
        r = client.confirm_setup_intent(seti_cs, card, billing)
        status = r.get("status", "")
        err = r.get("error") or {}
        pm_raw = r.get("payment_method") or {}
        pm = pm_raw.get("id") if isinstance(pm_raw, dict) else (pm_raw or "")
        print(f"[3/6] SetupIntent: status={status} err={err.get('code','')}")
        if status == "requires_action":
            na = (r.get("next_action") or {})
            hc = na.get("hcaptcha_challenge") or {}
            sitekey = hc.get("site_key") or hc.get("sitekey") or ul.SITEKEY_PASSIVE
            rqdata = hc.get("rqdata") or ""
            print(f"[3/6] 需要 hCaptcha（sitekey={sitekey} rqdata={len(rqdata)}B）")
            if not args.captcha:
                raise ul.UpgradeError("绑卡需人机挑战：加 --captcha 用 2captcha 完成（$）")
            token, tag = ul.solve_hcaptcha_2cap(args.config, sitekey, rqdata)
            print(f"[3/6] 2captcha: {tag} token_len={len(token)}")
            if not token:
                raise ul.UpgradeError("2captcha 未取得 token")
            v = client.verify_setup_challenge(seti_cs, token)
            print(f"[3/6] verify_challenge: {v.get('status')}")
            if v.get("status") != "succeeded":
                raise ul.UpgradeError(f"绑卡挑战未通过: {json.dumps(v, ensure_ascii=False)[:200]}")
        elif status != "succeeded":
            raise ul.UpgradeError(f"绑卡失败: status={status} err={err.get('message','')[:120]}")
        if not pm:
            raise ul.UpgradeError("绑卡成功但未拿到 payment_method id")
        if args.set_default in ("auto", "yes"):
            r2 = client.set_default(pm)
            print(f"[3/6] 设默认卡: {json.dumps(r2, ensure_ascii=False)[:80]}")
        return pm, "new-card"

    pms = client.payment_methods()
    default_pm = pms.get("default_payment_method_id") or ""
    if args.pm:
        pm = args.pm
        found = any(p.get("id") == pm for p in (pms.get("payment_methods") or []))
        print(f"[3/6] 使用指定卡: {mask(pm)}{'' if found else '（⚠ 不在已存卡列表）'}")
    else:
        pm = default_pm
        if not pm:
            raise ul.UpgradeError("账号无默认卡：用 --card 绑新卡或 --pm 指定")
        print(f"[3/6] 使用默认卡: {mask(pm)}")
    if args.set_default == "yes" and pm != default_pm:
        r2 = client.set_default(pm)
        print(f"[3/6] 设默认卡: {json.dumps(r2, ensure_ascii=False)[:80]}")
    return pm, "existing"


def main() -> int:
    ap = argparse.ArgumentParser(description="ChatGPT 订阅纯协议升级（默认 dry-run）")
    ap.add_argument("--session", required=True, help="账号 session JSON")
    ap.add_argument("--plan", default="pro5", choices=sorted(ul.PLAN_API.keys()),
                    help="目标档：go / plus / pro5 / pro20")
    ap.add_argument("--confirm", action="store_true", help="真实提交（扣款）；缺省只预览")
    ap.add_argument("--card", default="", help='绑新卡："卡号|MM/YY|cvc"')
    ap.add_argument("--card-file", default="", help="从仅限后台的临时文件读取卡信息")
    ap.add_argument("--pm", default="", help="指定已绑卡 payment_method_id")
    ap.add_argument("--set-default", default="auto", choices=["auto", "yes", "no"],
                    help="设默认卡策略（auto=绑新卡后设；yes=用指定卡时也设；no=不改）")
    ap.add_argument("--billing", default="ak", choices=["ak", "account", "ph"],
                    help="绑卡账单地址：ak=美国免税州（默认，Juneau AK 99801）/ account=账号账单地址 / ph=Manila")
    ap.add_argument("--bill-name", default="", help="账单持卡人名（缺省随机生成）")
    ap.add_argument("--captcha", action="store_true", help="绑卡遇 hCaptcha 时 2captcha 解（$）")
    ap.add_argument("--auto-3ds", action="store_true", help="requires_action 时自动完成 3DS（浏览器）")
    ap.add_argument("--keep-renew", action="store_true",
                    help="升级/流程后不取消自动续费（默认会取消，双条件确认）")
    ap.add_argument("--cancel-renew-only", action="store_true", help="只取消自动续费并确认后退出")
    ap.add_argument("--keep-pending", action="store_true",
                    help="失败时不取消挂起（发票保留为 open，可 hosted 付款或稍后重试）")
    ap.add_argument("--poll", type=int, default=120, help="订阅切换轮询秒数（默认 120）")
    ap.add_argument("--proxy", default="", help="代理 URL（缺省用 菲区充值/pure_pay 轮换）")
    ap.add_argument("--module-dir", default="", help="pure_pay.py 所在目录（可选）")
    ap.add_argument("--config", default="/opt/dpr/config/config.json", help="2captcha key 配置路径")
    ap.add_argument("--refresh", action="store_true", help="先强制刷新会话（AT 过期时）")
    ap.add_argument("--status", action="store_true", help="只读巡检：订阅/卡/最近发票/失败拒付码")
    ap.add_argument("--bind-only", action="store_true", help="只绑卡(+设默认)后退出（不升级、不扣款）")
    ap.add_argument("--out", default="", help="结果 JSON 输出路径（自动脱敏，0600）")
    args = ap.parse_args()
    if args.card_file:
        try:
            card_path = os.path.realpath(args.card_file)
            protected_dir = os.path.realpath(os.path.join(HERE, "tmp_sessions"))
            if os.path.dirname(card_path) != protected_dir:
                raise ValueError("card file outside protected session directory")
            with open(card_path, encoding="utf-8") as _card_stream:
                args.card = _card_stream.read(512).strip()
        except Exception as exc:
            print(f"[-] 卡信息临时文件读取失败: {type(exc).__name__}")
            return 3

    plan_api = ul.PLAN_API[args.plan]
    label = ul.PLAN_LABEL.get(plan_api, args.plan)
    result: dict = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "target": plan_api,
                    "target_label": label, "mode": "confirm" if args.confirm else "dry-run"}

    acct = json.load(open(args.session, encoding="utf-8"))
    print(f"[0/6] 账号: {(acct.get('user') or {}).get('email','')} | 目标: {label}({plan_api}) | "
          f"模式: {'真实扣款' if args.confirm else 'dry-run'}")

    tooling = ul.load_tooling(args.module_dir or None)
    proxy = ul.resolve_proxy(tooling, args.proxy)
    result["proxy_used"] = bool(proxy)
    try:
        client = ul.UpgradeClient(acct, proxy)
    except ul.UpgradeError as e:
        print(f"[-] {e}")
        return 3
    print(f"[0/6] account_id={mask(client.account_id)} | proxy={'已绑定' if proxy else '直连'}")

    if args.refresh:
        tag = client.refresh_session()
        print(f"[0/6] 会话刷新: {tag}")

    # --status：只读巡检
    if args.status:
        return show_status(client)

    # --cancel-renew-only：只取消自动续费
    if args.cancel_renew_only:
        cr = client.cancel_renewal()
        sub = cr.get("subscription") or {}
        result["cancel_renew"] = {"confirmed": cr.get("confirmed"), "attempts": cr.get("attempts"),
                                  "will_renew": sub.get("will_renew"),
                                  "cancellation_outcome": sub.get("cancellation_outcome"),
                                  "active_until": sub.get("active_until")}
        print(f"[取消续费] confirmed={cr.get('confirmed')} attempts={cr.get('attempts')} "
              f"will_renew={sub.get('will_renew')} outcome={sub.get('cancellation_outcome')} "
              f"active_until={sub.get('active_until')}")
        _save(args, result)
        return 0 if cr.get("confirmed") else 2

    # --bind-only：只绑卡/设默认（零扣款）
    if args.bind_only:
        if not (args.card or args.pm):
            print("[-] --bind-only 需配合 --card 或 --pm")
            return 3
        try:
            pm, src = prepare_card(client, args)
        except ul.UpgradeError as e:
            print(f"[-] 卡准备失败: {e}")
            result["error"] = str(e)
            _save(args, result)
            return 3
        result["payment_method"] = mask(pm)
        result["payment_source"] = src
        print(f"[=] 绑卡完成（pm={mask(pm)}，来源={src}）——未升级、未扣款")
        _save(args, result)
        return 0

    # ① 订阅现状（401 自动解冻刷新一次）
    try:
        sub = client.subscription()
    except ul.UpgradeError as e:
        if e.status != 401:
            print(f"[-] {e}")
            return 3
        print("[0/6] 401 → 解冻刷新会话重试")
        print(f"[0/6] 会话刷新: {client.refresh_session()}")
        sub = client.subscription()
    result["subscription_before"] = {k: sub.get(k) for k in
                                     ("plan_type", "will_renew", "active_until", "billing_currency")}
    print(f"[1/6] 当前订阅: plan={sub.get('plan_type')} will_renew={sub.get('will_renew')} "
          f"active_until={sub.get('active_until')} currency={sub.get('billing_currency')}")

    # ② 差价预览（硬停校验：只认 API 金额）
    pv = client.preview(plan_api)
    due = pv.get("amount_excluding_tax", pv.get("total_amount"))
    dpm = pv.get("default_payment_method") or {}
    result["preview"] = {"amount": due, "currency": pv.get("currency"),
                         "negative_line_item_total": pv.get("negative_line_item_total"),
                         "default_card_last4": dpm.get("card_last4")}
    print(f"[2/6] 升级预览: 应付={yuan(due)} {pv.get('currency','')} | "
          f"原订阅抵退={yuan(pv.get('negative_line_item_total'))} | 默认卡=*{dpm.get('card_last4')}")
    if not args.confirm:
        print("[=] dry-run 结束（未绑卡/未续费/未提交/未扣款）。确认后加 --confirm。")
        _save(args, result)
        return 0

    # ③ 卡准备
    try:
        pm, src = prepare_card(client, args)
    except ul.UpgradeError as e:
        print(f"[-] 卡准备失败: {e}")
        result["error"] = str(e)
        _save(args, result)
        return 3
    result["payment_method"] = mask(pm)
    result["payment_source"] = src

    # ④ 续费恢复
    if sub.get("will_renew") is False:
        r = client.renew()
        print(f"[4/6] will_renew=false → renew: {json.dumps(r, ensure_ascii=False)[:80]}")
    else:
        print("[4/6] will_renew=true，跳过 renew")

    # ⑤ 提交升级（pending → 取消旧挂起后重试一次）
    try:
        up = client.submit_update(plan_api, pm=pm)
        status = up.get("status", "")
        if status == "pending":
            print("[5/6] 已有挂起升级 → cancel_pending 后重试")
            client.cancel_pending()
            up = client.submit_update(plan_api, pm=pm)
            status = up.get("status", "")
    except ul.UpgradeError as e:
        print(f"[-] 提交升级失败: {e}")
        result["error"] = str(e)
        _save(args, result)
        return 3
    pi_id = up.get("pending_update_payment_intent_id") or ""
    reason = up.get("payment_method_failure_reason", "")
    cs = ((up.get("payment_intent") or {}).get("client_secret") or "") if isinstance(up, dict) else ""
    print(f"[5/6] update → status={status} pi={mask(pi_id)} reason={reason}")
    result["update"] = {"status": status, "pi": mask(pi_id), "reason": reason}

    # ⑥ 结果处理
    if status in ("success", "succeeded"):
        print("[6/6] 扣款成功，等待订阅切换…")
    elif status == "requires_action":
        print(f"[6/6] 需要 3DS 认证（client_secret={cs[:28]}…）")
        result["requires_action"] = True
        if args.auto_3ds and cs:
            out3 = (args.out or os.path.join(HERE, "results", "3ds.json")).replace(".json", "_3ds.json")
            r3 = run_3ds(cs, out3, proxy=args.proxy)
            res3 = (r3 or {}).get("result") or {}
            result["three_ds"] = res3
            if res3.get("ok"):
                print("[6/6] 3DS 认证成功")
            else:
                err = res3.get("error") or {}
                code, decl = err.get("code", ""), err.get("decline_code", "")
                print(f"[6/6] 3DS 未通过: {code} {decl} {err.get('message','')}")
                if code or decl:
                    result["failure"] = {"code": code, "decline_code": decl,
                                         "category": ul.classify_failure(code, decl)}
        else:
            print("      手动完成：")
            print(f"      python upgrade_3ds.py --client-secret {cs} --out results/3ds.json")
    elif status == "setup_required":
        si = up.get("setup_intent_client_secret", "")
        print(f"[6/6] 需要先认证支付方式（setup_intent_client_secret={si[:28]}…）"
              "——请用 Stripe.js 完成 SetupIntent 认证后重跑")
        result["setup_required"] = True
    elif status in ("payment_method_failed", "failed"):
        detail = {}
        try:
            detail = client.failure_detail()
        except Exception:  # noqa: BLE001
            pass
        code, decl = detail.get("code", ""), detail.get("decline_code", "")
        cat = detail.get("category") or ul.classify_failure(code, decl)
        print(f"[6/6] 扣款被拒: {up.get('payment_method_failure_reason')} "
              f"code={code} decline={decl} → {_cat_label(cat)}")
        result["failure"] = {"reason": up.get("payment_method_failure_reason"), "code": code,
                             "decline_code": decl, "category": cat, "invoice": detail.get("invoice_id")}
        if not args.keep_pending:
            try:
                client.cancel_pending(pi=pi_id)
                print("[6/6] 已取消挂起升级（--keep-pending 可保留发票）")
            except ul.UpgradeError as e:
                print(f"[6/6] cancel_pending 失败: {e}")
    else:
        print(f"[6/6] 未知 update 状态: {json.dumps(up, ensure_ascii=False)[:200]}")

    # ⑦ 轮询订阅切换
    final = None
    deadline = time.time() + args.poll
    while time.time() < deadline:
        time.sleep(5)
        try:
            final = client.subscription()
        except ul.UpgradeError:
            continue
        if ul.plan_matches(final.get("plan_type"), plan_api):
            break
    result["subscription_after"] = {k: (final or {}).get(k) for k in
                                    ("plan_type", "will_renew", "active_until")}
    ok = bool(final) and ul.plan_matches(final.get("plan_type"), plan_api)
    result["ok"] = ok
    if ok:
        print(f"=== 升级成功：{label}（plan={final.get('plan_type')}）===")
    else:
        print(f"=== 未完成：plan={(final or {}).get('plan_type')}（见上）===")

    # ⑦.5 取消自动续费（默认；升级前/中会 renew，完成后恢复“不续费”语义）
    if not args.keep_renew and (final or {}).get("will_renew") is not False:
        cr = client.cancel_renewal()
        sub_cr = cr.get("subscription") or {}
        result["cancel_renew"] = {"confirmed": cr.get("confirmed"), "attempts": cr.get("attempts"),
                                  "will_renew": sub_cr.get("will_renew"),
                                  "cancellation_outcome": sub_cr.get("cancellation_outcome"),
                                  "active_until": sub_cr.get("active_until")}
        print(f"[取消续费] confirmed={cr.get('confirmed')} attempts={cr.get('attempts')} "
              f"will_renew={sub_cr.get('will_renew')} outcome={sub_cr.get('cancellation_outcome')}")
    _save(args, result)
    return 0 if ok else 2


def show_status(client: ul.UpgradeClient) -> int:
    """只读巡检：订阅 / 卡 / 最近发票 / 挂起发票拒付码。"""
    sub = client.subscription()
    print(f"[status] 订阅: plan={sub.get('plan_type')} will_renew={sub.get('will_renew')} "
          f"active_until={sub.get('active_until')} currency={sub.get('billing_currency')} "
          f"delinquent={sub.get('is_delinquent')}")
    pms = client.payment_methods()
    cards = [(p.get('id'), (p.get('card') or {}).get('last4'), (p.get('card') or {}).get('brand'))
             for p in (pms.get('payment_methods') or [])]
    default = pms.get('default_payment_method_id')
    print("[status] 卡: " + ", ".join(
        f"{mask(i)}{'*' if i == default else ''}({l4}/{br})" for i, l4, br in cards) or "（无）")
    inv = client.invoices(6)
    print("[status] 最近发票:")
    for it in (inv.get("data") or []):
        print(f"  - {it.get('id')} {it.get('status'):6s} "
              f"{yuan(it.get('amount_due'))} {it.get('currency')} created={it.get('created')}")
    open_inv = next((i for i in (inv.get("data") or []) if i.get("status") == "open"), None)
    if open_inv:
        try:
            fd = client.failure_detail(open_inv["id"])
            if fd:
                print(f"[status] 挂起发票 {fd.get('invoice_id')}: PI={fd.get('pi_status')} "
                      f"code={fd.get('code')} decline={fd.get('decline_code')} "
                      f"→ {_cat_label(fd.get('category', ''))}")
        except Exception as e:  # noqa: BLE001
            print(f"[status] 拒付码读取失败: {type(e).__name__}")
    return 0


def _cat_label(cat: str) -> str:
    return {"reached_bank": "已到达发卡行（成功口径达成）", "stripe_block": "疑似 Stripe 预拦截",
            "unknown": "未分类"}.get(cat, cat)


def _save(args, result: dict) -> None:
    if not args.out:
        return
    out = {k: v for k, v in result.items()}
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    os.chmod(args.out, 0o600)
    print(f"[out] {args.out}")


if __name__ == "__main__":
    sys.exit(main())
