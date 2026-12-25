"""OpenAI 平台充值编排：登录 → 开卡 → 绑卡 → 充值 → 解绑 → 销卡 → 建 key。

开卡额度直接用充值金额本身：这里不像订阅要留"汇率波动 + 10U"余量，
多留的额度只会白占卡台余额，销卡时还得多等一轮退款。
"""
from __future__ import annotations

import io
import os
import sqlite3
import sys
import time
from typing import Any

sys.path.insert(0, "/opt/paycore")

from app import openai_credit as oc  # noqa: PLC0415

DEFAULT_CARD_TYPE = "MASTER_B1_5"

# 一个账号只允许产出一次 key：清单持久化，跑前校验、跑后追加
USED_ACCOUNTS_FILE = "/opt/paycore/data/used_accounts.txt"


def _card_client():
    from app import cardplatform  # noqa: PLC0415

    db = sqlite3.connect("/opt/paycore/data/paycore.db")
    settings = {k: v for k, v in db.execute("SELECT key, value FROM settings")}
    return cardplatform.client_from_settings(settings), settings, cardplatform


def _load_used_accounts() -> set:
    """读取已产出过 key 的账号。"""
    try:
        with io.open(USED_ACCOUNTS_FILE, encoding='utf-8') as f:
            return {ln.strip().lower() for ln in f if ln.strip()}
    except FileNotFoundError:
        return set()


def _mark_used_account(email: str) -> None:
    """记录一个已产出的账号。"""
    try:
        with io.open(USED_ACCOUNTS_FILE, 'a', encoding='utf-8') as f:
            f.write(email.strip().lower() + '\n')
    except Exception:
        pass


async def run_topup(*, email: str, password: str, totp_secret: str,
                    amount_usd: float, proxy: str = "",
                    card_type: str = "", mcc_group: str = "",
                    key_name: str = "paycore-auto",
                    strict_proxy: bool = False,
                    log=print) -> dict[str, Any]:
    """完整一条龙。返回 {ok, api_key, card, invoice, steps}；异常不建议外抛，
    失败时也要把已开的卡销掉。"""
    # 未显式指定出口时，从 GB 静态代理池轮询取一条
    if not proxy:
        try:
            from app import gb_proxy_pool as _gbp  # noqa: PLC0415
            proxy = _gbp.pick()
            if proxy:
                log('[proxy] 自动取号 GB 池，共 %d 条' % _gbp.count())
        except Exception as _e:  # noqa: BLE001
            log('[proxy] 取号失败 %s' % type(_e).__name__)

    # ── 出口绑定：代理不可用就直接失败，绝不静默回退直连 ──
    exit_ip = ""
    if proxy:
        _px = proxy if not proxy.startswith('socks5://') else ('socks5h://' + proxy[len('socks5://'):])
        _no = ['127.0.0.1', 'localhost', 'cardplatform.com', 'www.cardplatform.com',
               'api.cardplatform.com', '.cardplatform.com']
        if not strict_proxy:
            # 代理供应商常封 stripe，非严格模式下让 Stripe 直连，否则绑卡必失败
            _no += ['stripe.com', 'api.stripe.com', 'js.stripe.com', '.stripe.com']
        for _k in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY',
                   'http_proxy', 'https_proxy', 'all_proxy'):
            os.environ[_k] = _px
        os.environ['NO_PROXY'] = ','.join(_no)
        log(f"[proxy] 出口绑定 {proxy.split('@')[-1]}  strict={strict_proxy}  # _strict_proxy")
        try:
            import requests as _rq
            _probe = _rq.get('https://ipinfo.io/json',
                             proxies={'http': _px, 'https': _px}, timeout=25)
            _pj = _probe.json()
            exit_ip = str(_pj.get('ip') or '')
            log(f"[proxy] 实际出口 {exit_ip} / {_pj.get('country')} / {str(_pj.get('org'))[:30]}")
        except Exception as _e:
            raise RuntimeError(f"代理不可用，拒绝回退直连: {type(_e).__name__}: {str(_e)[:100]}")
    else:
        for _k in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY',
                   'http_proxy', 'https_proxy', 'all_proxy'):
            os.environ.pop(_k, None)
    # 硬约束：同一账号只产出一次 key
    _used = _load_used_accounts()
    if email.strip().lower() in _used:
        raise RuntimeError(
            'ACCOUNT_ALREADY_USED: {0} 已产出过 key，请换新账号'.format(email))

    result: dict[str, Any] = {
        "ok": False, "email": email, "amount_usd": amount_usd,
        "proxy_exit_ip": exit_ip, "strict_proxy": strict_proxy,
        "proxy_used": (proxy.split("@")[-1] if proxy else ""),
        "api_key": "", "card": {}, "invoice": "", "pm": "",
        "sess": "", "org": "", "steps": [], "error": "",
    }

    def mark(name: str, info: Any = "") -> None:
        result["steps"].append({"step": name, "at": round(time.time(), 1),
                                "info": str(info)[:200]})

    cli, settings, cardplatform = _card_client()
    ctype = card_type or (settings.get("card_type") or DEFAULT_CARD_TYPE)
    mcc = mcc_group or (settings.get("openai_credit_mcc_group") or "")
    cents = int(round(float(amount_usd) * 100))

    # ---- ① 登录 ----
    mark("login", "start")
    try:
        who = await oc.login(email, password, totp_secret, proxy=proxy, log=log)
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"登录失败: {type(exc).__name__}: {exc}"
        mark("login", "fail")
        return result
    sess, org = who["sess"], who["org"]
    result.update(sess=sess, org=org)
    mark("login", f"sess={sess[:20]}... org={org}")
    log(f"[1/7] 登录成功 {email}")

    try:
        proj = oc.ensure_project(sess, org)
    except Exception:  # noqa: BLE001
        proj = ""
    result["project"] = proj

    # ---- ② 开卡 ----
    mark("open_card", f"{amount_usd} USD")
    card = {}
    try:
        out = cli.create_card(amount=str(amount_usd), currency="USD",
                              bill_currency="USD", card_type=ctype,
                              use_time=1, mcc_group=mcc,
                              remark=f"openai-credit {email[:40]}")
        data = out.get("data")
        if isinstance(data, str):
            data = cardplatform._maybe_json(data)
        if not out.get("ok") or not isinstance(data, dict):
            raise RuntimeError(f"卡台 {out.get('code')} {out.get('msg')}")
        card = {
            "pan": str(data["cardNo"]), "cvv": str(data.get("cvvPassword") or ""),
            "validity": str(data.get("validityDate") or ""),
            "order_no": str(data.get("orderNo") or ""),
            "amount": data.get("cardAmount"), "currency": data.get("cardCurrency"),
            "type": data.get("cardType"), "mcc": data.get("supportedMccGroup"),
        }
        mm, yy = cardplatform.parse_validity(card["validity"])
        result["card"] = card
        mark("open_card", f"{card['pan'][:6]}******{card['pan'][-4:]} {card['amount']}")
        log(f"[2/7] 开卡 {card['pan']} CVV {card['cvv']} {card['validity']}")
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"开卡失败: {exc}"
        mark("open_card", "fail")
        return result

    order_no = card["order_no"]
    pm = ""
    try:
        # ---- ③ 绑卡 ----
        mark("bind", "start")
        log("[3/7] 绑卡")
        pm = oc.bind_card(sess, org, card["pan"], card["cvv"], mm, yy, log=log)
        result["pm"] = pm
        mark("bind", pm)

        # ---- ③b 激活计费计划（不激活 credit_grants 会 400 inactive_plan）----
        try:
            oc.set_billing(sess, org, log=log)
            mark("billing", "plan activated")
        except Exception as exc:  # noqa: BLE001
            mark("billing", f"warn {type(exc).__name__}: {str(exc)[:80]}")

        # ---- ④ 充值 ----
        mark("topup", f"{cents} cents")
        log(f"[4/7] 充值 {cents} 美分")
        inv = oc.topup(sess, org, pm, cents, log=log)
        # 返回体是 {object, status, id}；不同版本可能放到 invoice 字段
        result["invoice"] = str(inv.get("id") or inv.get("invoice") or "")
        mark("topup", result["invoice"] or "success")

        # ---- ⑤ 解绑 ----
        mark("unbind", pm)
        log("[5/7] 解绑")
        code = oc.unbind(sess, org, pm)
        mark("unbind", f"HTTP {code}")

        # ---- ⑦ 建 key（先建，销卡不影响） ----
        if proj:
            mark("create_key", "start")
            log("[6/7] 建 API key")
            key = oc.create_key(sess, org, proj, name=key_name)
            result["api_key"] = key
            mark("create_key", key[:18] + "...")
        else:
            mark("create_key", "skipped: 无 project")

        result["ok"] = True
        _mark_used_account(email)
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"{type(exc).__name__}: {exc}"
        mark("flow", "fail")
        log(f"流程失败: {result['error']}")
        if pm:
            try:
                oc.unbind(sess, org, pm)
                mark("unbind", "cleanup")
            except Exception:  # noqa: BLE001
                pass
    finally:
        # ---- ⑥ 销卡：无论成败都要销 ----
        try:
            res = cli.cancel_card(order_no)
            mark("cancel_card", f"{res.get('code')} {res.get('msg')}")
            log(f"[7/7] 销卡 {res.get('code')} {res.get('msg')}")
        except Exception as exc:  # noqa: BLE001
            mark("cancel_card", f"fail {type(exc).__name__}")

    return result
