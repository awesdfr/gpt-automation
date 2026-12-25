#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""oaics 纯协议支付 · 兑换站任务处理器（oaics 优先，外部 Checkout 由 DPR 接管）。

stdin 接收任务 JSON（优先使用兑换站标准字段，同时兼容旧版 card）：
    {"task_id": "...", "cdk_code": "...", "plan_type": "plus", "session_json": "{...}",
     "cardNumber": "...", "expMonth": 12, "expYear": 2032, "cvv": "...",
     "bill_name": "..."}    # 新任务 bill_name 由兑换站固定；账单 email 取 user.email
stdout 输出结果 JSON（exchange-site ProcessorResult 兼容）：
    {"status": "completed"|"failed"|"manual_review", "account_email": ..., "failure_reason": ..., "extra": {...}}

合并说明（2026-08-28，方案2 落地）：
    - bill_name 对新任务是兑换站已持久化的固定值；仅迁移前历史任务允许兼容随机兜底。
      user.email 前置校验（缺失直接 failed，不再走支付流程）
    - A 版（原 /opt/exchange-site/worker/dpr_processor.py）特性保留：journal 断点恢复
      （同 cs_live 单绝不重复建单）、confirm 提前终态、approve/phase 幂等、
      final_result 缓存、retryable 重试语义（429→60s / 网络/401→30s）、
      stdout 严格单行 JSON（库诊断重定向 stderr）

纯协议链路（零浏览器、零捕获；免打码优先）：
    refresh 续期 → sentinel → oaics 建单(all_plans_pricing_modal, PH/PHP)
    → confirmation_tokens(ctoken, 免打码) → OpenAI confirm(attestation+confirm_token)
    → PI confirm → poll
    若建单返回 cs_live_*/cs_test_*，持久化同一 Checkout Session 后由 DPR
    init → tax → confirm → approve → poll 全链路接管；恢复时禁止再次建单。
    generic_decline（Stripe 预拦截）→ 自动第二轮带 2cap radar token

状态映射：
    succeeded                    → completed
    requires_action (3DS)        → manual_review（需人工/浏览器 3DS 验证）
    card_velocity_exceeded       → failed    （到达发卡行，卡台 24h 限流）
    generic_decline              → failed    （Stripe 预拦截/拒付）
    token_expired (401)          → manual_review（需重新抓 session）
    rate_limited (429)           → manual_review（建单频率限制）
    网络/超时/异常                → manual_review

依赖：AdsPower 客户端在线（读 proxyhub 出口代理）；config 同 pure_pay。
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
import threading
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from payment_runtime import CURRENT, begin_attempt, mark_step, open_request, task_runtime

MODULE_DIR = os.environ.get("DPR_MODULE_DIR", "/opt/dpr/菲区充值")
sys.path.insert(0, MODULE_DIR)
os.environ.setdefault("DPR_FRONT", "")  # 纯协议：Stripe 侧永远直连

try:
    import dpr_lib  # type: ignore  # noqa: E402
    import pure_pay  # type: ignore  # noqa: E402
except ModuleNotFoundError:
    # Journal helpers are unit tested on development hosts that do not contain
    # the private DPR runtime.  Production fails explicitly before processing.
    dpr_lib = None
    pure_pay = None

UA = (dpr_lib.UA if dpr_lib is not None else
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36")

# stripe.js 客户端声明必须与 js.stripe.com 当前部署一致（8/29 旧值实测触发
# Radar 全局 generic_decline）。运行时读 dpr_lib.VERSION，让
# stripe-version-check.timer（每 6h）自动同步同时覆盖本主链；子进程每任务新
# import，改完立即生效。单测无 dpr_lib 时退回冻结字面量。
STRIPE_JS_VERSION = str(getattr(dpr_lib, "VERSION", "") or "6581801a04")
STRIPE_UA = (f"stripe.js/{STRIPE_JS_VERSION}; stripe-js-v3/{STRIPE_JS_VERSION}; "
             "payment-element; deferred-intent")

JOURNAL_DIR = os.environ.get(
    "DPR_PROCESSOR_JOURNAL_DIR", "/var/lib/dpr-worker/processor-journal"
)
TASK_ID_PATTERN = re.compile(r"^TASK-\d{8}-[A-F0-9]{12}$")

# plan_type（兑换站套餐名）→ pure_pay 的 --plan 名
PLAN_API = {"plus": "chatgptplusplan", "go": "chatgptgoplan",
            "pro5": "chatgptprolite", "pro20": "chatgptpro",
            "promax": "chatgptpromax", "business": "chatgptteamplan"}
PLAN_ALIASES = {"pro": "pro20", "chatgptpro": "pro20", "chatgptprolite": "pro5",
                "chatgptplusplan": "plus", "chatgptgoplan": "go",
                "chatgptpromax": "promax", "chatgptteamplan": "business"}

# US AK 免税应付（分）。含税价（go 30000 / plus 110000 / pro5 649000 /
# pro20 999000 / promax 3249000）一律 TAX_PRESENT，扣款前硬停。差价升级不在本表，也会硬停。
PLAN_NET_PHP = {
    "go": 26786,
    "plus": 98214,
    "pro5": 579464,
    "pro20": 891964,
    "promax": 2900893,
    "business": 290000,
}

# 2026-09-16 EG PRO5 免税实测：EGP 473,684（E£4,736.84），走 DPR 兜底链。
# 2026-09-20 CL（智利）PRO5 免税实测：CLP 86,365，建单返回 oaics_* internal
# （与 PH 同族）→ 原生五步链 taxes(US AK) 免税。CLP 为 ISO 零小数货币，
# 授权金额 86365 即 86,365 CLP（展示/换算不得除 100）。
# 2026-09-30 PRO MAX（promax）实测：PH 2,900,893 分（含税 3,249,000，12% VAT）、
# CL 428,563 CLP（含税 479,991，12%）；两区建单均返回 external cs_live_*，
# 与 EG 同族 → 同一 DPR 兜底链 tax_region(US AK) 免税。
# 国家由兑换站任务快照（billing_country）下发，默认 PH。
# 2026-10-02 Business（chatgptteamplan）免税实测：2 标准席位·月付 external cs_live
# → DPR 兜底链 tax_region(US AK)：PH 290,000 分、EG 230,000 分、CL 43,200。
PLAN_NET_BY_COUNTRY = {
    "ph": PLAN_NET_PHP,
    "eg": {"go": 19298, "pro5": 473684, "business": 230000},
    "cl": {"pro5": 86365, "promax": 428563, "business": 43200},
    # CA/JP 用估值：价格优先模式下真实应付由 Stripe 决定，这里的值只喂给
    # expected_due_cents 做格式与范围校验。空表会导致
    # PLAN_NET_BY_COUNTRY[country][plan] 直接 KeyError: 'pro20'
    # （发生在建单成功之后的 tax 步骤，最难排查）。
    "ca": {"go": 1200, "plus": 2400, "pro5": 14000, "pro20": 25000, "promax": 36000},
    # 全部取官方 checkout_pricing_config/configs/JP 的 psp_amount（税外，Stripe 实扣）：
    # go 1273 / plus 2727 / prolite 15273 / pro 27273 / promax 76364。
    "jp": {"go": 1273, "plus": 2727, "pro5": 15273, "pro20": 27273,
           "promax": 76364},
}
# CA/JP 走价格优先（pay_price_first=1）：金额由建单实时决定，这里只需要币种用来格式化与比对。
COUNTRY_CURRENCIES = {"ph": "PHP", "eg": "EGP", "cl": "CLP",
                      "ca": "CAD", "jp": "JPY"}
ALLOWED_COUNTRIES = {
    "go": ("ph", "eg", "jp"), "plus": ("ph", "jp"),
    "pro5": ("ph", "eg", "cl", "ca", "jp"),
    "pro20": ("ph", "ca", "jp"),
    "promax": ("ph", "cl", "jp"), "business": ("ph", "eg", "cl", "jp"),
}


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)) or default)
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


POLL_SECONDS = _env_int("OAICS_POLL_SECONDS", 90, 15, 180)
POLL_INTERVAL = _env_int("OAICS_POLL_INTERVAL", 1, 1, 5)
RADAR_TIMEOUT = _env_int("OAICS_RADAR_TIMEOUT", 90, 20, 240)


def parse_amount_total(value) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float) and value.is_integer():
        amount = int(value)
        return amount if amount > 0 else None
    text = str(value).strip()
    if text.isdigit():
        amount = int(text)
        return amount if amount > 0 else None
    return None


def normalize_billing_country(value) -> str:
    """Task-snapshotted billing country; unknown values fail closed to PH."""
    country = str(value or "").strip().lower()
    return country if country in COUNTRY_CURRENCIES else "ph"


# Business（chatgptteamplan）按席位计价：标准席位的免税单价（分），高级席位
# （prolite）= 标准×5（PH/EG/CL 三区实测）。tasks 携带 business_standard_seats /
# business_premium_seats；旧任务/未携带时回退 2 标准席位（历史行为）。
# jp = 3,850 JPY/席/月。官方 checkout_pricing_config 里 business.month=3850、
# business.year=3050，而建单固定 price_interval=month，所以这里必须用月付价；
# 用年付价会让授权金额比实扣少 26%，卡额度不足时 Stripe 会回 requires_action。
# 与 app/domains.py 必须逐分一致，
# 否则税后金额护栏会在扣款前硬停）。JPY 零小数位。
BUSINESS_STANDARD_UNIT_MINOR = {"ph": 145000, "eg": 115000, "cl": 21600, "jp": 3850}
BUSINESS_PREMIUM_MULTIPLIER = 5
BUSINESS_MIN_SEATS = 2
BUSINESS_MAX_SEATS = 200


def business_seats(standard=None, premium=None) -> tuple[int, int]:
    """校验并返回（标准席位数，高级席位数）；未提供时回退 2/0。"""
    if standard is None and premium is None:
        return 2, 0
    try:
        std = int(standard or 0)
        pre = int(premium or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("Business 席位数无效") from exc
    if std < 0 or pre < 0 or not (
        BUSINESS_MIN_SEATS <= std + pre <= BUSINESS_MAX_SEATS
    ):
        raise ValueError(
            f"Business 席位数需在 {BUSINESS_MIN_SEATS}–{BUSINESS_MAX_SEATS} 之间"
        )
    return std, pre


def business_seats_from_task(task: dict) -> tuple[int, int]:
    """从任务 JSON 读取 Business 席位快照。"""
    if "business_standard_seats" not in task and "business_premium_seats" not in task:
        return 2, 0
    return business_seats(
        task.get("business_standard_seats"), task.get("business_premium_seats")
    )


def business_expected_due(country: str, standard: int, premium: int) -> int:
    unit = BUSINESS_STANDARD_UNIT_MINOR[normalize_billing_country(country)]
    return standard * unit + premium * BUSINESS_PREMIUM_MULTIPLIER * unit


def expected_due_cents(plan: str, country: str = "ph", standard=None,
                       premium=None) -> int:
    normalized_plan = resolve_plan(plan)
    normalized_country = normalize_billing_country(country)
    if normalized_country not in ALLOWED_COUNTRIES.get(
        normalized_plan, ("ph",)
    ):
        raise ValueError(
            f"套餐 {normalized_plan} 不支持充值国家 {normalized_country}"
        )
    if normalized_plan == "business":
        std, pre = business_seats(standard, premium)
        return business_expected_due(normalized_country, std, pre)
    return PLAN_NET_BY_COUNTRY[normalized_country][normalized_plan]


def expected_currency(country: str = "ph") -> str:
    return COUNTRY_CURRENCIES[normalize_billing_country(country)]


def tax_halt(plan: str, http_status: int, due_raw, country: str = "ph",
             standard=None, premium=None) -> dict | None:
    """Taxes 护栏：HTTP 失败或金额≠套餐免税价则扣款前停止。"""
    expected = expected_due_cents(plan, country, standard, premium)
    due = parse_amount_total(due_raw)
    detail = {
        "outcome_step": "tax",
        "http_status": http_status,
        "expected_due": expected,
        "amount_total": due,
    }
    if due:
        detail["due"] = due
    if http_status != 200:
        return {
            "state": "tax_failed",
            "decline": "",
            "msg": f"taxes HTTP {http_status}（扣款前硬停）",
            "detail": detail,
        }
    # 价格优先：金额就是 Stripe 实时返回的 due，没有可比的价格表；
    # 继续比对会把这个国家正常金额误判成 tax_present。
    if str(os.environ.get("DPR_PRICE_FIRST", "") or "").strip() == "1":
        return None
    if due != expected:
        return {
            "state": "tax_present",
            "decline": "",
            "msg": (
                f"账单税额与预期不符 amount_total={due} "
                f"expected={expected}（扣款前硬停）"
            ),
            "detail": detail,
        }
    return None


def _want_auto_cancel(task: dict) -> bool:
    """支付成功后默认取消自动续费；仅当字段显式为 false 时跳过。"""
    if "auto_cancel_renew" in task:
        return bool(task.get("auto_cancel_renew"))
    if "auto_cancel" in task:
        return bool(task.get("auto_cancel"))
    return True


FAILED_REASONS = {
    "card_velocity_exceeded": "已到达发卡行，卡台 24h 限流（card_velocity_exceeded）",
    "generic_decline": "Stripe 预拦截/拒付（generic_decline）",
    "blocked": "OpenAI 侧 blocked——卡/账号被标记，换卡或换账号（不可重试）",
}
FAILED_CODES = {
    "card_velocity_exceeded": "CARD_VELOCITY_EXCEEDED",
    "generic_decline": "CARD_GENERIC_DECLINE",
    "blocked": "CARD_BLOCKED",
}
REVIEW_REASONS = {
    "requires_action": "3DS 验证（requires_action），需人工/浏览器完成",
}


def _result(status, code, step, **fields):
    payload = {"status": status, "error_code": code, "outcome_step": step}
    payload.update(fields)
    return payload


def _journal_path(task_id: str) -> Path:
    if not TASK_ID_PATTERN.fullmatch(str(task_id or "")):
        raise ValueError("任务编号格式无效")
    return Path(JOURNAL_DIR) / f"{task_id}.json"


def journal_log(msg: str) -> None:
    """取消续费链诊断日志（stdout；worker 只解析末尾 JSON，诊断行不干扰结果）。"""
    print(f"[auto-cancel] {_redact_payment_references(msg)}")


def load_journal(task_id: str) -> dict:
    path = _journal_path(task_id)
    if not path.exists():
        return {}
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("task_id") != task_id:
        raise ValueError("支付恢复记录格式无效")
    return value


def save_journal(task_id: str, **changes) -> dict:
    """Atomically record only payment references and state, never card/session.

    ``durable=True`` (default) fsyncs through the directory.  Pre-charge progress
    steps pass durable=False so tokenize/confirm stay the crash boundary.
    """
    durable = bool(changes.pop("durable", True))
    path = _journal_path(task_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    value = load_journal(task_id)
    value.update(changes)
    value["task_id"] = task_id
    value["updated_at"] = int(time.time())
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, separators=(",", ":"))
            handle.flush()
            if durable:
                os.fsync(handle.fileno())
        os.replace(temporary, path)
        if durable:
            try:
                directory_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                pass
        path.chmod(0o600)
    finally:
        temporary.unlink(missing_ok=True)
    return value


def _terminal_payment_state(state: str) -> bool:
    return state in {"succeeded", "requires_payment_method", "requires_action"}


def _payment_result(state_tuple, *, due=None, facts=None, step="poll") -> dict:
    state, decline, detail = state_tuple
    result = {
        "state": state,
        "decline": decline,
        "msg": "" if _terminal_payment_state(state) else str(detail or "")[:200],
        "detail": {"poll": [state, decline]},
        # The failure envelope carries the real step so the app can tell a
        # pre-block at PI confirm (approve) from a decline observed at poll.
        "outcome_step": step if step in {"confirm", "approve", "poll"} else "poll",
    }
    # Only propagate non-sensitive lifecycle facts.  Checkout/PaymentIntent
    # identifiers stay in the private recovery journal and never enter the
    # worker outcome or public task payload.
    if isinstance(facts, dict):
        for key in ("has_checkout", "has_payment_intent"):
            if facts.get(key) is True:
                result["detail"][key] = True
        for key in ("checkout_session_family", "protocol_route", "decline_code",
                    "advice_code", "network_advice_code", "proxy_pool",
                    "declined_at_step", "retry_suppressed"):
            value = facts.get(key)
            if isinstance(value, str) and re.fullmatch(r"[a-z0-9_-]{1,64}", value):
                result["detail"][key] = value
    if isinstance(due, int) and not isinstance(due, bool) and due > 0:
        result["detail"]["due"] = due
    return result


# ISO 4217 零小数货币：授权金额即整元，展示不得再除以 100。
# （2026-09-20 CL 接入：86,365 CLP 曾会被错误格式化成 "863.65"）
ZERO_DECIMAL_CURRENCIES = {"CLP"}


def _payment_fields(detail: dict, currency: str = "PHP") -> dict[str, str]:
    due = detail.get("due")
    if not isinstance(due, int) or isinstance(due, bool) or due <= 0:
        return {}
    if str(currency).strip().upper() in ZERO_DECIMAL_CURRENCIES:
        return {"payment_amount": str(due), "payment_currency": currency}
    major, minor = divmod(due, 100)
    return {"payment_amount": f"{major}.{minor:02d}", "payment_currency": currency}


def resolve_plan(plan_type: str) -> str:
    key = (plan_type or "").strip().lower()
    if key in PLAN_API:
        return key
    if key in PLAN_ALIASES:
        return PLAN_ALIASES[key]
    raise ValueError(f"未知套餐: {plan_type}")


def business_team_plan_data(task_id: str, standard: int = 2,
                            premium: int = 0) -> dict:
    """ChatGPT Business（chatgptteamplan）建单参数：可自由组合标准/高级席位·月付。

    工作区名按任务号派生，保证同一账号重复购买时名称可区分；
    总座数 2–200（business_maximum_seats=200）。
    """
    std, pre = business_seats(standard, premium)
    suffix = re.sub(r"[^A-Za-z0-9]", "", str(task_id or ""))[-6:] or "TEAM"
    seat_quantities = [{"seat_type": "default", "quantity": std}]
    if pre:
        seat_quantities.append({"seat_type": "prolite", "quantity": pre})
    return {
        "workspace_name": f"Business-{suffix}",
        "price_interval": "month",
        "seat_quantities": seat_quantities,
    }


def card_spec_from_task(task: dict) -> str:
    """Return the processor card specification without logging sensitive data.

    The exchange backend's Worker contract uses separate camelCase fields.
    ``task.card`` and ``DPR_CARD`` remain as compatibility fallbacks for older
    callers, but a partially supplied canonical card must fail closed instead
    of silently charging an environment-configured fallback card.
    """
    legacy = task.get("card")
    if isinstance(legacy, str) and legacy.strip():
        return legacy.strip()

    field_names = ("cardNumber", "expMonth", "expYear", "cvv")
    supplied = [task.get(name) is not None for name in field_names]
    if any(supplied):
        if not all(supplied):
            raise ValueError("卡信息字段不完整")
        number = re.sub(r"[\s-]+", "", str(task["cardNumber"]).strip())
        cvv = str(task["cvv"]).strip()
        try:
            month = int(task["expMonth"])
            year = int(task["expYear"])
        except (TypeError, ValueError) as exc:
            raise ValueError("卡片有效期格式无效") from exc
        if not re.fullmatch(r"\d{12,19}", number):
            raise ValueError("银行卡号格式无效")
        if month < 1 or month > 12 or year < 2000 or year > 9999:
            raise ValueError("卡片有效期格式无效")
        if not re.fullmatch(r"\d{3,4}", cvv):
            raise ValueError("CVV 格式无效")
        return f"{number}|{month:02d}/{year}|{cvv}"

    return os.environ.get("DPR_CARD", "").strip()


def _http_form(proxy, url, data, referer, timeout=30, retry=1):
    """Stripe API 表单请求（oaics 链：ctoken / PI confirm）。
    2026-09-07 提速：默认超时 45→30s。

    ``retry`` 是**传输层**（URLError）的重试次数，默认 1 即不重试。
    只有确认无副作用的请求才允许放大它 —— 目前仅 confirmation_tokens
    （生成令牌：不扣款、可重复）。

    **绝不能给 payment_intents/{id}/confirm 传 retry>1**：那是真正的扣款
    提交，重试等于重复扣款。

    为什么需要它：这个函数原先只捕获 HTTPError，传输层的 URLError 会直接
    冒泡、被外层按文本映射成 TOKENIZE_FAILED。实测 01:35 的任务里
    refresh/sentinel/建单/税 四步全部成功，仅因为这一个请求抖动就整单报废。
    """
    body = urllib.parse.urlencode(data).encode()
    h = {"User-Agent": UA, "Accept": "application/json",
         "Content-Type": "application/x-www-form-urlencoded",
         "Referer": referer,
         "sec-ch-ua": '"Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152"',
         "sec-ch-ua-mobile": "?0", "sec-ch-ua-platform": '"Windows"'}
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    tries = max(1, int(retry))
    for attempt in range(tries):
        try:
            with open_request(req, proxy, timeout=timeout) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            # 有 HTTP 响应 => 链路是通的，重试无意义，交给调用方按状态码处理
            return e.code, e.read().decode(errors="replace")
        except Exception as exc:  # noqa: BLE001 - 传输层
            if attempt + 1 >= tries:
                raise
            print("[oaics] %s 传输失败（%s），重试 %d/%d"
                  % (url.rsplit("/", 1)[-1], type(exc).__name__, attempt + 1, tries - 1))
            time.sleep(1.5)
    return 0, ""


def _poll_pi(proxy, pi_id, secret, seconds, pk="", interval=None):
    """轮询 oaics PI 状态（key + client_secret 查询，无副作用）。

    首次立即查询（不再先睡 5s）；后续按 interval 秒间隔，直到终态或超时。
    """
    cadence = POLL_INTERVAL if interval is None else max(1, int(interval))
    last = ("timeout", "", {})
    deadline = time.monotonic() + max(0, float(seconds))
    first = True
    while True:
        if not first:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(cadence, remaining))
        first = False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            url = ("https://api.stripe.com/v1/payment_intents/" + pi_id
                   + "?key=" + urllib.parse.quote(pk)
                   + "&client_secret=" + urllib.parse.quote(secret))
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
            with open_request(req, proxy, timeout=min(30, remaining)) as r:
                pj = json.loads(r.read())
            stt = pj.get("status", "")
            lpe = pj.get("last_payment_error") or {}
            decl = lpe.get("decline_code", "") or ""
            print(f"  [oaics-poll] PI={stt} decl={decl}")
            last = (stt, decl, pj)
            if stt in ("succeeded", "requires_action", "requires_payment_method", "canceled"):
                return last
        except Exception as exc:
            print(f"  [oaics-poll err] {_redact_payment_references(exc)[:80]}")
        if time.monotonic() >= deadline:
            break
    return last


def _solve_radar_token(timeout=None):
    """2cap 解 24ed0064 radar token（generic_decline 兜底轮次用）。"""
    cap_key = ""
    try:
        cfg = json.load(open(os.path.join(MODULE_DIR, "..", "config", "config.json"),
                             encoding="utf-8"))
        cap_key = (cfg.get("captcha") or {}).get("api_key", "")
    except Exception:
        pass
    if not cap_key:
        print("[oaics-radar] 无 2cap key")
        return ""
    limit = RADAR_TIMEOUT if timeout is None else max(20, int(timeout))
    try:
        params = {"key": cap_key, "method": "hcaptcha",
                  "sitekey": "24ed0064-62cf-4d42-9960-5dd1a41d4e29",
                  "pageurl": "https://chatgpt.com/", "json": "1"}
        with urllib.request.urlopen(_CONSOLE_CAPTCHA_BASE + "/in.php?" + urllib.parse.urlencode(params), timeout=40) as r:
            rr = json.loads(r.read())
        if rr.get("status") != 1:
            print(f"[oaics-radar] submit fail {str(rr.get('request',''))[:60]}")
            return ""
        cid = rr["request"]
        t0 = time.time()
        first = True
        while time.time() - t0 < limit:
            if not first:
                time.sleep(2)
            first = False
            with urllib.request.urlopen(_CONSOLE_CAPTCHA_BASE + "/res.php?key={}&action=get&id={}&json=1".format(cap_key, cid), timeout=30) as r:
                res = json.loads(r.read())
            if res.get("status") == 1:
                print(f"[oaics-radar] token len={len(res['request'])}")
                return res["request"]
            if "NOT_READY" not in str(res.get("request", "")):
                print(f"[oaics-radar] err {str(res.get('request',''))[:60]}")
                return ""
    except Exception as exc:
        print(f"[oaics-radar] exc {_redact_payment_references(exc)[:80]}")
    return ""


def _start_radar_solver(out: dict) -> None:
    """Kick 2cap in the background as soon as generic_decline is known."""
    box = out.setdefault("_radar", {})
    if box.get("thread") is not None or box.get("token"):
        return

    def run() -> None:
        try:
            box["token"] = _solve_radar_token() or ""
        except Exception:
            box["token"] = ""

    thread = threading.Thread(target=run, name="oaics-radar", daemon=True)
    box["thread"] = thread
    thread.start()
    print("[oaics-radar] 后台求解已启动")


def _radar_token_from(out: dict) -> str:
    box = out.get("_radar") or {}
    thread = box.get("thread")
    if thread is not None:
        thread.join(timeout=RADAR_TIMEOUT)
    token = box.get("token") or ""
    if token:
        print("[oaics-radar] 使用预解 token len=%s" % len(token))
        return token
    if thread is not None and thread.is_alive():
        print("[oaics-radar] 预解超时，不再同步重解")
        return ""
    print("[oaics-radar] 预解未就绪，同步补解")
    return _solve_radar_token() or ""


def _generic_retry(out: dict, due=None) -> dict:
    _start_radar_solver(out)
    detail = {}
    if due:
        detail["due"] = due
    return {
        "state": "generic_retry",
        "decline": "generic_decline",
        "msg": "",
        "detail": detail,
    }


def _attestation_value() -> str:
    try:
        p = os.environ.get("OAICS_ATTESTATION", "/opt/dpr/work/attestation.json")
        v = json.load(open(p, encoding="utf-8"))
        return v.get("value", "") if isinstance(v, dict) else v
    except Exception:
        return ""


BILL_AK = {"line1": "120 4th St", "city": "Juneau", "country": "US",
           "postal_code": "99801", "state": "AK"}


def _extract_due(j: dict):
    """从 oaics 建单响应提取应付金额（分）。checkout_state.lineItems[0].subtotal 或 total。

    2026-10-15 起 checkout_state.total 变成了嵌套结构
    （total.total / total.subtotal 各带 minorUnitsAmount），不再是平铺的
    minorUnitsAmount，所以两层都要试；lineItems 仍作为最终兜底。
    """
    try:
        cs_state = j.get("checkout_state") or {}
        if isinstance(cs_state, str):
            cs_state = json.loads(cs_state)
        if isinstance(cs_state, dict):
            total = cs_state.get("total") or {}
            if isinstance(total, dict):
                for node in (total, total.get("total"), total.get("subtotal")):
                    v = node.get("minorUnitsAmount") if isinstance(node, dict) else None
                    if isinstance(v, int) and v > 0:
                        return v
            items = cs_state.get("lineItems") or cs_state.get("line_items") or []
            if items and isinstance(items[0], dict):
                for key in ("subtotal", "total", "unitAmount"):
                    node = items[0].get(key)
                    v = node.get("minorUnitsAmount") if isinstance(node, dict) else None
                    if isinstance(v, int) and v > 0:
                        return v
    except Exception:
        pass
    return None


def _extract_tax_due(cs: dict):
    """从 taxes 响应的 checkout_session 取应付金额（分）。

    旧结构把金额放在 checkout_session.amount_total；2026-10-15 实测改成
    checkout_session.checkout_state.total.{total,subtotal}.minorUnitsAmount，
    顶层字段直接消失。这条路径读空会让 tax_halt 把免税单判成 TAX_PRESENT
    （扣款前硬停）——线上表现为支付全量"税额不符"，与账号质量无关。
    """
    if not isinstance(cs, dict):
        return None

    def _minor(node):
        if isinstance(node, dict):
            v = node.get("minorUnitsAmount")
            if isinstance(v, int) and v > 0:
                return v
        return None

    v = cs.get("amount_total")
    if isinstance(v, int) and v > 0:
        return v
    if isinstance(v, str) and v.strip().isdigit() and int(v) > 0:
        return int(v)
    # currency_amount / 其他同义字段的兼容
    for key in ("total", "total_amount", "due"):
        node = cs.get(key)
        got = _minor(node)
        if got:
            return got

    state = cs.get("checkout_state") or {}
    if isinstance(state, str):
        try:
            state = json.loads(state)
        except Exception:
            state = {}
    if isinstance(state, dict):
        total = state.get("total")
        if isinstance(total, dict):
            for node in (total, total.get("total"), total.get("subtotal")):
                got = _minor(node)
                if got:
                    return got
        items = state.get("lineItems") or state.get("line_items") or []
        if items and isinstance(items[0], dict):
            for key in ("subtotal", "total", "unitAmount"):
                got = _minor(items[0].get(key))
                if got:
                    return got
    return None


_REGION_MISMATCH_DETAIL = "billing country must match request country"
_ALREADY_PAID_DETAIL = "user is already paid"
_PAYMENT_REFERENCE_KEYS = frozenset({
    "checkoutsession", "checkoutsessionid", "paymentintent", "paymentintentid",
    "clientsecret",
})
_PAYMENT_OWNERSHIP_REFERENCE_RE = re.compile(
    r"(?i)(?<![a-z0-9_])(?:oaics_[a-z0-9_]+|cs_(?:live|test)_[a-z0-9_]+|"
    r"pi_[a-z0-9_]+)(?![a-z0-9_])"
)
_PAYMENT_REFERENCE_RE = re.compile(
    r"(?i)(?<![a-z0-9_])(?:oaics_[a-z0-9_]+|cs_(?:live|test)_[a-z0-9_]+|"
    r"ctoken_[a-z0-9_]+|pk_(?:live|test)_[a-z0-9_]+|pi_[a-z0-9_]+)"
    r"(?![a-z0-9_])"
)
_PROXY_CREDENTIAL_RE = re.compile(
    r"(?i)(?P<scheme>(?:https?|socks5h?|socks5)://)[^/@\s]+@"
)


def _has_payment_reference(value) -> bool:
    """Reject failover when an error envelope carries any payment reference."""
    if isinstance(value, dict):
        for key, item in value.items():
            normalized_key = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if normalized_key in _PAYMENT_REFERENCE_KEYS and item not in (None, "", [], {}):
                return True
            if _has_payment_reference(item):
                return True
    elif isinstance(value, list):
        return any(_has_payment_reference(item) for item in value)
    elif isinstance(value, str):
        # Fail closed when a provider nests a raw Stripe reference below a
        # generic key such as ``id`` rather than one of the known field names.
        # ASCII lookarounds deliberately still match identifiers immediately
        # next to Chinese diagnostic text; ``\b`` does not because CJK letters
        # are Unicode word characters.
        return bool(_PAYMENT_OWNERSHIP_REFERENCE_RE.search(value))
    return False


def _is_authoritative_checkout_region_mismatch(status: int, text: str) -> bool:
    """Match only the reviewed pre-charge country mismatch response.

    A broad ``country`` substring is insufficient to authorize another create.
    The response must be structured HTTP 400, carry the exact top-level detail,
    and contain no Checkout or Payment Intent reference at any depth.
    """
    if status != 400:
        return False
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return False
    if not isinstance(payload, dict) or _has_payment_reference(payload):
        return False
    detail = payload.get("detail")
    if not isinstance(detail, str):
        return False
    normalized = " ".join(detail.strip().split()).rstrip(".").lower()
    return normalized == _REGION_MISMATCH_DETAIL


# OpenAI 对出口 IP 的风控拒绝。与“国家不匹配”不同：账号和卡都没问题，
# 是**当前出口 IP 被盯上了**，换一个出口就能过，原地重试只会一直撞同一堵墙。
# 2026-10-15 实测：TASK-20261015-7F05EC08ED55 用出口 ...:12006 连试 3 轮
# 全部被拒，而同一 IP 在一小时前（#100，03:50）还是 OK_PAID。
_RISK_BLOCKED_DETAIL = ("our systems have detected unusual activity. "
                        "please try again later")


def _is_authoritative_checkout_risk_blocked(status: int, text: str) -> bool:
    """Match the reviewed pre-charge IP-risk rejection.

    与区域不匹配同样的严格度：必须结构化 HTTP 400、detail 精确匹配、且
    不含任何 Checkout / PaymentIntent 引用。命中后才允许再发一次建单——
    只是换出口，不是无脑退避重试。
    """
    if status != 400:
        return False
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return False
    if not isinstance(payload, dict) or _has_payment_reference(payload):
        return False
    detail = payload.get("detail")
    if not isinstance(detail, str):
        return False
    normalized = " ".join(detail.strip().split()).rstrip(".").lower()
    return normalized == _RISK_BLOCKED_DETAIL


_CONFIRM_REFUSAL_STATUSES = {
    # confirm 的权威拒绝：HTTP 200 + 结构化 status 且**不含任何支付引用**。
    # confirm 未返回 client_secret ⇒ 卡从未提交 ⇒ 不可能扣款，结算必须是 NO_CHARGE；
    # 且这类应答是上游对「当前不能创建订阅」的最终判定，禁止 15s 退避重试。
    # 2026-09-19 实测：TASK-20260919-E6A24DB6BB0D / FF04405D796D 被当成 net_error
    # → 重试 6 次（每轮重开一个内部 checkout）→ UNKNOWN + 人工强停。
    #
    # 维度定位（2026-09-19 台账证据）：**主要是「支付方式/卡」维度，不是账号**——
    #   卡 7094：16:46/17:14/19:46 在 3 个不同账号上成功 → 20:10/20:13（账号为 free、
    #   首次开单）被 subscription_limit 拒；卡 2384 / 9094 同日同为「3 单后被拒」。
    #   阈值当日收紧：09-17 卡 6913 当日 5 单订阅成功（0594 4 单）、09-18 卡 9634 5 单，
    #   09-19 起同一张卡第 4 单即被拒。同一账号在建单阶段被拒仍走 already_paid。
    "subscription_limit": (
        "SUBSCRIPTION_LIMIT_REACHED",
        "该卡或该账号已达到当日订阅上限，本次未扣款",
    ),
    "already_paid": ("ACCOUNT_SUBSCRIPTION_ACTIVE", "账号订阅没有到期"),
}
_CONFIRM_REFUSAL_ALLOWED_KEYS = {"status", "message", "detail", "error", "code"}


def _authoritative_confirm_refusal(payload) -> tuple[str, str] | None:
    """识别 confirm 的权威拒绝（严格匹配：结构化 status + 无任何支付引用）。

    分类会改变重试与结算语义（终态 + NO_CHARGE），因此不接受模糊匹配：
    出现任何未知键、嵌套结构或支付引用（pi_/cs_/seti_/pm_/in_/ch_）时一律回落 net_error。
    """
    if not isinstance(payload, dict):
        return None
    status = str(payload.get("status") or "").strip().lower()
    mapped = _CONFIRM_REFUSAL_STATUSES.get(status)
    if mapped is None:
        return None
    for key, value in payload.items():
        if str(key) not in _CONFIRM_REFUSAL_ALLOWED_KEYS:
            return None
        if isinstance(value, (dict, list)):
            return None
        if isinstance(value, str) and value.strip().lower().startswith(
            ("pi_", "cs_", "seti_", "pm_", "in_", "ch_")
        ):
            return None
    return mapped


def _is_authoritative_checkout_already_paid(status: int, text: str) -> bool:
    """Recognize the reviewed, pre-charge "already paid" checkout rejection.

    This classification changes retry and settlement behavior, so a loose
    substring match is not sufficient.  Require the exact structured HTTP 400
    response and reject any envelope that already contains a Checkout or
    Payment Intent reference.
    """
    if status != 400:
        return False
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return False
    if not isinstance(payload, dict) or _has_payment_reference(payload):
        return False
    detail = payload.get("detail")
    if not isinstance(detail, str):
        return False
    normalized = " ".join(detail.strip().split()).rstrip(".").lower()
    return normalized == _ALREADY_PAID_DETAIL


def _pool_label(value: str) -> str:
    normalized = str(value or "").strip().lower()
    return normalized if re.fullmatch(r"[a-z0-9_-]{1,32}", normalized) else ""


def _report_active_proxy_failure(reason: str) -> dict:
    reporter = getattr(pure_pay, "report_active_proxy_failure", None)
    if not callable(reporter):
        return {}
    try:
        value = reporter(reason)
        return value if isinstance(value, dict) else {}
    except Exception as exc:
        # Health accounting must never replace a payment result.
        print(f"[oaics] 代理健康回报失败 {type(exc).__name__}")
        return {}


def _last_sentinel_transport_failed() -> bool:
    reader = getattr(pure_pay, "last_sentinel_diagnostics", None)
    if not callable(reader):
        return False
    try:
        value = reader()
    except Exception:
        return False
    return isinstance(value, dict) and value.get("outcome") == "transport_error"


def _last_sentinel_auth_outcome() -> str | None:
    reader = getattr(pure_pay, "last_sentinel_diagnostics", None)
    if not callable(reader):
        return None
    try:
        value = reader()
    except Exception:
        return None
    outcome = value.get("outcome") if isinstance(value, dict) else None
    return outcome if outcome in {"token_expired", "token_invalid"} else None


def _access_token_failure(out: dict, state: str) -> dict:
    detail = out.setdefault("detail", {})
    detail["outcome_step"] = "session_refresh"
    out.update({
        "state": state,
        "msg": (
            "登录凭证已失效，请重新登录后获取新的 Session"
            if state == "token_invalid"
            else "Access Token 已过期，请重新登录后重新提交"
        ),
    })
    return out


def _checkout_session_family(value) -> str:
    """Return a non-sensitive routing label for a Checkout Session id."""
    session_id = str(value or "").strip()
    if session_id.startswith("oaics_"):
        return "internal"
    if session_id.startswith(("cs_live_", "cs_test_")):
        return "external"
    return "unknown"


def _hard_decline(payment_error) -> bool:
    """Stripe/issuer already said another attempt is pointless.

    ``advice_code`` comes from the network/issuer via Stripe; only the
    explicit ``do_not_try_again`` value may suppress the automatic Radar
    retry round.  Unknown or missing advice keeps the existing retry.
    """
    if not isinstance(payment_error, dict):
        return False
    advice = str(payment_error.get("advice_code") or "").strip().lower()
    return advice == "do_not_try_again"


def _payment_error_facts(payment_error, step: str) -> dict:
    """Non-sensitive decline facts safe for the worker outcome."""
    facts = {"declined_at_step": step}
    if isinstance(payment_error, dict):
        for key in ("decline_code", "advice_code", "network_advice_code"):
            value = payment_error.get(key)
            if isinstance(value, str) and value and len(value) <= 64:
                facts[key] = value
    return facts


_DPR_FALLBACK_ROUTE = "dpr_external_checkout"
_DPR_PAYMENT_PHASES = frozenset({
    "approval_required", "approving", "approved", "polling", "observed",
})


def _load_dpr_processor():
    """Load the production DPR engine lazily so OAICS remains the fast path."""
    import importlib

    return importlib.import_module("dpr_processor")


def _card_spec_from_parsed(card: dict) -> str:
    """Rebuild DPR's in-memory card argument without ever logging it."""
    month = str(card.get("exp_month") or "").strip().zfill(2)
    return "{}|{}/{}|{}".format(
        str(card.get("number") or "").strip(),
        month,
        str(card.get("exp_year") or "").strip(),
        str(card.get("cvc") or "").strip(),
    )


def _redact_payment_references(value) -> str:
    text = _PAYMENT_REFERENCE_RE.sub("[payment-reference]", str(value or ""))
    text = _PROXY_CREDENTIAL_RE.sub(
        lambda match: f"{match.group('scheme')}[proxy-credentials]@", text,
    )
    return text[:200]


def _safe_processor_detail(raw_detail) -> dict:
    """Allow-list non-secret lifecycle facts for Worker/result diagnostics."""
    if not isinstance(raw_detail, dict):
        return {}
    safe: dict = {}
    for key in (
        "due", "expected_due", "amount_total", "http_status",
        "proxy_ready_count", "proxy_cooling_pools", "proxy_retry_after_seconds",
        "region_mismatch_retries",
    ):
        value = raw_detail.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            safe[key] = value
    for key in (
        "has_checkout", "has_payment_intent", "fallback_used",
        "proxy_unavailable", "recovered",
    ):
        if raw_detail.get(key) is True:
            safe[key] = True
    for key in ("outcome_step", "checkout_session_family", "protocol_route",
                "confirm", "billing_country", "openai_status",
                "decline_code", "advice_code", "network_advice_code",
                "proxy_pool", "declined_at_step", "retry_suppressed"):
        value = raw_detail.get(key)
        if isinstance(value, str) and re.fullmatch(r"[a-z0-9_-]{1,64}", value):
            safe[key] = value
    for key in ("region_mismatch_from_pool", "region_mismatch_to_pool"):
        value = _pool_label(raw_detail.get(key) or "")
        if value:
            safe[key] = value
    poll = raw_detail.get("poll")
    if isinstance(poll, (list, tuple)) and poll:
        safe["poll"] = [
            _redact_payment_references(item)[:80] for item in poll[:2]
        ]
    return safe


def _dpr_fallback_result(result, task_id: str) -> dict:
    """Minimise a DPR result before it crosses the processor boundary.

    The legacy DPR engine keeps raw Checkout identifiers in ``detail`` for its
    own diagnostics. The exchange worker receives only lifecycle facts;
    recovery references remain in the root-only journal.
    """
    if not isinstance(result, dict):
        result = {"state": "net_error", "decline": "", "msg": "DPR 处理器未返回结果"}
    raw_detail = result.get("detail") if isinstance(result.get("detail"), dict) else {}
    try:
        journal = load_journal(task_id)
    except (ValueError, OSError, json.JSONDecodeError):
        journal = {}
    phase = str(journal.get("phase") or "")
    raw_state = str(result.get("state") or "net_error")
    # The standalone DPR engine calls its pre-confirm amount guard
    # ``amount_mismatch``.  OAICS exposes one canonical tax-guard state so the
    # exchange outcome cannot misclassify it as a retryable network failure.
    state = "tax_present" if raw_state in {"amount_mismatch", "tax_present"} else raw_state
    # DPR 链的 approve 权威拒绝时已做过只读核对：verified_absent=True 表示
    # “确实无 PI”，此时不能被 journal 阶段（approving 等）反向抬成 has_payment_intent。
    verified_absent = result.get("no_payment_reference") is True
    openai_status = raw_detail.get("openai_status")
    safe_detail = {
        "outcome_step": "dpr_fallback",
        "has_checkout": bool(journal.get("checkout_session_id")),
        "has_payment_intent": False if verified_absent else bool(
            raw_detail.get("has_payment_intent")
            or journal.get("pi_id")
            or journal.get("client_secret")
            or raw_state in {"succeeded", "requires_payment_method", "requires_action"}
            or phase in _DPR_PAYMENT_PHASES
        ),
        "checkout_session_family": "external",
        "protocol_route": "dpr_fallback",
        "fallback_used": True,
    }
    if isinstance(openai_status, str) and re.fullmatch(r"[a-z0-9_]{1,32}", openai_status):
        safe_detail["openai_status"] = openai_status
    due = raw_detail.get("due")
    if isinstance(due, int) and not isinstance(due, bool) and due > 0:
        safe_detail["due"] = due
        safe_detail["amount_total"] = due
    expected_due = raw_detail.get("expected_due")
    if isinstance(expected_due, int) and not isinstance(expected_due, bool) and expected_due > 0:
        safe_detail["expected_due"] = expected_due
    poll = raw_detail.get("poll")
    if isinstance(poll, (list, tuple)) and poll:
        safe_detail["poll"] = [
            _redact_payment_references(item)[:80] for item in poll[:2]
        ]
    confirm = raw_detail.get("confirm")
    if isinstance(confirm, str) and confirm:
        safe_detail["confirm"] = _redact_payment_references(confirm)[:80]
    if raw_detail.get("recovered") is True:
        safe_detail["recovered"] = True
    payload = {
        "state": state,
        "decline": _redact_payment_references(result.get("decline"))[:80],
        "msg": _redact_payment_references(result.get("msg")),
        "detail": safe_detail,
    }
    # 权威拒绝的事实必须穿过边界：外层映射靠它决定终态与结算，
    # 否则 approve_refused 会退化成普通 net_error（可重试）。
    refusal_code = str(result.get("refusal_code") or "")
    if refusal_code:
        payload["refusal_code"] = refusal_code
        payload["no_payment_reference"] = verified_absent
    return payload


def _run_dpr_fallback(acct: dict, card: dict, plan: str, task_id: str,
                      bill_name: str, billing: str, poll_sec: int,
                      checkout_session_id: str = "", publishable_key: str = "",
                      standard_seats=None, premium_seats=None) -> dict:
    """Hand one external OAICS checkout to DPR and resume it idempotently."""
    journal = load_journal(task_id)
    route_started = journal.get("protocol_route") == _DPR_FALLBACK_ROUTE
    cs = str(checkout_session_id or journal.get("checkout_session_id") or "")
    pk = str(publishable_key or journal.get("publishable_key") or "")
    family = _checkout_session_family(cs)

    # This is the ownership boundary. Persist it before DPR sends any payment
    # request. A restart will enter this route again and can only reuse ``cs``.
    changes = {
        "outcome_step": "dpr_fallback",
        "protocol_route": _DPR_FALLBACK_ROUTE,
        "checkout_session_family": family,
        "checkout_session_id": cs,
        "publishable_key": pk,
        "plan": plan,
        "durable": True,
    }
    if not route_started:
        changes["phase"] = "dpr_fallback"
    if not journal.get("stripe_session_id"):
        changes["stripe_session_id"] = str(uuid.uuid4())
    save_journal(task_id, **changes)
    mark_step("dpr_fallback")

    facts = {
        "outcome_step": "dpr_fallback",
        "has_checkout": bool(cs),
        "has_payment_intent": False,
        "checkout_session_family": family,
        "protocol_route": "dpr_fallback",
        "fallback_used": True,
    }
    if family != "external" or not pk:
        # Never compensate for an incomplete ownership record by creating a new
        # Checkout Session. This is a pre-card terminal condition.
        print(f"[oaics] DPR 接管记录不完整 family={family} has_pk={bool(pk)}")
        return {
            "state": "unsupported_checkout",
            "decline": "",
            "msg": "外部结账单缺少 DPR 接管所需参数，已在提交卡凭证前停止",
            "detail": facts,
        }

    print("[oaics] checkout family=external → DPR 全链路接管（复用原支付单）")
    try:
        dpr_processor = _load_dpr_processor()
        dpr_processor.JOURNAL_DIR = JOURNAL_DIR
        # The module can already be resident in a long-lived import process;
        # keep both engines on the same recovery directory explicitly instead
        # of relying on import order.
        runner = getattr(dpr_processor, "pure_pay_task", None)
        if not callable(runner):
            raise RuntimeError("DPR 处理器缺少 pure_pay_task")
        # 失败关闭：只把 DPR 链真正支持的国家交给它（ph/eg；my 与 PH 共用 PHP）。
        # 2026-09-20 CL 上线：CL(P) 只在 oaics 原生链验证过，DPR 链未验证——
        # 旧版 normalize 会把 cl 静默归一化为 ph 后调用 DPR，存在按 PHP 计费的风险。
        country = str(billing or "ph").strip().lower()
        dpr_supported = frozenset(
            getattr(dpr_processor, "COUNTRY_CURRENCIES", {}) or {}
        )
        # 空表（旧版/替身模块）不拦截，交由 dpr_processor 自身的入口检查兜底；
        # 真实模块恒有 COUNTRY_CURRENCIES，生产路径仍在此提前失败关闭。
        if dpr_supported and country not in dpr_supported and country != "my":
            print(f"[oaics] DPR 兜底链不支持国家 {country}（external 单无法接管）")
            facts["billing_country"] = country
            return {
                "state": "unsupported_checkout",
                "decline": "",
                "msg": ("外部结账单的充值国家不在 DPR 兜底链支持范围内，"
                        "已在提交卡凭证前停止"),
                "detail": facts,
            }
        result = runner(
            acct,
            _card_spec_from_parsed(card),
            plan,
            task_id,
            billing=country,
            poll_sec=poll_sec,
            bill_name=bill_name,
            auto_cancel=False,
            expected_due=expected_due_cents(plan, country, standard_seats, premium_seats),
            expected_currency=expected_currency(country),
        )
    except Exception as exc:
        result = {
            "state": "net_error",
            "decline": "",
            "msg": f"DPR 接管异常 {type(exc).__name__}",
            "detail": {},
        }
    return _dpr_fallback_result(result, task_id)


def _verification_context(task_id: str) -> dict | None:
    """Load continuation material from the root-only shared journal.

    Both the OAICS-native and external ``cs_live`` routes arrive here. The DPR
    helper may perform one read-only Payment Page lookup when the external
    response is the first place the PaymentIntent becomes visible.
    """
    try:
        helper = getattr(_load_dpr_processor(), "verification_context", None)
        return helper(task_id) if callable(helper) else None
    except Exception as exc:
        print(f"[oaics] 安全验证上下文提取失败 {type(exc).__name__}")
        return None


def _custom_checkout_task(acct, card, plan, task_id, bill_name, email, billing, poll_sec, out):
    """custom checkout 流程（2026-12-24 成功抓包复刻，由 GPT_CUSTOM_CHECKOUT=1 启用）。"""
    try:
        import custom_checkout as _cc
    except Exception as exc:  # noqa: BLE001
        out.update({"state": "net_error", "msg": "custom_checkout 导入失败: %s" % str(exc)[:120]})
        return out
    proxy = None
    try:
        proxy = pure_pay.rotate_proxy(advance_cursor=False)
        if proxy:
            binder = getattr(pure_pay, "bind_proxy", None)
            if callable(binder):
                binder(proxy)
    except Exception:  # noqa: BLE001
        proxy = None
    p1 = str(os.environ.get("GPT_CC_HCAPTCHA_P1") or "").strip()
    if not p1 and str(os.environ.get("GPT_CC_USE_SOLVER", "") or "") == "1":
        try:
            p1 = _solve_radar_token() or ""
        except Exception:  # noqa: BLE001
            p1 = ""
    if p1:
        print("[cc] hcaptcha P1 token len=%d" % len(p1))
    out.setdefault("detail", {})["hcaptcha_p1"] = bool(p1)
    try:
        r = _cc.pay_custom_checkout(acct, card, plan=plan, billing=billing or "us",
                                    bill_name=bill_name, email=email, proxy=proxy,
                                    task_id=task_id, hcaptcha_p1=p1)
    except Exception as exc:  # noqa: BLE001
        out.update({"state": "net_error", "msg": "%s: %s" % (type(exc).__name__, str(exc)[:150])})
        return out
    out.update({"state": r.get("state") or "net_error", "decline": r.get("decline") or "",
                "msg": r.get("msg") or "", "detail": r.get("detail") or {}})
    return out


def pure_pay_task(acct: dict, card_spec: str, plan: str, task_id: str,
                  billing: str = "ph", poll_sec: int | None = None,
                  bill_name: str = "", auto_cancel: bool = False,
                  account_recent_decline: bool = False,
                  standard_seats=None, premium_seats=None) -> dict:
    """oaics 纯协议支付（无 Radar 挑战；免打码优先，generic 自动补 radar 重试）。

    state ∈ {succeeded, requires_action, requires_payment_method,
             token_expired, rate_limited, unsupported_checkout, net_error,
             generic_retry}
    """
    out = {"state": "?", "decline": "", "msg": "", "detail": {}}
    try:
        if pure_pay is None:
            raise RuntimeError("运行库未安装")
        if not bill_name:
            raise ValueError("新任务缺少已固定的 bill_name")
        email = (acct.get("user") or {}).get("email", "")
        if not email:
            out.update({"state": "net_error",
                        "msg": "账号 JSON 缺少 user.email，无法确定账单邮箱"})
            return out

        # 价格优先模式允许先不带卡：这一轮只建单取价，卡由控制台按实价开好后回填
        if card_spec:
            cc, exp, cvc = [p.strip() for p in card_spec.split("|")]
            mm, yy = exp.split("/")
            card = {"number": cc.replace(" ", ""), "exp_month": mm, "exp_year": yy, "cvc": cvc}
        else:
            card = {}

        if str(os.environ.get("GPT_CUSTOM_CHECKOUT", "") or "").strip() == "1" and card:
            return _custom_checkout_task(acct, card, plan, task_id, bill_name, email,
                                         billing, poll_sec, out)

        r = None
        seconds = POLL_SECONDS if poll_sec is None else max(15, int(poll_sec))
        persisted_journal = load_journal(task_id)
        if persisted_journal.get("protocol_route") == _DPR_FALLBACK_ROUTE:
            # A resumed fallback goes straight to the DPR owner. Avoid consuming
            # one OAICS proxy only to have the DPR full chain rotate again.
            begin_attempt()
            return _run_dpr_fallback(
                acct, card, plan, task_id, bill_name, billing, seconds,
                standard_seats=standard_seats, premium_seats=premium_seats,
            )
        for attempt, need_radar in enumerate((False, True)):
            begin_attempt()
            if need_radar:
                _start_radar_solver(out)
            proxy = pure_pay.rotate_proxy(advance_cursor=not need_radar)
            if not proxy:
                current_journal = load_journal(task_id)
                has_payment_reference = _has_payment_reference(current_journal)
                try:
                    availability = pure_pay.proxy_availability_snapshot()
                except Exception:
                    availability = {}
                if not isinstance(availability, dict):
                    availability = {}
                out.update({
                    "state": "net_error",
                    "msg": (
                        "暂无通过健康检查的 PH 代理，原支付单暂待核对"
                        if has_payment_reference
                        else "暂无通过健康检查的 PH 代理，支付尚未开始"
                    ),
                })
                detail = out.setdefault("detail", {})
                detail.update({
                    # Only the absence of every durable payment reference may
                    # enter the NO_CHARGE capacity-wait path.  A recovery with
                    # an existing Checkout/PI remains ordinary UNKNOWN
                    # reconciliation and keeps the CDK/card held.
                    "proxy_unavailable": not has_payment_reference,
                    "has_checkout": bool(
                        current_journal.get("checkout_session_id")
                    ),
                    "has_payment_intent": bool(
                        current_journal.get("pi_id")
                        or current_journal.get("client_secret")
                    ),
                    "protocol_route": current_journal.get("protocol_route"),
                    "proxy_ready_count": int(
                        availability.get("ready_count") or 0
                    ),
                    "proxy_cooling_pools": int(
                        availability.get("cooling_pools") or 0
                    ),
                    "proxy_retry_after_seconds": int(
                        availability.get("retry_after_seconds") or 20
                    ),
                })
                return out
            binder = getattr(pure_pay, "bind_proxy", None)
            if callable(binder):
                binder(proxy)
            pool_label = _pool_label(os.environ.get("DPR_PREFETCH_POOL", ""))
            if pool_label:
                out.setdefault("detail", {})["proxy_pool"] = pool_label
            print(f"[oaics] attempt={attempt + 1} radar={'on' if need_radar else 'off'}")
            r = _oaics_once(acct, card, plan, task_id, bill_name, email, proxy,
                            billing, need_radar, seconds, out,
                            skip_radar_retry=account_recent_decline,
                            standard_seats=standard_seats,
                            premium_seats=premium_seats)
            if r.get("state") != "generic_retry":
                r.pop("_radar", None)
                return r
            _start_radar_solver(out)
            print("[oaics] generic_decline → 下一轮带 radar token（2cap 已并行）")
        if isinstance(r, dict):
            r.pop("_radar", None)
        return r
    except Exception as exc:
        out.update({
            "state": "net_error",
            "msg": f"{type(exc).__name__}: {_redact_payment_references(exc)}",
        })
        out.pop("_radar", None)
        return out


def _oaics_once(acct, card, plan, task_id, bill_name, email, proxy,
                billing, need_radar, poll_sec, out, skip_radar_retry=False,
                standard_seats=None, premium_seats=None):
    """单轮 oaics 链：journal 恢复 → 建单 → ctoken → confirm → PI confirm → poll。"""
    persisted_journal = load_journal(task_id)
    try:
        region_retry_count = max(0, int(persisted_journal.get("region_mismatch_retries") or 0))
    except (TypeError, ValueError):
        region_retry_count = 0
    if region_retry_count:
        detail = out.setdefault("detail", {})
        detail["region_mismatch_retries"] = region_retry_count
        for key in ("region_mismatch_from_pool", "region_mismatch_to_pool"):
            label = _pool_label(persisted_journal.get(key) or "")
            if label:
                detail[key] = label
    if persisted_journal.get("protocol_route") == _DPR_FALLBACK_ROUTE:
        # DPR owns this task from the moment an external Checkout Session is
        # durably recorded. Resume it before any OAICS refresh or create.
        return _run_dpr_fallback(
            acct, card, plan, task_id, bill_name, billing, poll_sec,
            standard_seats=standard_seats, premium_seats=premium_seats,
        )
    if need_radar:
        # generic 第二轮必须新开 checkout；旧 PI 已是 requires_payment_method，
        # 若仍按 journal 恢复会被当成终态，radar 重试等于没做。
        save_journal(
            task_id,
            pi_id="",
            client_secret="",
            publishable_key="",
            phase="radar_retry",
            durable=True,
        )
        journal = {}
    else:
        journal = persisted_journal
    pi_id = str(journal.get("pi_id") or "")
    secret = str(journal.get("client_secret") or "")

    # 恢复：已有 PI → 直接轮询（防双扣）
    if pi_id and secret:
        mark_step("recovery")
        pk0 = str(journal.get("publishable_key") or "")
        stt, decl, _ = _poll_pi(proxy, pi_id, secret, 15, pk0)
        print(f"[oaics-recover] PI={stt} decl={decl}")
        due0 = journal.get("payment_due")
        if _terminal_payment_state(stt):
            return _payment_result(
                (stt, decl, None),
                due=due0,
                facts={
                    "has_checkout": bool(journal.get("checkout_session_id")),
                    "has_payment_intent": True,
                },
            )
        if stt == "timeout":
            # 查询失败/超时：保留 journal（PI 可能 succeeded），交外层 retryable 重试
            return {"state": "net_error",
                    "msg": "PI 状态查询超时（journal 保留，下次恢复查询防双扣）",
                    "detail": {"recovered_pi": pi_id}}
        # PI 非终态但可查（canceled/requires_payment_method 之外的异常）→ 保留 journal
        if stt not in ("requires_payment_method", "requires_action", "canceled"):
            return {"state": "net_error",
                    "msg": f"PI 异常状态 {stt}（journal 保留）",
                    "detail": {"recovered_pi": pi_id}}
        # requires_payment_method/canceled 终态 → 清记录走新链（安全：无成功扣款）
        try:
            _journal_path(task_id).unlink(missing_ok=True)
        except OSError:
            pass
        journal = {}

    def mark(step: str, *, durable: bool = False) -> None:
        mark_step(step)
        save_journal(task_id, phase=step, outcome_step=step, durable=durable)
        out.setdefault("detail", {})["outcome_step"] = step

    # 账号/凭证
    mark("session_refresh")
    refresh_diagnostics: dict = {}
    acct = pure_pay.refresh_session(acct, diagnostics=refresh_diagnostics)
    if os.environ.get("DPR_SESSION_CHECKPOINT_ENABLED") == "1":
        import session_handoff
        session_handoff.save(task_id, "payment", acct)
    if refresh_diagnostics.get("outcome") == "transport_error":
        # A dead/slow proxy already failed before any checkout or payment
        # reference exists. Replace it now so Sentinel does not spend another
        # timeout on the same egress. This is a one-shot, pre-charge failover.
        print("[oaics] session 刷新传输失败 → 充值前立即换代理")
        _report_active_proxy_failure("session_refresh_transport")
        try:
            replacement = pure_pay.rotate_proxy(advance_cursor=False) or ""
        except Exception as exc:
            print(f"[oaics] session 换代理异常 {type(exc).__name__}")
            replacement = ""
        if replacement and replacement != proxy:
            binder = getattr(pure_pay, "bind_proxy", None)
            if callable(binder):
                binder(replacement)
            proxy = replacement
            begin_attempt()
            mark("session_refresh")
            retry_diagnostics: dict = {}
            acct = pure_pay.refresh_session(acct, diagnostics=retry_diagnostics)
            if os.environ.get("DPR_SESSION_CHECKPOINT_ENABLED") == "1":
                session_handoff.save(task_id, "payment", acct)
            if retry_diagnostics.get("outcome") == "transport_error":
                _report_active_proxy_failure("session_refresh_transport")

    # refresh 200 只证明 NextAuth 的 session JWT 还在，不证明底层 OAuth grant 还有效。
    # 已废账号的 ST 依然能换出新 AT，但那个 AT 过不了 backend API —— 这里先花一次
    # 轻量只读请求确认，别再用一整条 sentinel 链路去发现同一件事。附带好处是结论
    # 从「凭证过期」变成明确的「号已废」，任务日志里才分得清这两种情况。
    session_check = pure_pay.validate_session(acct)
    out.setdefault("detail", {})["session_selfcheck"] = session_check
    if session_check.get("status") == "revoked":
        print("[oaics] 会话自检：AT 已被撤销（%s, HTTP %s, %sms）→ 跳过 sentinel 直接判失效"
              % (session_check.get("error_code"), session_check.get("http_status"),
                 session_check.get("ms")))
        return _access_token_failure(out, "token_invalid")

    mark("sentinel")
    hdrs, cookie = pure_pay.build_account_env(acct)
    hdrs = pure_pay._rotate_sentinel(hdrs, cookie)
    if not hdrs.get("openai-sentinel-token") and (auth_outcome := _last_sentinel_auth_outcome()):
        print("[oaics] Sentinel 确认登录凭证已过期或失效")
        return _access_token_failure(out, auth_outcome)
    if not hdrs.get("openai-sentinel-token"):
        # 2026-09-07 提速：同轮换出口 IP + 新 device-id 重试一次。
        # sentinel 失败多为代理质量/瞬态（prepare/req 网络），此前直接放弃
        # 整轮 → 30s 退避 + 全链重跑；换 IP 后大概率同轮自愈（≈+5~10s）。
        print("[oaics] sentinel 失败 → 换代理 + 新身份同轮重试")
        if _last_sentinel_transport_failed():
            _report_active_proxy_failure("sentinel_transport")
        try:
            proxy2 = pure_pay.rotate_proxy(advance_cursor=False) or proxy
            binder2 = getattr(pure_pay, "bind_proxy", None)
            if callable(binder2):
                binder2(proxy2)
        except Exception as exc:
            print(f"[oaics] sentinel 换代理异常 {_redact_payment_references(exc)[:80]}")
            proxy2 = proxy
        try:
            hdrs2, cookie2 = pure_pay.build_account_env(acct)
            hdrs2 = pure_pay._rotate_sentinel(hdrs2, cookie2)
        except Exception as exc:
            print(f"[oaics] sentinel 重试异常 {_redact_payment_references(exc)[:80]}")
            hdrs2 = {}
        if not hdrs2.get("openai-sentinel-token") and (auth_outcome := _last_sentinel_auth_outcome()):
            print("[oaics] Sentinel 重试确认登录凭证已过期或失效")
            return _access_token_failure(out, auth_outcome)
        if not hdrs2.get("openai-sentinel-token") and _last_sentinel_transport_failed():
            _report_active_proxy_failure("sentinel_transport")
        if hdrs2.get("openai-sentinel-token"):
            proxy, cookie, hdrs = proxy2, cookie2, hdrs2
            pool = _pool_label(os.environ.get("DPR_PREFETCH_POOL", "")) or "unknown"
            print(f"[oaics] 换代理重试成功（pool={pool}）")
        else:
            print("[oaics] 换代理重试仍失败 → 交外层退避")
    if not hdrs.get("openai-sentinel-token"):
        out.update({"state": "net_error", "msg": "sentinel 换 token 失败"})
        return out

    # ① 建单（oaics：all_plans_pricing_modal）
    mark("checkout_create")
    # ph/my 共用 PHP；eg 用 EGP。EG 建单会返回两类会话（2026-09-17 实测，两种都免税）：
    #   internal oaics_*   → 本函数原生五步链（taxes US AK → due=473684 EGP）
    #   external cs_live_* → DPR 兜底链（tax_region US AK → due=473684 EGP）
    # 缺省会静默回退 ("PH","PHP") —— jp/ca 不在表里时建单会用菲律宾比索下单，
    # 表现为 taxes 返回 amount_total=891964（PH pro20 价）而账单国是 JP，
    # 随后 tax 护栏报「账单税额与预期不符」硬停。新增国家必须补进这张表。
    b_country, b_cur = {
        "ph": ("PH", "PHP"),
        "my": ("MY", "PHP"),
        "eg": ("EG", "EGP"),
        "cl": ("CL", "CLP"),
        "jp": ("JP", "JPY"),
        "ca": ("CA", "CAD"),
        "us": ("US", "USD"),
        "gb": ("GB", "GBP"),
        "au": ("AU", "AUD"),
        "sg": ("SG", "SGD"),
    }.get(str(billing or "").strip().lower(), ("PH", "PHP"))
    checkout = {"entry_point": "all_plans_pricing_modal",
                "plan_name": PLAN_API.get(plan, "chatgptplusplan"),
                "billing_details": {"country": b_country, "currency": b_cur},
                "checkout_ui_mode": "custom"}
    if plan == "business":
        checkout["team_plan_data"] = business_team_plan_data(
            task_id, standard_seats or 2, premium_seats or 0
        )
    body = json.dumps(checkout).encode()
    chdrs = dict(hdrs)
    chdrs["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
    chdrs["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
    st, txt = pure_pay.pure_post("https://chatgpt.com/backend-api/payments/checkout",
                                 chdrs, body, cookie)
    _region_mismatch = _is_authoritative_checkout_region_mismatch(st, txt)
    _risk_blocked = _is_authoritative_checkout_risk_blocked(st, txt)
    if (
        (_region_mismatch or _risk_blocked)
        and not _has_payment_reference(persisted_journal)
        and region_retry_count < 1
    ):
        failure_kind = "country_mismatch" if _region_mismatch else "ip_risk_blocked"
        failed_pool = _pool_label(os.environ.get("DPR_PREFETCH_POOL", ""))
        retry_proxy = ""
        retry_pool = ""
        if failed_pool:
            print(f"[oaics] checkout 被拒（{failure_kind}），立即换出口（from={failed_pool}）")
            _report_active_proxy_failure(failure_kind)
            try:
                if _region_mismatch:
                    # 国家不匹配：必须换到另一个池，否则新出口还是同一国家
                    retry_proxy = pure_pay.rotate_proxy(
                        advance_cursor=False, exclude_pool=failed_pool,
                    )
                else:
                    # IP 风控：只是这个出口被盯上，同池换一个出口就够，
                    # 强制换池反而会把可用的池浪费掉
                    retry_proxy = pure_pay.rotate_proxy(advance_cursor=True)
                retry_pool = _pool_label(os.environ.get("DPR_PREFETCH_POOL", ""))
            except Exception as exc:
                print(f"[oaics] checkout 换出口失败 {type(exc).__name__}")
        if (
            retry_proxy
            and retry_proxy != proxy
            and retry_pool
            and (retry_pool != failed_pool or not _region_mismatch)
        ):
            region_retry_count += 1
            # Persist the one-shot retry before the second create. A process
            # restart must not authorize another immediate compensation loop.
            save_journal(
                task_id,
                phase="checkout_create",
                outcome_step="checkout_create",
                region_mismatch_retries=region_retry_count,
                region_mismatch_from_pool=failed_pool,
                region_mismatch_to_pool=retry_pool,
                durable=True,
            )
            detail = out.setdefault("detail", {})
            detail.update({
                "region_mismatch_retries": region_retry_count,
                "region_mismatch_from_pool": failed_pool,
                "region_mismatch_to_pool": retry_pool,
            })
            begin_attempt()
            binder = getattr(pure_pay, "bind_proxy", None)
            if callable(binder):
                binder(retry_proxy)
            proxy = retry_proxy
            mark("session_refresh")
            acct = pure_pay.refresh_session(acct)
            if os.environ.get("DPR_SESSION_CHECKPOINT_ENABLED") == "1":
                session_handoff.save(task_id, "payment", acct)
            # 跨池重试同样先自检：refresh 200 不代表 OAuth grant 还有效
            session_check = pure_pay.validate_session(acct)
            detail["session_selfcheck"] = session_check
            if session_check.get("status") == "revoked":
                print("[oaics] 跨池重试自检：AT 已被撤销（%s）→ 直接判失效"
                      % session_check.get("error_code"))
                return _access_token_failure(out, "token_invalid")
            mark("sentinel")
            hdrs, cookie = pure_pay.build_account_env(acct)
            hdrs = pure_pay._rotate_sentinel(hdrs, cookie)
            if not hdrs.get("openai-sentinel-token") and (auth_outcome := _last_sentinel_auth_outcome()):
                print("[oaics] 跨池重试确认 Access Token 已过期")
                return _access_token_failure(out, auth_outcome)
            if not hdrs.get("openai-sentinel-token"):
                out.update({
                    "state": "net_error",
                    "msg": "国家不匹配跨池切换后 sentinel 换 token 失败",
                })
                return out
            chdrs = dict(hdrs)
            chdrs["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
            chdrs["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
            mark("checkout_create")
            st, txt = pure_pay.pure_post(
                "https://chatgpt.com/backend-api/payments/checkout", chdrs, body, cookie,
            )
            print(f"[oaics] checkout 跨池重试 HTTP {st} to={retry_pool}")
        else:
            print("[oaics] checkout 国家不匹配，无可用的异池出口，交外层退避")
    if st == 401:
        out.update({"state": "token_expired", "msg": txt[:120]})
        return out
    if st == 429:
        out.update({"state": "rate_limited", "msg": txt[:120]})
        return out
    if _is_authoritative_checkout_already_paid(st, txt):
        # The provider rejected checkout before returning any payment
        # reference.  This is an account eligibility result, not a transport
        # error: terminate without outer retries and without another request.
        out.setdefault("detail", {})["http_status"] = st
        out.update({"state": "already_paid", "msg": "账号订阅没有到期"})
        return out
    if st != 200:
        if _risk_blocked:
            # 换出口的机会已经在上面用掉了。这里给明确结论，不要退化成
            # net_error——那会让外层按“网络瞬态”15s 原地重试，而同一个
            # 出口 IP 必然继续被风控拒绝，只是把失败次数堆高。
            out.update({"state": "risk_blocked",
                        "msg": "出口 IP 被 OpenAI 风控拦截（unusual activity）"})
            return out
        out.update({"state": "net_error", "msg": f"建单 HTTP {st} {txt[:120]}"})
        return out
    j = json.loads(txt)
    cs = str(j.get("checkout_session_id") or "")
    pk = str(j.get("publishable_key") or "")
    # Persist only the boolean fact in the result envelope.  Raw Checkout and
    # PaymentIntent identifiers remain confined to the recovery journal.
    detail = out.setdefault("detail", {})
    detail["has_checkout"] = bool(cs)
    if not cs:
        out.update({"state": "net_error", "msg": "建单响应缺少 checkout_session_id"})
        return out
    family = _checkout_session_family(cs)
    detail["checkout_session_family"] = family
    if family == "external":
        return _run_dpr_fallback(
            acct, card, plan, task_id, bill_name, billing, poll_sec,
            checkout_session_id=cs,
            publishable_key=pk,
            standard_seats=standard_seats, premium_seats=premium_seats,
        )
    if family != "internal":
        # The OAICS confirmation endpoint accepts only oaics_* sessions.
        # Unknown identifiers must not be guessed into either protocol. Stop
        # before tax/tokenization; cs_live_*/cs_test_* were handled above.
        save_journal(
            task_id,
            phase="checkout_unsupported",
            outcome_step="checkout_create",
            checkout_session_family=family,
            durable=True,
        )
        print(f"[oaics] unsupported checkout family={family}")
        out.update({
            "state": "unsupported_checkout",
            "msg": "当前账号返回的结账方式不支持自动确认",
        })
        return out
    print("[oaics] checkout session acquired family=internal")
    save_journal(task_id, phase="checkout_create", outcome_step="checkout_create", durable=False)

    # ② taxes（US AK 免税前置——2026-09-04 实测：缺此步新号 confirm expired；
    mark("tax")
    #    建单默认 PH 含税(VAT→110000)，taxes 后 amount_total=98214 免税）
    bill = dict(BILL_AK)
    bill["name"] = bill_name
    tax_body = json.dumps({
        "checkout_session_id": cs,
        "checkout_email": email,
        "billing_country": bill["country"],
        "billing_name": bill["name"],
        # 建单币种必须随国家（ph=php；若 EG 返回 internal 单则为 egp），
        # 否则税收口径按 PHP 计，金额护栏会误判。
        "currency": str(b_cur).lower(),
        "processor_entity": "openai_llc",
        "billing_address": {"line1": bill["line1"], "city": bill["city"],
                            "country": bill["country"], "postal_code": bill["postal_code"],
                            "state": bill["state"]},
    }).encode()
    th = dict(hdrs)
    th["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout/taxes"
    th["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout/taxes"
    # TAXES_TRANSPORT_RETRY：taxes 是只读计价接口（不扣款、可重复调用），
    # 传输层抖动（Remote end closed / Proxy CONNECT aborted）可以放心重试。
    # 不重试的话这类抖动会被外层映射成 net_error，整单报废——实测 JP 建单
    # 成功后连续两次都死在这一步，与账号状态无关。
    st, ttxt = 0, ""
    for _attempt in range(1, 4):
        try:
            st, ttxt = pure_pay.pure_post(
                "https://chatgpt.com/backend-api/payments/checkout/taxes",
                th, tax_body, cookie)
            if st:
                break
        except Exception as _exc:  # noqa: BLE001
            print(f"[oaics] taxes 第 {_attempt}/3 次传输失败：{type(_exc).__name__}: {str(_exc)[:70]}")
            time.sleep(2 * _attempt)
            # 换一条出口再试：同一条连接反复被断多半是出口侧的问题
            try:
                _px = pure_pay.rotate_proxy(advance_cursor=True)
                if _px:
                    pure_pay.bind_proxy(_px)
            except Exception:  # noqa: BLE001
                pass
    due = ""
    try:
        tj = json.loads(ttxt)
        csi = tj.get("checkout_session") or {}
        if isinstance(csi, str):
            csi = json.loads(csi)
        due = csi.get("amount_total") or ""
        if not due:
            # 2026-10-15：OpenAI 起 taxes 响应不再在 checkout_session 顶层下发
            # amount_total，金额移到 checkout_state.total.{total,subtotal}.minorUnitsAmount。
            # 少了这层兼容会把应有金额读成空，被 tax_halt 判成 TAX_PRESENT 硬停，
            # 表现为全部支付"税额不符"（实测存活老号同样触发，与账号无关）。
            due = _extract_tax_due(csi) or ""
    except Exception:
        due = ""
    print(f"[oaics] taxes({bill['country']} {bill['state']}) HTTP {st} amount_total={due}")
    # 护栏必须带任务快照国家：EG 免税价是 473684 EGP，按 PH 的 579464 比对会误判
    # （2026-09-17 TASK-20260917-5E921A685791 即因此扣款前硬停）。
    halt = tax_halt(plan, st, due, billing, standard_seats, premium_seats)
    due = parse_amount_total(due)
    save_journal(
        task_id,
        phase="tax",
        outcome_step="tax",
        payment_due=due,
        expected_due=expected_due_cents(plan, billing, standard_seats, premium_seats),
        durable=bool(halt),
    )
    if halt:
        print(f"[oaics] {halt['msg']}")
        out.update(halt)
        return out

    # 价格优先：due 已是免税后真实应付，卡还没用上。
    # 先交回控制台按此金额开卡，再用同一 cs 继续支付。
    # 这里 return 在 tokenize 之前，绝不会走到 confirm，不产生扣款。
    if (not card) and str(os.environ.get("DPR_PRICE_FIRST", "") or "").strip() == "1":
        save_journal(
            task_id, phase="need_card", outcome_step="tax",
            payment_due=due, billing_country=billing,
            checkout_session_id=cs, durable=True,
        )
        print(f"[oaics] 价格优先：真实应付 {due} {b_cur}，等待按此金额开卡")
        out.update({
            "state": "need_card",
            "msg": f"已取到真实应付 {due} {b_cur}，等待按此金额开卡后重投",
            "detail": {"due": due, "currency": str(b_cur).upper(),
                       "billing_country": str(billing or "").lower(),
                       "checkout_session_id": cs},
        })
        return out

    # ③ confirmation_tokens（免打码默认；need_radar 时带 2cap token）
    mark("tokenize", durable=True)
    sid_js = str(uuid.uuid4())
    ct_data = {
        "payment_method_data[type]": "card",
        "payment_method_data[card][number]": card["number"],
        "payment_method_data[card][cvc]": str(card["cvc"]),
        "payment_method_data[card][exp_year]": card["exp_year"],
        "payment_method_data[card][exp_month]": card["exp_month"],
        "payment_method_data[allow_redisplay]": "limited",
        "payment_method_data[billing_details][address][line1]": bill["line1"],
        "payment_method_data[billing_details][address][city]": bill["city"],
        "payment_method_data[billing_details][address][country]": bill["country"],
        "payment_method_data[billing_details][address][postal_code]": bill["postal_code"],
        "payment_method_data[billing_details][address][state]": bill["state"],
        "payment_method_data[billing_details][name]": bill["name"],
        "payment_method_data[billing_details][email]": email,
        "payment_method_data[payment_user_agent]": STRIPE_UA,
        "payment_method_data[referrer]": "https://chatgpt.com",
        "payment_method_data[time_on_page]": str(10000 + int(time.time() * 1000) % 200000),
        "payment_method_data[client_attribution_metadata][client_session_id]": sid_js,
        "payment_method_data[client_attribution_metadata][merchant_integration_source]": "elements",
        "payment_method_data[client_attribution_metadata][merchant_integration_subtype]": "payment-element",
        "payment_method_data[client_attribution_metadata][merchant_integration_version]": "2021",
        "payment_method_data[client_attribution_metadata][payment_intent_creation_flow]": "deferred",
        "payment_method_data[client_attribution_metadata][payment_method_selection_flow]": "merchant_specified",
        "payment_method_data[guid]": str(uuid.uuid4()),
        "payment_method_data[muid]": str(uuid.uuid4()),
        "payment_method_data[sid]": str(uuid.uuid4()),
        "setup_future_usage": "off_session",
        "client_context[currency]": str(b_cur).lower(), "client_context[mode]": "subscription",
        "client_context[payment_method_types][0]": "card", "client_context[payment_method_types][1]": "link",
        "set_as_default_payment_method": "false",
        "key": pk,
        "_stripe_version": "2025-03-31.basil",
    }
    if need_radar:
        p1 = _radar_token_from(out)
        if p1:
            ct_data["payment_method_data[radar_options][hcaptcha_token]"] = p1
    st, txt = _http_form(proxy, "https://api.stripe.com/v1/confirmation_tokens", ct_data,
                         "https://js.stripe.com/", retry=3)
    if st != 200:
        out.update({"state": "net_error", "msg": f"ctoken HTTP {st} {txt[:150]}"})
        return out
    ctoken = json.loads(txt)["id"]
    print("[oaics] confirmation token acquired")
    save_journal(task_id, phase="tokenize", outcome_step="tokenize", durable=True)

    # ③ OpenAI confirm（attestation + confirm_token）
    mark("confirm", durable=True)
    att = _attestation_value()
    cb = json.dumps({"checkout_session_id": cs, "confirm_token": ctoken,
                     "selected_payment_method_type": "card"}).encode()
    ch = dict(hdrs)
    if att:
        ch["oai-web-deployment-attestation"] = att
    ch["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout/confirm"
    ch["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout/confirm"
    st, txt = pure_pay.pure_post("https://chatgpt.com/backend-api/payments/checkout/confirm",
                                 ch, cb, cookie)
    if st == 401:
        out.update({"state": "token_expired", "msg": txt[:120]})
        return out
    if st == 429:
        out.update({"state": "rate_limited", "msg": txt[:120]})
        return out
    if st != 200:
        out.update({"state": "net_error", "msg": f"confirm HTTP {st} {txt[:150]}"})
        return out
    cj = json.loads(txt)
    if cj.get("status") == "blocked":
        # OpenAI 侧 blocked（卡/账号被深度标记）→ 终态 failed，禁止 30s 无意义重试
        print("[oaics] OpenAI confirm blocked（卡/账号被标记）")
        return _payment_result(
            ("requires_payment_method", "blocked", None),
            facts=out.get("detail"),
            step="confirm",
        )
    secret = cj.get("client_secret", "")
    pi_id = secret.split("_secret_")[0] if secret else ""
    if not pi_id:
        refusal = _authoritative_confirm_refusal(cj)
        if refusal:
            code, reason = refusal
            facts = out.setdefault("detail", {})
            facts["http_status"] = st
            facts["openai_status"] = str(cj.get("status"))
            out.update({"state": "confirm_refused", "decline": "", "msg": reason,
                        "refusal_code": code})
            print(f"[oaics] OpenAI confirm 权威拒绝 status={cj.get('status')} → 终态 {code}")
            return out
        out.update({"state": "net_error", "msg": f"confirm 无 client_secret: {txt[:150]}"})
        return out
    out.setdefault("detail", {})["has_payment_intent"] = True
    if not due:
        due = _extract_due(j)
    if due:
        out.setdefault("detail", {})["due"] = due
    save_journal(task_id, phase="confirmed", outcome_step="confirm", checkout_session_id=cs,
                 publishable_key=pk, pi_id=pi_id, client_secret=secret,
                 payment_due=due, plan=plan, durable=True)

    def _fin(state, decl, step="poll"):
        return _payment_result(
            (state, decl, None), due=due, facts=out.get("detail"), step=step
        )

    # ④ PI confirm
    mark("approve", durable=True)
    data = {
        "confirmation_token": ctoken,
        "return_url": (f"https://chatgpt.com/checkout/verify?stripe_session_id={cs}"
                       f"&processor_entity=openai_llc&plan_type={plan}"),
        "key": pk,
        "_stripe_version": "2025-03-31.basil",
        "client_attribution_metadata[client_session_id]": str(uuid.uuid4()),
        "client_attribution_metadata[merchant_integration_source]": "l1",
        "client_secret": secret,
    }
    st, txt = _http_form(proxy, f"https://api.stripe.com/v1/payment_intents/{pi_id}/confirm",
                         data, "https://js.stripe.com/")
    print(f"[oaics] PI confirm HTTP {st}")
    if st == 402:
        try:
            rj = json.loads(txt)
            pi = rj.get("error", {}).get("payment_intent") or {}
            lpe = pi.get("last_payment_error") or {}
            decl = (lpe or {}).get("decline_code", "") or ""
            stt = pi.get("status", "")
            print(f"[oaics] 402 PI={stt} decl={decl}")
            if stt == "succeeded":
                return _fin("succeeded", "", "approve")
            if stt == "requires_action":
                return _fin("requires_action", "", "approve")
            if stt == "requires_payment_method":
                facts = out.setdefault("detail", {})
                facts.update(_payment_error_facts(lpe, "approve"))
                if decl == "generic_decline" and not need_radar:
                    if skip_radar_retry:
                        facts["retry_suppressed"] = "account_recent_decline"
                        return _fin("requires_payment_method", decl, "approve")
                    if _hard_decline(lpe):
                        facts["retry_suppressed"] = "hard_decline"
                        return _fin("requires_payment_method", decl, "approve")
                    try:
                        _journal_path(task_id).unlink(missing_ok=True)
                    except OSError:
                        pass
                    return _generic_retry(out, due)
                return _fin("requires_payment_method", decl, "approve")
        except Exception:
            pass
        out.update({"state": "net_error", "msg": f"PI confirm 402: {txt[:150]}"})
        return out
    if st != 200:
        out.update({"state": "net_error", "msg": f"PI confirm HTTP {st} {txt[:200]}"})
        return out

    # Only a matching PI with an explicit final status can skip the extra GET.
    # A successful HTTP response alone says nothing about settlement.
    terminal = _confirmed_pi_result(txt, pi_id)
    if terminal is not None and terminal[0] in {"succeeded", "requires_action", "canceled"}:
        return _payment_result(terminal, due=due, facts=out.get("detail"), step="approve")

    # ⑤ poll
    mark("poll", durable=True)
    stt, decl, pj = _poll_pi(proxy, pi_id, secret, poll_sec, pk)
    if stt == "requires_payment_method":
        lpe = (pj or {}).get("last_payment_error") or {}
        facts = out.setdefault("detail", {})
        facts.update(_payment_error_facts(lpe, "poll"))
        if decl == "generic_decline" and not need_radar:
            if skip_radar_retry:
                facts["retry_suppressed"] = "account_recent_decline"
                return _fin("requires_payment_method", decl, "poll")
            if _hard_decline(lpe):
                facts["retry_suppressed"] = "hard_decline"
                return _fin("requires_payment_method", decl, "poll")
            try:
                _journal_path(task_id).unlink(missing_ok=True)
            except OSError:
                pass
            return _generic_retry(out, due)
    return _payment_result(
        (stt, decl, None), due=due, facts=out.get("detail"), step="poll"
    )


def _confirmed_pi_result(text: str, pi_id: str):
    try:
        pi = json.loads(text)
        if not isinstance(pi, dict) or pi.get("id") != pi_id:
            return None
        state = pi.get("status")
        if state not in {"succeeded", "requires_action", "canceled"}:
            return None
        return state, "", pi
    except (ValueError, TypeError):
        return None


def run_task(task: dict) -> dict:
    with task_runtime(task.get("task_id", ""), task.get("plan_type", "plus")) as runtime:
        result = _run_task(task)
        runtime.result = result.get("status", "interrupted")
        return result


def _run_task(task: dict) -> dict:
    t0 = time.monotonic()
    task_id = task.get("task_id") or "?"
    plan_type = task.get("plan_type") or "plus"
    session_json = task.get("session_json") or ""
    try:
        journal = load_journal(task_id)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        return _result(
            "manual_review", "JOURNAL_CORRUPT", "worker_claimed",
            failure_reason=str(exc),
        )

    def finish(result: dict) -> dict:
        if result.get("verification_context"):
            save_journal(
                task_id,
                phase="verification_required",
                outcome_step="verification_required",
                durable=True,
            )
            return result
        if not result.get("retryable"):
            final = {
                key: result.get(key)
                for key in (
                    "status",
                    "failure_reason",
                    "error_code",
                    "outcome_step",
                    "payment_amount",
                    "payment_currency",
                )
                if key in result
            }
            save_journal(
                task_id,
                phase="final",
                outcome_step=result.get("outcome_step") or "poll",
                final_result=final,
            )
        return result

    try:
        card_spec = card_spec_from_task(task)
    except ValueError as exc:
        return finish(_result(
            "failed", "CARD_INCOMPLETE", "session_parse", failure_reason=str(exc),
        ))

    try:
        acct = json.loads(session_json) if isinstance(session_json, str) else session_json
    except (ValueError, TypeError) as exc:
        return finish(_result(
            "failed", "SESSION_PARSE_FAILED", "session_parse",
            failure_reason=f"session_json 解析失败: {exc}",
        ))

    if os.environ.get("DPR_SESSION_CHECKPOINT_ENABLED") == "1":
        import session_handoff
        acct = session_handoff.load(task_id, "payment") or acct
    # 新任务由兑换站在创建时固定 bill_name；历史空值任务仅作迁移兼容。
    bill_name = task.get("bill_name") or task.get("billing_name") or ""
    if not bill_name and task.get("legacy_bill_name_fallback"):
        bill_name = dpr_lib.random_bill_name()
    account_email = ((acct or {}).get("user") or {}).get("email") or ""
    if not account_email:
        return finish(_result(
            "failed", "SESSION_MISSING_EMAIL", "session_parse",
            account_email="",
            failure_reason="session_json 缺少 user.email（账单 email 固定取账号 JSON）",
        ))

    _want_auto_cancel(task)  # 意图由站点 resolve 读取并入后台队列；处理器不再同步取消
    final_result = journal.get("final_result")
    if isinstance(final_result, dict) and final_result.get("status") in {
        "completed", "failed", "manual_review"
    }:
        recovered = {**final_result, "account_email": account_email}
        # 取消自动续费已移交站点后台队列；处理器不再同步执行（架构对齐）
        return recovered
    if not (acct or {}).get("accessToken"):
        return finish(_result(
            "failed", "SESSION_MISSING_TOKEN", "session_parse",
            account_email=account_email,
            failure_reason="session_json 缺少 accessToken",
        ))
    if not card_spec:
        # PF_NOCARD_SUBSCRIBE：价格优先模式本轮故意不带卡。
        # 正确顺序是「建单拿真实应付 → 按算出的额度(+10U)开卡 → 回填重跑」，
        # 所以这里放行到建单：pure_pay_task 内部 card={} 会走 need_card 分支，
        # 把 Stripe 实时应付交回控制台，不会提交任何扣款。
        _pf_nocard = str(os.environ.get("DPR_PRICE_FIRST", "") or "").strip() == "1"
        if not _pf_nocard:
            return finish(_result(
                "failed", "CARD_MISSING", "session_parse",
                account_email=account_email,
                failure_reason="缺少卡信息",
            ))
    try:
        plan = resolve_plan(plan_type)
    except ValueError as exc:
        return finish(_result(
            "failed", "PROTOCOL_UNKNOWN", "session_parse",
            account_email=account_email,
            failure_reason=str(exc),
        ))
    # Country comes from the task snapshot written at intake; a later admin
    # switch must never rewrite an in-flight order's amount or route.
    billing_country = normalize_billing_country(task.get("billing_country"))
    if billing_country not in ALLOWED_COUNTRIES.get(plan, ("ph",)):
        return finish(_result(
            "failed", "PROTOCOL_UNKNOWN", "session_parse",
            account_email=account_email,
            failure_reason=f"套餐 {plan} 不支持充值国家 {billing_country}",
            settlement="NO_CHARGE",
        ))
    currency = expected_currency(billing_country)
    try:
        standard_seats, premium_seats = business_seats_from_task(task)
    except ValueError as exc:
        return finish(_result(
            "failed", "PROTOCOL_UNKNOWN", "session_parse",
            account_email=account_email,
            failure_reason=str(exc),
            settlement="NO_CHARGE",
        ))

    # The site binds browser BYOC orders to an exact user-reviewed amount.
    # Keep this independent check next to the live payment boundary so a stale
    # app process, hand-edited queue payload or deployment rollback cannot turn
    # the authorization into a different subscription charge.
    authorized_due = task.get("authorized_amount_minor")
    authorized_currency = task.get("authorized_currency")
    authorization_required = bool(task.get("payment_authorization_required"))
    # 价格优先：授权金额本来就是 0/未知，真实应付由建单后实时决定，
    # 这里拿它跟价格表比对必然不相等（free 账号买 pro20 会被误判成 TAX_PRESENT）。
    AUTH_SKIP_PRICE_FIRST = str(os.environ.get("DPR_PRICE_FIRST", "") or "").strip() == "1"
    if (not AUTH_SKIP_PRICE_FIRST) and (
        authorization_required
        or authorized_due is not None
        or authorized_currency is not None
    ) and (
            parse_amount_total(authorized_due) != expected_due_cents(
                plan, billing_country, standard_seats, premium_seats)
            or authorized_currency != currency
    ):
        has_payment_reference = _has_payment_reference(journal)
        authorization_facts = {
            "authorized_amount_minor": parse_amount_total(authorized_due),
            "authorized_currency_valid": authorized_currency == currency,
            "expected_due": expected_due_cents(
                plan, billing_country, standard_seats, premium_seats),
            "billing_country": billing_country,
            "payment_authorization_required": authorization_required,
            "has_payment_reference": has_payment_reference,
            "has_checkout": bool(journal.get("checkout_session_id")),
            "has_payment_intent": bool(
                journal.get("pi_id") or journal.get("client_secret")
            ),
        }
        if has_payment_reference:
            # The request contract is invalid, but an older attempt already
            # owns a payment reference.  Never assert NO_CHARGE and never write
            # a final_result over the recovery journal.  Operations must
            # reconcile that exact payment out of band.
            return _result(
                "manual_review", "POLL_UNKNOWN", "poll",
                account_email=account_email,
                failure_reason=(
                    "请求授权与套餐不一致，但原支付单已存在；"
                    "已停止自动处理并等待原支付单核对"
                ),
                settlement="UNKNOWN",
                retryable=False,
                outcome_detail=authorization_facts,
            )
        return finish(_result(
            "failed", "TAX_PRESENT", "tax",
            account_email=account_email,
            failure_reason="请求授权金额与套餐金额不一致，已在扣款前停止",
            settlement="NO_CHARGE",
            outcome_detail=authorization_facts,
        ))

    r = pure_pay_task(acct, card_spec, plan, task_id, billing=billing_country,
                      bill_name=bill_name,
                      account_recent_decline=bool(task.get("account_recent_decline")),
                      standard_seats=standard_seats, premium_seats=premium_seats)
    if not isinstance(r, dict):
        r = {"state": "net_error", "decline": "", "msg": "处理器未返回结果", "detail": {}}
    r.pop("_radar", None)
    state = str(r.get("state") or "")
    decline = _redact_payment_references(r.get("decline"))[:80]
    msg = _redact_payment_references(r.get("msg"))
    raw_detail = r.get("detail") if isinstance(r.get("detail"), dict) else {}
    safe_raw_detail = _safe_processor_detail(raw_detail)
    runtime = CURRENT.get()
    extra = {**safe_raw_detail, "attempts": runtime.attempt if runtime else 1,
             "cost_s": round(time.monotonic() - t0)}
    payment = _payment_fields(raw_detail, currency)

    detail = {
        "attempts": extra.get("attempts"),
        "cost_s": extra.get("cost_s"),
        "decline": decline or None,
        "processor_state": state,
        "billing_country": billing_country,
        "has_checkout": bool(raw_detail.get("has_checkout") or raw_detail.get("cs")),
        "has_payment_intent": bool(raw_detail.get("has_payment_intent")),
        "checkout_session_family": safe_raw_detail.get("checkout_session_family"),
        "protocol_route": safe_raw_detail.get("protocol_route"),
        "declined_at_step": safe_raw_detail.get("declined_at_step"),
        "decline_code": safe_raw_detail.get("decline_code"),
        "advice_code": safe_raw_detail.get("advice_code"),
        "network_advice_code": safe_raw_detail.get("network_advice_code"),
        "proxy_pool": safe_raw_detail.get("proxy_pool"),
        "retry_suppressed": safe_raw_detail.get("retry_suppressed"),
        "fallback_used": bool(raw_detail.get("fallback_used")),
        "poll_status": (safe_raw_detail.get("poll") or [None])[0],
        "http_status": safe_raw_detail.get("http_status"),
        "openai_status": safe_raw_detail.get("openai_status"),
        "expected_due": safe_raw_detail.get("expected_due"),
        "amount_total": safe_raw_detail.get("amount_total"),
        "proxy_unavailable": bool(raw_detail.get("proxy_unavailable")),
        "proxy_ready_count": safe_raw_detail.get("proxy_ready_count"),
        "proxy_cooling_pools": safe_raw_detail.get("proxy_cooling_pools"),
        "proxy_retry_after_seconds": safe_raw_detail.get("proxy_retry_after_seconds"),
        "region_mismatch_retries": safe_raw_detail.get("region_mismatch_retries"),
        "region_mismatch_from_pool": safe_raw_detail.get("region_mismatch_from_pool"),
        "region_mismatch_to_pool": safe_raw_detail.get("region_mismatch_to_pool"),
    }
    if raw_detail.get("proxy_unavailable"):
        try:
            proxy_retry_after = int(
                raw_detail.get("proxy_retry_after_seconds") or 20
            )
        except (TypeError, ValueError):
            proxy_retry_after = 20
        proxy_retry_after = max(5, min(3600, proxy_retry_after))
        return _result(
            "manual_review", "PROXY_UNAVAILABLE", "proxy",
            account_email=account_email,
            failure_reason=(
                "暂无健康的 %s 代理；支付尚未开始，系统将在代理恢复后继续"
                % billing_country.upper()
            ),
            settlement="NO_CHARGE",
            retryable=True,
            retry_after_seconds=proxy_retry_after,
            **payment,
            extra=extra,
            outcome_detail=detail,
        )
    if state == "tax_present":
        return finish(_result(
            "failed", "TAX_PRESENT", "tax",
            account_email=account_email,
            failure_reason=msg or "账单税额与预期不符，已在扣款前停止",
            settlement="NO_CHARGE",
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "confirm_refused":
        # confirm 未返回 client_secret ⇒ 卡未提交 ⇒ 权威 NO_CHARGE 终态，禁止重试。
        return finish(_result(
            "failed", str(r.get("refusal_code") or "SUBSCRIPTION_LIMIT_REACHED"), "confirm",
            account_email=account_email,
            failure_reason=msg or "该卡或该账号当前不能创建新订阅，本次未扣款",
            settlement="NO_CHARGE",
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "approve_refused":
        # DPR 兜底链的 approve 权威拒绝（subscription_limit / blocked 等）。
        # approve 成功才会创建 PI：已只读核对无 PI ⇒ NO_CHARGE 终态；
        # 核对失败则保守 UNKNOWN，但**不再重试**（否则反复重跑 approve）。
        code = str(r.get("refusal_code") or "SUBSCRIPTION_LIMIT_REACHED")
        reason = msg or "该卡或该账号当前不能创建订阅，本次未扣款"
        if r.get("no_payment_reference"):
            return finish(_result(
                "failed", code, "approve",
                account_email=account_email,
                failure_reason=reason,
                settlement="NO_CHARGE",
                **payment, extra=extra, outcome_detail=detail,
            ))
        return finish(_result(
            "manual_review", code, "approve",
            account_email=account_email,
            failure_reason=f"{reason}；未取到可核对的支付单状态，需人工核对是否已扣款",
            settlement="UNKNOWN", retryable=False,
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "already_paid":
        return finish(_result(
            "failed", "ACCOUNT_SUBSCRIPTION_ACTIVE", "checkout_create",
            account_email=account_email,
            failure_reason="账号订阅没有到期",
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "unsupported_checkout":
        return finish(_result(
            "failed", "CHECKOUT_SESSION_UNSUPPORTED", "checkout_create",
            account_email=account_email,
            failure_reason=(
                "当前账号返回的结账方式不支持自动充值；"
                "已在提交卡凭证前停止"
            ),
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "tax_failed":
        return finish(_result(
            "failed", "TAX_FAILED", "tax",
            account_email=account_email,
            failure_reason=msg or "税额核对失败，尚未扣款",
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "succeeded":
        completed = _result(
            "completed", "OK_PAID", "completed",
            account_email=account_email, failure_reason=None, **payment,
            outcome_detail=detail,
        )
        finish(completed)
        return completed
    if state == "requires_action":
        continuation = _verification_context(task_id)
        return finish(_result(
            "manual_review", "CONFIRM_REQUIRES_ACTION", "verification_required",
            account_email=account_email,
            failure_reason=(
                "付款需要完成一次安全验证；系统只会继续核验原支付单"
                if continuation
                else REVIEW_REASONS["requires_action"]
            ),
            verification_context=continuation,
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "need_card":
        need = (raw_detail.get("detail") or raw_detail) if isinstance(raw_detail, dict) else {}
        due_v = need.get("due") if isinstance(need, dict) else None
        cur = (need.get("currency") if isinstance(need, dict) else "") or ""
        return finish(_result(
            "manual_review", "NEED_CARD_FOR_AMOUNT", "tax",
            account_email=account_email,
            failure_reason=(f"已取到真实应付 {due_v} {cur}，等待按此金额开卡后重投"
                            if due_v else "已建单取价，等待按真实金额开卡后重投"),
            settlement="NO_CHARGE",
            retryable=True,
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "requires_payment_method":
        code = FAILED_CODES.get(decline, "CARD_DECLINED")
        reason = FAILED_REASONS.get(decline, f"卡被拒（{decline or 'unknown'}）")
        declined_step = str(r.get("outcome_step") or "poll")
        if declined_step not in {"confirm", "approve", "poll"}:
            declined_step = "poll"
        return finish(_result(
            "failed", code, declined_step,
            account_email=account_email, failure_reason=reason,
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state in {"token_expired", "token_invalid"}:
        # The current attempt may fail authentication before rebuilding its
        # detail flags. Persisted payment references still own the original
        # transaction and must prevent a terminal NO_CHARGE classification.
        if (
            raw_detail.get("has_checkout")
            or raw_detail.get("cs")
            or raw_detail.get("has_payment_intent")
            or _has_payment_reference(raw_detail)
            or _has_payment_reference(journal)
            or _has_payment_reference(load_journal(task_id))
        ):
            return _result(
                "manual_review", "SESSION_EXPIRED_AFTER_CHECKOUT", "confirm",
                account_email=account_email,
                failure_reason="支付会话待确认，账户登录凭证已过期或失效",
                settlement="UNKNOWN",
                retryable=True, retry_after_seconds=30,
                **payment, extra=extra, outcome_detail=detail,
            )
        return finish(_result(
            "failed", "SESSION_TOKEN_INVALID" if state == "token_invalid" else "SESSION_TOKEN_EXPIRED", "session_refresh",
            account_email=account_email,
            failure_reason=(
                "登录凭证已失效，请重新登录后获取新的 Session"
                if state == "token_invalid"
                else "Access Token 已过期，请重新登录后重新提交"
            ),
            **payment, extra=extra, outcome_detail=detail,
        ))
    if state == "rate_limited":
        return _result(
            "manual_review", "CHECKOUT_RATE_LIMITED", "checkout_create",
            account_email=account_email,
            failure_reason="短时间大量建单触发（429），系统将自动重试",
            retryable=True, retry_after_seconds=60,
            **payment, extra=extra, outcome_detail=detail,
        )
    if state == "risk_blocked":
        # 2026-10-16 实测修正：这句原先写「出口 IP 被风控……该账号与卡均无问题」，
        # 归因是反的。同一时间段、同一个池，专用探针账号用随机抽到的出口建单
        # 成功（cs=oaics_* 内部单），而同一个账号换了三个不同出口全部被拒 ——
        # 出口可用，问题在账号。所以这里不再断言「换出口后可直接重试」，
        # 而是给出与证据一致的判断：换出口通常无效，该换账号。
        return _result(
            "manual_review", "CHECKOUT_RISK_BLOCKED", "checkout_create",
            account_email=account_email,
            failure_reason="建单被 OpenAI 风控拦截（unusual activity）。"
                           "本单已换过出口仍被拒；同一时段换用其它账号可正常建单，"
                           "因此更可能是该账号被风控，继续更换出口 IP 通常无效。"
                           "建议改用其它账号，或隔较长时间再试该账号。",
            retryable=True, retry_after_seconds=60,
            **payment, extra=extra, outcome_detail=detail,
        )
    step = str((r.get("detail") or {}).get("outcome_step") or "")
    text = str(msg or "")
    if not step:
        if "sentinel" in text:
            step = "sentinel"
        elif "建单" in text:
            step = "checkout_create"
        elif "taxes" in text or "税额" in text:
            step = "tax"
        elif "ctoken" in text:
            step = "tokenize"
        elif "PI confirm" in text:
            step = "approve"
        elif "confirm" in text.lower():
            step = "confirm"
        else:
            step = "poll"
    step_codes = {
        "sentinel": "SENTINEL_UNAVAILABLE",
        "checkout_create": "CHECKOUT_CREATE_FAILED",
        "tax": "TAX_FAILED",
        "tokenize": "TOKENIZE_FAILED",
        "confirm": "CONFIRM_FAILED",
        "approve": "APPROVE_FAILED",
        "poll": "NETWORK_ERROR" if state == "net_error" else "POLL_UNKNOWN",
        "session_refresh": "SESSION_TOKEN_EXPIRED",
        "dpr_fallback": "NETWORK_ERROR",
    }
    net_code = step_codes.get(step, "NETWORK_ERROR" if state == "net_error" else "POLL_UNKNOWN")
    # 2026-09-07 提速：走到本映射的均为网络/上游瞬态（未扣款或 journal 保护
    # 先 poll PI）→ 统一 15s 快重试（429 风控 60s、401 会话 30s 走各自分支）；
    # 实测 PH 代理出口波动时 30s 退避拖长整单 1-2 轮。
    retry_after = 15
    return _result(
        "manual_review", net_code, step,
        account_email=account_email,
        failure_reason=msg or f"未知状态 {state}",
        retryable=True, retry_after_seconds=retry_after,
        **payment, extra=extra, outcome_detail=detail,
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ephemeral", action="store_true",
                    help="兼容保留（纯协议无需指纹环境，忽略）")
    ap.parse_args()
    raw = sys.stdin.read()
    try:
        task = json.loads(raw)
    except (ValueError, TypeError) as exc:
        print(json.dumps(_result(
            "manual_review", "PROTOCOL_UNKNOWN", "session_parse",
            failure_reason=f"任务 JSON 解析失败: {exc}",
        ), ensure_ascii=False))
        return 1
    # Libraries may print progress diagnostics. Keep stdout as a strict, one-line
    # JSON protocol for the exchange Worker and send diagnostics to stderr.
    with contextlib.redirect_stdout(sys.stderr):
        result = run_task(task)
    print(json.dumps(result, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())


# ---- console patch: 打码端点可配置（captcha.api_base，默认官方 2captcha） ----
def _console_captcha_base() -> str:
    """读 modules/config/config.json 的 captcha.api_base；缺省用官方 2captcha。"""
    import json as _json
    import os as _os

    candidates = [
        _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "config", "config.json"),
        _os.environ.get("DPR_CAPTCHA_CONFIG") or "",
    ]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            with open(candidate, encoding="utf-8") as fh:
                cfg = _json.load(fh)
            base = str((cfg.get("captcha") or {}).get("api_base") or "").strip()
            if base:
                return base.rstrip("/")
        except Exception:
            continue
    return "https://2captcha.com"


_CONSOLE_CAPTCHA_BASE = _console_captcha_base()
