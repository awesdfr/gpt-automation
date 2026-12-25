#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DPR 纯协议支付 · 兑换站任务处理器（2026-08-28 合并版，唯一权威入口）。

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

纯协议链路（零浏览器、零捕获、零指纹）：
    refresh 续期 → sentinel 纯算法换 token → 建单(plan_name + promo_code:'') → init
    → tax(免税地址按国家：PH=MX，EG/CL=US AK) → confirm(requires_approval) → approve → poll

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
import time
import uuid
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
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

JOURNAL_DIR = os.environ.get(
    "DPR_PROCESSOR_JOURNAL_DIR", "/var/lib/dpr-worker/processor-journal"
)
TASK_ID_PATTERN = re.compile(r"^TASK-\d{8}-[A-F0-9]{12}$")

# OpenAI approve 的权威拒绝：HTTP 200 + 结构化 result 且无任何支付引用。
# approve 从未成功 ⇒ PaymentIntent 尚未生成（PI 由 approve 成功后创建）⇒ 卡不可能被扣款；
# 这类应答改变重试与结算语义（终态、不重试），因此严格匹配、不用模糊 substring。
# 2026-09-19 实测 TASK-20260919-9C39939CA65C：approve 返回 {"result":"subscription_limit"}
# 被当成 net_error（可重试）→ 反复重跑 approve 5 轮 → UNKNOWN + 人工强停。
_APPROVE_REFUSALS = {
    "subscription_limit": (
        "SUBSCRIPTION_LIMIT_REACHED",
        "该卡或该账号已达到当日订阅上限，本次未扣款",
    ),
    "already_paid": ("ACCOUNT_SUBSCRIPTION_ACTIVE", "账号订阅没有到期"),
    "blocked": ("CARD_BLOCKED", "该卡或账号已被支付通道标记，本次未扣款"),
    "rejected": ("CARD_BLOCKED", "该卡或账号已被支付通道标记，本次未扣款"),
    "denied": ("CARD_BLOCKED", "该卡或账号已被支付通道标记，本次未扣款"),
}
_APPROVE_REFUSAL_ALLOWED_KEYS = {"result", "message", "detail", "error", "code"}


def authoritative_approve_refusal(status, text):
    """识别 approve 的权威拒绝（严格匹配：结构化 result + 无支付引用）。

    返回 ``(result_value, error_code, reason)``；不匹配（含任何未知键、嵌套结构或
    pi_/cs_/seti_/pm_/in_/ch_ 支付引用）时返回 None，调用方回落 net_error 重试。
    """
    try:
        if int(status) != 200:
            return None
    except (TypeError, ValueError):
        return None
    try:
        payload = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    value = str(payload.get("result") or "").strip().lower()
    mapped = _APPROVE_REFUSALS.get(value)
    if mapped is None:
        return None
    for key, item in payload.items():
        if str(key) not in _APPROVE_REFUSAL_ALLOWED_KEYS:
            return None
        if isinstance(item, (dict, list)):
            return None
        if isinstance(item, str) and item.strip().lower().startswith(
            ("pi_", "cs_", "seti_", "pm_", "in_", "ch_")
        ):
            return None
    return value, mapped[0], mapped[1]


def readonly_payment_absent(cs: str, pk: str) -> bool:
    """只读核对：该 Checkout 是否确实没有（未扣款的）PaymentIntent。

    只用 GET payment_pages/{cs}；任何读取失败/异常一律返回 False（保守：按“可能存在
    支付单”处理，交人工核对，而不是直接释放卡密）。
    """
    if not cs or not pk or dpr_lib is None:
        return False
    try:
        page = dpr_lib.payment_page_snapshot(cs, pk)
    except Exception as exc:  # noqa: BLE001
        print(f"[dpr] 只读核对支付单失败 {type(exc).__name__}", flush=True)
        return False
    if not isinstance(page, dict) or page.get("_http_error") or page.get("error"):
        return False
    if "payment_intent" not in page:
        # 没拿到可判定的支付页结构（空响应/异常体）：保守视为“可能存在支付单”，交人工核对。
        return False
    pi = page.get("payment_intent")
    if not pi:
        return True
    status = str((pi or {}).get("status") or "") if isinstance(pi, dict) else ""
    return status in {"canceled", "requires_payment_method", "requires_confirmation",
                      "requires_approval"}

# plan_type（兑换站套餐名）→ pure_pay 的 --plan 名
PLAN_API = {"plus": "chatgptplusplan", "go": "chatgptgoplan",
            "pro5": "chatgptprolite", "pro20": "chatgptpro",
            "promax": "chatgptpromax", "business": "chatgptteamplan"}
PLAN_ALIASES = {"pro": "pro20", "chatgptpro": "pro20", "chatgptprolite": "pro5",
                "chatgptplusplan": "plus", "chatgptgoplan": "go",
                "chatgptpromax": "promax", "chatgptteamplan": "business"}

# 2026-09-16：EG PRO5 免税应付（EGP 473,684）+ 币种；仅 pro5 允许切 EG。
# 2026-09-20：CL PRO5 免税应付（CLP 86,365，ISO 零小数币种，数值即实付金额）。
# 2026-09-30：PRO MAX（promax）免税应付 PH 2,900,893 分 / CL 428,563 CLP；
# 与 EG 同族（external cs_live_* → DPR tax_region US AK）。
# 2026-10-02：Business（chatgptteamplan，2 标准席位·月付）免税应付
# PH 290,000 分 / EG 230,000 分 / CL 43,200（external cs_live_* → DPR US AK）。
PLAN_NET_BY_COUNTRY = {
    "ph": {"go": 26786, "plus": 98214, "pro5": 579464, "pro20": 891964,
           "promax": 2900893, "business": 290000},
    "eg": {"go": 19298, "pro5": 473684, "business": 230000},
    "cl": {"pro5": 86365, "promax": 428563, "business": 43200},
}
COUNTRY_CURRENCIES = {"ph": "PHP", "eg": "EGP", "cl": "CLP"}
# ISO 零小数币种：minor unit 即实际金额（展示/换算不得除 100）。
ZERO_DECIMAL_CURRENCIES = {"CLP"}
ALLOWED_COUNTRIES = {
    "go": ("ph", "eg"), "plus": ("ph",), "pro5": ("ph", "eg", "cl"), "pro20": ("ph",),
    "promax": ("ph", "cl"), "business": ("ph", "eg", "cl"),
}
# 允许进入 DPR 链的国家：ph/eg/cl 已实测；my 与 PH 共用 PHP 定价（保留历史 CLI 口径）。
# 未登记国家必须**显式失败关闭**——旧版 normalize 会把未知值静默归一化为 ph，
# 存在按 PHP 建单/计费的风险。
_SUPPORTED_BILLING = frozenset(COUNTRY_CURRENCIES) | {"my"}


def normalize_billing_country(value) -> str:
    """任务快照的国家；未知值失败关闭为 PH（与 oaics_processor 一致）。"""
    country = str(value or "").strip().lower()
    return country if country in COUNTRY_CURRENCIES else "ph"


def resolve_billing_country(task: dict) -> str:
    return normalize_billing_country((task or {}).get("billing_country"))


# Business（chatgptteamplan）按席位计价：标准席位免税单价（分），高级席位
# （prolite）= 标准×5（PH/EG/CL 实测）。tasks 携带 business_standard_seats /
# business_premium_seats；旧任务/未携带时回退 2 标准席位。
BUSINESS_STANDARD_UNIT_MINOR = {"ph": 145000, "eg": 115000, "cl": 21600}
BUSINESS_PREMIUM_MULTIPLIER = 5
BUSINESS_MIN_SEATS = 2
BUSINESS_MAX_SEATS = 200


def business_seats(standard=None, premium=None) -> tuple[int, int]:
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
    """按国家的免税应付（分）；非法组合抛 ValueError 失败关闭。

    未知国家（如 cl）不再静默归一化为 ph，避免用错误币种口径当护栏。
    """
    normalized_plan = resolve_plan(plan)
    raw_country = str(country or "ph").strip().lower()
    if raw_country not in _SUPPORTED_BILLING:
        raise ValueError(f"套餐 {normalized_plan} 不支持充值国家 {raw_country}")
    normalized_country = normalize_billing_country(raw_country)
    if normalized_country not in ALLOWED_COUNTRIES.get(normalized_plan, ("ph",)):
        raise ValueError(
            f"套餐 {normalized_plan} 不支持充值国家 {raw_country}"
        )
    if normalized_plan == "business":
        std, pre = business_seats(standard, premium)
        return business_expected_due(normalized_country, std, pre)
    return PLAN_NET_BY_COUNTRY[normalized_country][normalized_plan]


def resolve_expected_due(plan: str, country: str, standard=None,
                         premium=None) -> int | None:
    try:
        return expected_due_cents(plan, country, standard, premium)
    except ValueError:
        return None


def _want_auto_cancel(task: dict) -> bool:
    """支付成功后默认取消自动续费；仅当字段显式为 false 时跳过。"""
    if "auto_cancel_renew" in task:
        return bool(task.get("auto_cancel_renew"))
    if "auto_cancel" in task:
        return bool(task.get("auto_cancel"))
    return True


def _cancel_confirmed(info: dict | None) -> bool:
    return bool(info) and info.get("auto_cancel_renew") is True


FAILED_REASONS = {
    "card_velocity_exceeded": "已到达发卡行，卡台 24h 限流（card_velocity_exceeded）",
    "generic_decline": "Stripe 预拦截/拒付（generic_decline）",
}
REVIEW_REASONS = {
    "requires_action": "3DS 验证（requires_action），需人工/浏览器完成",
}


def _journal_path(task_id: str) -> Path:
    if not TASK_ID_PATTERN.fullmatch(str(task_id or "")):
        raise ValueError("任务编号格式无效")
    return Path(JOURNAL_DIR) / f"{task_id}.json"


def journal_log(msg: str) -> None:
    """取消续费链诊断日志（stdout；worker 只解析末尾 JSON，诊断行不干扰结果）。"""
    print(f"[auto-cancel] {msg}")


def load_journal(task_id: str) -> dict:
    path = _journal_path(task_id)
    if not path.exists():
        return {}
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("task_id") != task_id:
        raise ValueError("支付恢复记录格式无效")
    return value


def save_journal(task_id: str, **changes) -> dict:
    """Atomically record only payment references and state, never card/session."""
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
            os.fsync(handle.fileno())
        os.replace(temporary, path)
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


def _payment_result(state_tuple, *, due=None) -> dict:
    state, decline, detail = state_tuple
    result = {
        "state": state,
        "decline": decline,
        "msg": "" if _terminal_payment_state(state) else str(detail or "")[:200],
        "detail": {"poll": [state, decline]},
    }
    if isinstance(due, int) and not isinstance(due, bool) and due > 0:
        result["detail"]["due"] = due
    return result


def _payment_fields(detail: dict, currency: str = "PHP") -> dict[str, str]:
    due = detail.get("due")
    if not isinstance(due, int) or isinstance(due, bool) or due <= 0:
        return {}
    if str(currency).strip().upper() in ZERO_DECIMAL_CURRENCIES:
        return {"payment_amount": str(due), "payment_currency": currency}
    major, minor = divmod(due, 100)
    return {"payment_amount": f"{major}.{minor:02d}", "payment_currency": currency}


def verification_context(task_id: str) -> dict | None:
    """Capture the original Intent fields for a read-only continuation."""
    journal = load_journal(task_id)
    cs = str(journal.get("checkout_session_id") or "").strip()
    pk = str(journal.get("publishable_key") or "").strip()
    pi_id = str(journal.get("pi_id") or "").strip()
    secret = str(journal.get("client_secret") or "").strip()
    action_type = str(journal.get("verification_action_type") or "").strip()
    if (not pi_id or not secret or not action_type) and cs and pk:
        snapshot_reader = getattr(dpr_lib, "payment_page_snapshot", None)
        if callable(snapshot_reader):
            snapshot = snapshot_reader(cs, pk)
            payment_intent = snapshot.get("payment_intent") if isinstance(snapshot, dict) else None
            if isinstance(payment_intent, dict):
                pi_id = str(payment_intent.get("id") or pi_id).strip()
                secret = str(payment_intent.get("client_secret") or secret).strip()
                next_action = payment_intent.get("next_action") or {}
                if isinstance(next_action, dict):
                    action_type = str(next_action.get("type") or action_type).strip()
    if not action_type:
        action_type = "use_stripe_sdk"
    if not (
        re.fullmatch(r"(?:oaics_|cs_(?:live|test)_)[A-Za-z0-9_]+", cs)
        and re.fullmatch(r"pi_[A-Za-z0-9_]+", pi_id)
        and secret.startswith(f"{pi_id}_secret_")
        and re.fullmatch(r"pk_(?:live|test)_[A-Za-z0-9_]+", pk)
        and re.fullmatch(r"[a-z0-9_]{1,64}", action_type)
    ):
        return None
    save_journal(
        task_id,
        phase="verification_required",
        outcome_step="verification_required",
        pi_id=pi_id,
        client_secret=secret,
        verification_action_type=action_type,
        durable=True,
    )
    return {
        "checkout_session_id": cs,
        "payment_intent_id": pi_id,
        "client_secret": secret,
        "publishable_key": pk,
        "action_type": action_type,
    }


def resolve_plan(plan_type: str) -> str:
    key = (plan_type or "").strip().lower()
    if key in PLAN_API:
        return key
    if key in PLAN_ALIASES:
        return PLAN_ALIASES[key]
    raise ValueError(f"未知套餐: {plan_type}")


def business_team_plan_data(task_id: str, standard: int = 2,
                            premium: int = 0) -> dict:
    """ChatGPT Business（chatgptteamplan）建单参数：标准/高级席位自由组合·月付。"""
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


def pure_pay_task(acct: dict, card_spec: str, plan: str, task_id: str,
                  billing: str = "ph", poll_sec: int = 120,
                  bill_name: str = "", auto_cancel: bool = False,
                  expected_due: int | None = None,
                  expected_currency: str | None = None,
                  standard_seats=None, premium_seats=None) -> dict:
    """执行一次纯协议支付，返回原始结果 dict。

    bill_name: 账单名字（新任务必须为兑换站已固定的值）；
               账单 email 固定取账号 JSON 的 user.email。
    state ∈ {succeeded, requires_action, requires_payment_method,
             token_expired, rate_limited, net_error}
    """
    out = {"state": "?", "decline": "", "msg": "", "detail": {}}
    try:
        if dpr_lib is None or pure_pay is None:
            raise RuntimeError("DPR 运行库未安装")
        journal = load_journal(task_id)
        cs = str(journal.get("checkout_session_id") or "")
        pk = str(journal.get("publishable_key") or "")
        phase = str(journal.get("phase") or "")
        sid = str(journal.get("stripe_session_id") or uuid.uuid4())
        due = journal.get("payment_due")
        if isinstance(due, int) and not isinstance(due, bool) and due > 0:
            out["detail"]["due"] = due

        # A recovery always checks the original Checkout Session first.  Once a
        # session exists this function never creates a second one for the task.
        if cs and pk:
            out["detail"].update({"cs": cs, "recovered": True, "phase": phase})
            observed = dpr_lib.poll_payment_page(cs, pk, seconds=5, quiet=True)
            save_journal(task_id, last_observed=[observed[0], observed[1]])
            if _terminal_payment_state(observed[0]):
                return _payment_result(observed, due=due)
            # A task that already reached polling owns one Checkout Session.
            # Keep observing that session and never rebuild credentials, rotate
            # the proxy, approve again, or create a replacement payment.
            if phase in {"approved", "polling"}:
                observed = dpr_lib.poll_payment_page(cs, pk, seconds=poll_sec)
                save_journal(
                    task_id,
                    phase="observed" if _terminal_payment_state(observed[0]) else "polling",
                    last_observed=[observed[0], observed[1]],
                )
                return _payment_result(observed, due=due)

        # 0) 每次支付换全新 PH IP（ChatGPT + Stripe 同 IP）
        pure_pay.rotate_proxy()
        # 1) 纯协议自动续期（失败返回原 acct，建单时 401 会暴露）
        acct = pure_pay.refresh_session(acct)
        if os.environ.get("DPR_SESSION_CHECKPOINT_ENABLED") == "1":
            import session_handoff
            session_handoff.save(task_id, "payment", acct)
        hdrs, cookie = pure_pay.build_account_env(acct)
        email = (acct.get("user") or {}).get("email", "")
        if not email:
            out.update({"state": "net_error",
                        "msg": "账号 JSON 缺少 user.email，无法确定账单邮箱"})
            return out
        if not bill_name:
            raise ValueError("新任务缺少已固定的 bill_name")

        # sentinel 纯算法换 token（零浏览器）
        hdrs = pure_pay._rotate_sentinel(hdrs, cookie)
        if not hdrs.get("openai-sentinel-token"):
            out.update({"state": "net_error", "msg": "sentinel 换 token 失败"})
            return out

        cc, exp, cvc = [p.strip() for p in card_spec.split("|")]
        mm, yy = exp.split("/")
        card = {"number": cc.replace(" ", ""), "exp_month": int(mm),
                "exp_year": (2000 + int(yy)) if int(yy) < 100 else int(yy), "cvc": cvc}

        billing_country = str(billing or "ph").strip().lower()
        if billing_country not in _SUPPORTED_BILLING:
            # 失败关闭：不把未验证国家静默按 PH 处理（CL 的 external 单走不到这里）。
            # state 统一为 unsupported_checkout——站点/处理器已有该终态映射
            # （failed/NO_CHARGE，不可重试），避免落入“未知状态→可重试”兜底。
            out.update({
                "state": "unsupported_checkout",
                "decline": "",
                "msg": f"DPR 兜底链不支持充值国家 {billing_country}",
                "detail": {"billing_country": billing_country},
            })
            return out
        b_country, b_cur = {
            "ph": ("PH", "PHP"),
            "my": ("MY", "PHP"),
            "eg": ("EG", "EGP"),
            "cl": ("CL", "CLP"),
        }.get(billing_country, ("PH", "PHP"))
        # 免税账单地址：PH 沿用生产既有的 MX 路径；EG（2026-09-16 实测）与
        # CL（2026-09-20 原生链同口径：US AK 免税 86,365 CLP）用 US AK。
        # tax_region 与 confirm 必须同一地址，否则税额/账单不一致。
        tax_billing = (
            getattr(dpr_lib, "BILLING_US", None)
            if billing_country in {"eg", "cl"}
            else getattr(dpr_lib, "BILLING_MX", None)
        )

        if not cs:
            # ① 建单：DPR 入口 + promo_code:''（压掉账户级 plus-1-month-free 促销）
            body = json.dumps({**{"entry_point": "direct_purchase_redirect",
                                   "plan_name": PLAN_API.get(plan, "chatgptplusplan"),
                                   "billing_details": {"country": b_country, "currency": b_cur,
                                                       "shouldUsePaidSubscriptionBillingCurrency": True},
                                   "checkout_ui_mode": "custom", "promo_code": ""},
                               **({"team_plan_data": business_team_plan_data(
                                      task_id, standard_seats or 2, premium_seats or 0)}
                                  if plan == "business" else {})}).encode()
            chdrs = dict(hdrs)
            chdrs["X-OpenAI-Target-Path"] = "/backend-api/payments/checkout"
            chdrs["X-OpenAI-Target-Route"] = "/backend-api/payments/checkout"
            st, txt = pure_pay.pure_post("https://chatgpt.com/backend-api/payments/checkout",
                                         chdrs, body, cookie)
            if st == 401:
                out.update({"state": "token_expired", "msg": txt[:120]})
                return out
            if st == 429:
                out.update({"state": "rate_limited", "msg": txt[:120]})
                return out
            if st != 200:
                out.update({"state": "net_error", "msg": f"建单 HTTP {st} {txt[:120]}"})
                return out
            j = json.loads(txt)
            cs, pk = j["checkout_session_id"], j.get("publishable_key", "")
            phase = "checkout_created"
            save_journal(
                task_id,
                phase=phase,
                checkout_session_id=cs,
                publishable_key=pk,
                stripe_session_id=sid,
                plan=plan,
            )
        out["detail"]["cs"] = cs
        out["detail"]["phase"] = phase

        if phase not in {"approval_required", "approving", "approved", "polling"}:
            # ② init / ③ tax are safe to repeat for the same Checkout Session.
            init = dpr_lib.init_payment_page(cs, pk, sid)
            if init.get("_http_error") or not init.get("config_id"):
                out.update({"state": "net_error",
                            "msg": f"init 失败 {init.get('_http_error')} {str(init.get('_body', ''))[:120]}"})
                return out
            due = dpr_lib.tax_region_mx(cs, pk, sid, billing=tax_billing)
            out["detail"]["due"] = due
            out["detail"]["tax_country"] = (tax_billing or {}).get("country")
            # Country-specific amount guard for the external chain.  The PH
            # OAICS path keeps its own taxes guard; this one protects every
            # cs_live fallback (EG EGP 473,684) before the card is submitted.
            if isinstance(expected_due, int) and not isinstance(expected_due, bool):
                actual_due = int(due) if isinstance(due, int) else None
                currency_ok = (
                    not expected_currency
                    or str(expected_currency).upper() == b_cur
                )
                if actual_due != expected_due or not currency_ok:
                    out.update({
                        "state": "amount_mismatch",
                        "decline": "",
                        "msg": (
                            f"免税金额与预期不符 amount_total={actual_due} "
                            f"expected={expected_due}（扣款前硬停）"
                        ),
                    })
                    out["detail"].update({
                        "expected_due": expected_due,
                        "expected_currency": expected_currency,
                        "amount_total": actual_due,
                    })
                    save_journal(
                        task_id,
                        phase="tax",
                        outcome_step="tax",
                        payment_due=actual_due,
                        expected_due=expected_due,
                        durable=True,
                    )
                    return out

            # Persist before confirm. A crash after the request is recovered by
            # polling this same Checkout Session before confirm is attempted again.
            save_journal(task_id, phase="confirming", payment_due=due)
            conf = dpr_lib.build_confirm(cs, pk, card, email, sid,
                                         init["config_id"], init["init_checksum"], due, p1="",
                                         billing=tax_billing, bill_name=bill_name)
            conf.pop("passive_captcha_token", None)
            resp = dpr_lib.do_confirm(cs, pk, conf)
            sa = resp.get("submission_attempt") or {}
            confirm_state = str(sa.get("state") or "")
            out["detail"]["confirm"] = confirm_state
            if confirm_state in {"succeeded", "requires_payment_method", "requires_action"}:
                decline = str((sa.get("last_payment_error") or {}).get("decline_code") or "")
                save_journal(task_id, phase="observed", last_observed=[confirm_state, decline, {}])
                return _payment_result((confirm_state, decline, {}), due=due)
            if confirm_state != "requires_approval":
                out.update({"state": "net_error",
                            "msg": f"confirm 非 requires_approval: {json.dumps(resp, ensure_ascii=False)[:200]}"})
                return out
            save_journal(task_id, phase="approval_required")

        # ⑤ 纯协议 approve。已进入 polling 的恢复任务只查询原支付，
        # 不重复发送 approve，更不会创建新的 Checkout Session。
        if phase not in {"approved", "polling"}:
            save_journal(task_id, phase="approving")
            abody = json.dumps({"checkout_session_id": cs, "processor_entity": "openai_llc"}).encode()
            st, txt = pure_pay.pure_post("https://chatgpt.com/backend-api/payments/checkout/approve",
                                         hdrs, abody, cookie)
            refusal = authoritative_approve_refusal(st, txt)
            if refusal is None and "approved" not in txt:
                # 仅对“非权威”应答重发一次（历史上用于吸收瞬时抖动）；
                # 权威拒绝不重发：重发既无意义，也拉长整单。
                st, txt = pure_pay.pure_post("https://chatgpt.com/backend-api/payments/checkout/approve",
                                             hdrs, abody, cookie)
                refusal = authoritative_approve_refusal(st, txt)
            if refusal is not None:
                result_value, refusal_code, refusal_reason = refusal
                verified_absent = readonly_payment_absent(cs, pk)
                out["detail"].update({
                    "http_status": int(st),
                    "openai_status": result_value,
                    # 只读核对过：无 PI ⇒ 卡不可能被扣款（NO_CHARGE 有据）
                    "has_payment_intent": not verified_absent,
                })
                out.update({
                    "state": "approve_refused",
                    "decline": "",
                    "msg": refusal_reason,
                    "refusal_code": refusal_code,
                    "no_payment_reference": verified_absent,
                })
                print(f"[dpr] OpenAI approve 权威拒绝 result={result_value} → 终态 {refusal_code} "
                      f"(no_pi={verified_absent})")
                return out
            if "approved" not in txt:
                out.update({"state": "net_error", "msg": f"approve 未通过 {st} {txt[:120]}"})
                return out
            save_journal(task_id, phase="approved")

        # ⑥ poll
        save_journal(task_id, phase="polling")
        stt = dpr_lib.poll_payment_page(cs, pk, seconds=poll_sec)
        save_journal(
            task_id,
            phase="observed" if _terminal_payment_state(stt[0]) else "polling",
            last_observed=[stt[0], stt[1]],
        )
        out["detail"]["poll"] = [stt[0], stt[1]]
        out["state"], out["decline"] = stt[0], stt[1]
        return out
    except Exception as exc:
        out.update({"state": "net_error", "msg": f"{type(exc).__name__}: {str(exc)[:200]}"})
        return out


def run_task(task: dict) -> dict:
    t0 = time.time()
    task_id = task.get("task_id") or "?"
    plan_type = task.get("plan_type") or "plus"
    session_json = task.get("session_json") or ""
    try:
        journal = load_journal(task_id)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        return {"status": "manual_review", "failure_reason": str(exc)}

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
                    "payment_amount",
                    "payment_currency",
                )
                if key in result
            }
            save_journal(task_id, phase="final", final_result=final)
        return result

    try:
        card_spec = card_spec_from_task(task)
    except ValueError as exc:
        return finish({"status": "failed", "failure_reason": str(exc)})

    try:
        acct = json.loads(session_json) if isinstance(session_json, str) else session_json
    except (ValueError, TypeError) as exc:
        return finish({"status": "failed", "failure_reason": f"session_json 解析失败: {exc}"})

    # 新任务由兑换站在创建时固定 bill_name；历史空值任务仅作迁移兼容。
    bill_name = task.get("bill_name") or task.get("billing_name") or ""
    if not bill_name and task.get("legacy_bill_name_fallback"):
        bill_name = dpr_lib.random_bill_name()
    account_email = ((acct or {}).get("user") or {}).get("email") or ""
    if not account_email:
        return finish({"status": "failed", "account_email": "",
                       "failure_reason": "session_json 缺少 user.email（账单 email 固定取账号 JSON）"})

    _want_auto_cancel(task)  # 意图由站点 resolve 读取并入后台队列；处理器不再同步取消
    final_result = journal.get("final_result")
    if isinstance(final_result, dict) and final_result.get("status") in {
        "completed", "failed", "manual_review"
    }:
        recovered = {**final_result, "account_email": account_email}
        # 取消自动续费已移交站点后台队列；处理器不再同步执行（架构对齐）
        return recovered
    if not (acct or {}).get("accessToken"):
        return finish({"status": "failed", "account_email": account_email,
                       "failure_reason": "session_json 缺少 accessToken"})
    if not card_spec:
        return finish({"status": "failed", "account_email": account_email,
                       "failure_reason": "缺少卡信息"})
    try:
        plan = resolve_plan(plan_type)
    except ValueError as exc:
        return finish({"status": "failed", "account_email": account_email,
                       "failure_reason": str(exc)})

    raw_country = str(((task or {}).get("billing_country") or "ph")).strip().lower()
    if raw_country not in _SUPPORTED_BILLING:
        return finish({"status": "failed", "account_email": account_email,
                       "error_code": "CHECKOUT_SESSION_UNSUPPORTED",
                       "outcome_step": "checkout_create",
                       "failure_reason": f"DPR 兜底链不支持充值国家 {raw_country}",
                       "settlement": "NO_CHARGE", "retryable": False})
    billing_country = normalize_billing_country(raw_country)
    if billing_country not in ALLOWED_COUNTRIES.get(plan, ("ph",)):
        return finish({"status": "failed", "account_email": account_email,
                       "failure_reason": f"套餐 {plan} 不支持充值国家 {billing_country}"})
    try:
        standard_seats, premium_seats = business_seats_from_task(task)
    except ValueError as exc:
        return finish({"status": "failed", "account_email": account_email,
                       "failure_reason": str(exc)})
    r = pure_pay_task(
        acct, card_spec, plan, task_id, billing=billing_country, poll_sec=120,
        bill_name=bill_name,
        expected_due=resolve_expected_due(plan, billing_country,
                                          standard_seats, premium_seats),
        expected_currency=COUNTRY_CURRENCIES[billing_country],
        standard_seats=standard_seats, premium_seats=premium_seats,
    )
    state, decline, msg = r["state"], r["decline"], r["msg"]
    extra = {"attempts": 1, "cost_s": round(time.time() - t0), **r["detail"]}
    payment = _payment_fields(r["detail"], COUNTRY_CURRENCIES[billing_country])

    if state == "succeeded":
        completed = {"status": "completed", "account_email": account_email,
                     "failure_reason": None, **payment}
        finish(completed)
        # 取消自动续费已移交站点后台队列（worker 空闲时领取执行），
        # 支付回执不再被同步取消阻塞（架构对齐参考实现 background 模式）
        return completed
    if state == "requires_action":
        continuation = verification_context(task_id)
        return finish({"status": "manual_review", "account_email": account_email,
                       "error_code": "CONFIRM_REQUIRES_ACTION",
                       "outcome_step": "verification_required",
                       "failure_reason": (
                           "付款需要完成一次安全验证；系统只会继续核验原支付单"
                           if continuation else REVIEW_REASONS["requires_action"]
                       ),
                       "verification_context": continuation,
                       **payment, "extra": extra})
    if state == "requires_payment_method":
        reason = FAILED_REASONS.get(
            decline, f"卡被拒（{decline or 'unknown'}）")
        return finish({"status": "failed", "account_email": account_email,
                       "failure_reason": reason, **payment, "extra": extra})
    if state == "token_expired":
        if r["detail"].get("cs"):
            return {"status": "manual_review", "account_email": account_email,
                    "failure_reason": "支付会话待确认，账户 Session 已过期",
                    "retryable": True, "retry_after_seconds": 30,
                    **payment, "extra": extra}
        return finish({"status": "failed", "account_email": account_email,
                       "failure_reason": "accessToken 已过期（401），请更新后重新提交",
                       **payment, "extra": extra})
    if state == "unsupported_checkout":
        return finish({"status": "failed", "account_email": account_email,
                       "error_code": "CHECKOUT_SESSION_UNSUPPORTED",
                       "outcome_step": "checkout_create",
                       "failure_reason": msg or "该结账单无法在 DPR 链处理，已在提交卡凭证前停止",
                       "settlement": "NO_CHARGE", "retryable": False,
                       **payment, "extra": extra})
    if state == "rate_limited":
        return {"status": "manual_review", "account_email": account_email,
                "failure_reason": "短时间大量建单触发（429），系统将自动重试",
                "retryable": True, "retry_after_seconds": 60,
                **payment, "extra": extra}
    if state == "approve_refused":
        # approve 权威拒绝：PI 由 approve 成功后创建 ⇒ 未成功即无 PI（已只读核对）。
        # 有核对 ⇒ 终态 NO_CHARGE（释放卡密）；无法核对 ⇒ 保守 UNKNOWN 但**不重试**。
        code = str(r.get("refusal_code") or "SUBSCRIPTION_LIMIT_REACHED")
        reason = msg or "该卡或该账号当前不能创建订阅，本次未扣款"
        if r.get("no_payment_reference"):
            return finish({"status": "failed", "account_email": account_email,
                           "error_code": code, "outcome_step": "approve",
                           "failure_reason": reason, "settlement": "NO_CHARGE",
                           **payment, "extra": extra})
        return finish({"status": "manual_review", "account_email": account_email,
                       "error_code": code, "outcome_step": "approve",
                       "failure_reason": f"{reason}；未取到可核对的支付单状态，需人工核对是否已扣款",
                       "settlement": "UNKNOWN", "retryable": False,
                       **payment, "extra": extra})
    return {"status": "manual_review", "account_email": account_email,
            "failure_reason": msg or f"未知状态 {state}",
            "retryable": True, "retry_after_seconds": 30,
            **payment, "extra": extra}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ephemeral", action="store_true",
                    help="兼容保留（纯协议无需指纹环境，忽略）")
    ap.parse_args()
    raw = sys.stdin.read()
    try:
        task = json.loads(raw)
    except (ValueError, TypeError) as exc:
        print(json.dumps({"status": "manual_review",
                          "failure_reason": f"任务 JSON 解析失败: {exc}"}, ensure_ascii=False))
        return 1
    # Libraries may print progress diagnostics. Keep stdout as a strict, one-line
    # JSON protocol for the exchange Worker and send diagnostics to stderr.
    with contextlib.redirect_stdout(sys.stderr):
        result = run_task(task)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
