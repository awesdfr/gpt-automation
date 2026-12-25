#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生产订阅升级处理器：纯协议，无浏览器运行时。

stdin 是一个兑换站 Worker 任务；stdout 恰好一个 ProcessorResult JSON 对象。
依赖输出保持安静，会话、卡资料、代理 URL、client_secret 与上游响应正文
永远不会进入日志。

安全不变量：
* 仅使用 Worker 预验收并注入的 PH 出口（DPR_PREFETCH_PROXY）；
* 实时差价必须与任务授权金额严格一致才允许绑卡；
* 每个任务至多绑定一次支付方式、提交一次升级（journal 断点恢复）；
* requires_action 时把原始 PaymentIntent 交给站内验证页，绝不重复建单；
* journal 只保存 PI/client_secret/stage/金额，绝不保存卡资料。
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import upgrade_lib as ul  # noqa: E402

TASK_ID_PATTERN = re.compile(r"^TASK-\d{8}-[A-F0-9]{12}$")
PLAN_API = {"upgrade_pro5": "chatgptprolite", "upgrade_pro20": "chatgptpro",
            "upgrade_promax": "chatgptpromax"}
PLAN_LABEL = {"upgrade_pro5": "Pro5", "upgrade_pro20": "Pro20",
              "upgrade_promax": "PRO 500"}
PLAN_RANK = {"chatgptpromax": 5, "chatgptpro": 4, "chatgptprolite": 3,
            "chatgptplusplan": 2, "chatgptgoplan": 1}
# 币种 → 金额小数位。上游 preview 返回整数最小单位；旧响应/夹具可能返回带小数的
# 主单位，按币种小数位换算。适配全部国家：不设币种白名单，只要求三字母代码；
# 零/三位小数币种按 ISO 4217 登记，其余按 2 位。
ZERO_DECIMAL_CURRENCIES = frozenset({
    "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG",
    "RWF", "UGX", "UYI", "VND", "VUV", "XAF", "XOF", "XPF",
})
THREE_DECIMAL_CURRENCIES = frozenset({
    "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND",
})


def currency_decimals(code: Any) -> int:
    code = str(code or "").strip().upper()
    if code in ZERO_DECIMAL_CURRENCIES:
        return 0
    if code in THREE_DECIMAL_CURRENCIES:
        return 3
    return 2


def currency_code(value: Any) -> str:
    """Return an ISO-4217-shaped code, or '' when the upstream value is unusable."""
    code = str(value or "").strip().upper()
    return code if re.fullmatch(r"[A-Z]{3}", code) else ""
JOURNAL_DIR = Path(
    os.environ.get("DPR_PROCESSOR_JOURNAL_DIR", "/var/lib/dpr-worker/processor-journal")
)
# 会话断点：与支付 lane 同款 session_handoff（lane 白名单只放行 payment|
# autorenew-*；同一 task 只会属于一条 lane，升级复用 payment 可让 Worker 在
# 终态按既有逻辑清理断点）。升级提交后 AT 常被上游吊销，只有把刷新换发的
# 凭证持久化，重试才不会拿同一个死 token 重放（对齐取消续费队列的
# refreshed_session 回写语义）。
SESSION_LANE = "payment"
try:
    import session_handoff as _session_handoff
except ImportError:  # pragma: no cover - 本地单测无 worker 模块
    _session_handoff = None
POLL_SECONDS = max(30, min(600, int(os.environ.get("UPGRADE_POLL_SECONDS", "180"))))
# The Worker kills any child after 600s. Keep the whole protocol chain inside
# a budget so the final result can still be written and acknowledged.
STARTED_AT = time.monotonic()
TIME_BUDGET = max(
    180.0, min(540.0, float(os.environ.get("UPGRADE_TIME_BUDGET_SECONDS", "480")))
)
CAPTCHA_CONFIG = os.environ.get(
    "UPGRADE_CAPTCHA_CONFIG", "/opt/dpr/config/config.json"
)


def remaining_budget() -> float:
    return TIME_BUDGET - (time.monotonic() - STARTED_AT)


# ---------------------------------------------------------------------------
# 输出与诊断
# ---------------------------------------------------------------------------

def emit(value: dict[str, Any]) -> None:
    """Print exactly one machine-readable result object on stdout."""
    print(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def diagnostic(message: str) -> None:
    """Worker 会把 stderr 落盘为 root-only 诊断日志；不得包含凭据。"""
    print(str(message)[:240], file=sys.stderr, flush=True)


def result(
    status: str,
    code: str,
    step: str,
    message: str,
    *,
    settlement: str,
    retryable: bool = False,
    amount: str | None = None,
    currency: str = "PHP",
    detail: dict[str, Any] | None = None,
    verification_context: dict[str, Any] | None = None,
    retry_after_seconds: int | None = None,
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "status": status,
        "error_code": code,
        "outcome_step": step,
        "settlement": settlement,
        "failure_reason": message,
        "retryable": retryable,
    }
    if retryable:
        # 2026-09-20: 可重试结果显式携带退避秒数，避免站点落到 30s 默认值。
        # 网络抖动 5s 即重试；上游限流/人机验证由调用方给更长值。
        value["retry_after_seconds"] = max(
            5, min(3600, int(retry_after_seconds or RETRY_BACKOFF_SECONDS))
        )
    if amount is not None:
        value["payment_amount"] = amount
        value["payment_currency"] = currency
    if detail:
        value["outcome_detail"] = detail
    if verification_context is not None:
        value["verification_context"] = verification_context
    return value


# ---------------------------------------------------------------------------
# Journal（断点恢复；0600 root-only；不含卡资料）
# ---------------------------------------------------------------------------

def journal_path(task_id: str) -> Path:
    return JOURNAL_DIR / f"{task_id}.json"


class JournalCorrupt(RuntimeError):
    """An existing recovery record must never be treated as a fresh task."""


def load_journal(task_id: str) -> dict[str, Any]:
    if not TASK_ID_PATTERN.fullmatch(task_id):
        return {}
    try:
        value = json.loads(journal_path(task_id).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        raise JournalCorrupt("Upgrade recovery journal is unreadable") from exc
    if not isinstance(value, dict) or value.get("task_id") != task_id:
        raise JournalCorrupt("Upgrade recovery journal identity is invalid")
    stage = value.get("stage")
    amount = value.get("amount_minor")
    if (stage not in {"bound", "submitting", "awaiting_3ds", "paid"}
            or isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0):
        # declined records do not retain the original failure/cleanup evidence;
        # they cannot authorize another fresh payment or assert NO_CHARGE.
        raise JournalCorrupt("Upgrade recovery journal stage or amount is invalid")
    if stage in {"bound", "submitting"} and not re.fullmatch(r"pm_[A-Za-z0-9]+", str(value.get("pm_id") or "")):
        raise JournalCorrupt("Upgrade recovery payment method is missing")
    if stage == "awaiting_3ds":
        pi_id = str(value.get("pi_id") or "")
        secret = str(value.get("client_secret") or "")
        if not re.fullmatch(r"pi_[A-Za-z0-9]+", pi_id) or not secret.startswith(pi_id + "_secret_") or secret == pi_id + "_secret_":
            raise JournalCorrupt("Upgrade recovery payment intent is invalid")
    return value


def save_journal(task_id: str, value: dict[str, Any]) -> None:
    value = dict(value)
    value["task_id"] = task_id
    value["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    path = journal_path(task_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 会话续期（对齐取消续费 lane：刷新换发的凭证落断点，重试续用）
# ---------------------------------------------------------------------------

def _session_checkpoints_enabled() -> bool:
    return (
        _session_handoff is not None
        and os.environ.get("DPR_SESSION_CHECKPOINT_ENABLED") == "1"
    )


def load_session_checkpoint(task_id: str) -> dict[str, Any] | None:
    """上一轮刷新换发的凭证断点；存在时优先于站点下发的旧 Session。"""
    if not _session_checkpoints_enabled() or not TASK_ID_PATTERN.fullmatch(task_id):
        return None
    try:
        value = _session_handoff.load(task_id, SESSION_LANE)
    except Exception:  # noqa: BLE001
        return None
    if isinstance(value, dict) and value.get("sessionToken"):
        return value
    return None


def save_session_checkpoint(task_id: str, account: dict[str, Any]) -> None:
    """0600 root-only 的凭证断点；绝不含卡号/CVV。"""
    if not _session_checkpoints_enabled() or not TASK_ID_PATTERN.fullmatch(task_id):
        return
    try:
        _session_handoff.save(task_id, SESSION_LANE, dict(account))
    except Exception:  # noqa: BLE001
        pass


def _account_snapshot(client: ul.UpgradeClient) -> dict[str, Any]:
    value = getattr(client, "acct", None)
    return dict(value) if isinstance(value, dict) else {}


def session_changed(before: dict[str, Any], after: dict[str, Any]) -> bool:
    return any(
        str(before.get(key) or "") != str(after.get(key) or "")
        for key in ("accessToken", "sessionToken")
    )


def http_status_detail(error: ul.UpgradeError) -> dict[str, Any]:
    status = error.status
    if isinstance(status, int) and 100 <= status <= 599:
        return {"http_status": status}
    return {}


class SessionLost(RuntimeError):
    """登录凭证不可恢复（无 sessionToken / 刷新拿不到新 AT），只能重新登录。"""


def call_with_session_refresh(
    client: ul.UpgradeClient,
    task_id: str,
    call,
    *,
    step: str,
) -> Any:
    """读操作遇 401 时按取消续费同款 force 刷新并重试一次。

    刷新换发的凭证立即写入 session_handoff 断点，下一轮 Worker 重试直接续用
    （不再用同一个失效 AT 重放）。若刷新确认凭证已不可恢复（no_st /
    invalid_response），抛 SessionLost 由调用方转人工，不再空转重试。
    """
    before = _account_snapshot(client)
    try:
        return call()
    except ul.UpgradeError as exc:
        if exc.status != 401:
            raise
        outcome = client.refresh_session()
        rotated = session_changed(before, _account_snapshot(client))
        diagnostic(f"{step} 401 -> refresh={outcome} rotated={rotated}")
        if rotated:
            save_session_checkpoint(task_id, _account_snapshot(client))
            return call()
        if outcome in {"no_st", "invalid_response"}:
            raise SessionLost(f"{step} session unrecoverable: {outcome}") from exc
        raise


def session_lost_result(step: str, *, detail: dict[str, Any] | None = None) -> dict[str, Any]:
    """凭证不可恢复但升级结果未知：hold + 人工，绝不按未扣款放行。"""
    return result(
        "manual_review", "NETWORK_ERROR", step,
        "登录凭证已失效，升级结果尚未确认；系统已停止自动重试，"
        "请重新登录抓取新的 Session 后重新提交。",
        settlement="UNKNOWN", retryable=False,
        detail={"http_status": 401, **(detail or {})},
    )


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------

def to_minor(value: Any, decimals: int = 2) -> int | None:
    """Normalize the upstream amount to the currency's minor unit.

    The subscriptions preview endpoint returns integer amounts in the
    currency's minor unit (for example ``549883`` means ₱5,498.83), despite
    using field names that resemble decimal prices.  A few fixtures and older
    responses use a decimal major-unit value, so scale only when the value
    actually contains a fractional part.  ``decimals`` is the currency's ISO
    minor unit exponent (CLP is 0).  This must stay identical to
    ``app/subscription.py::upgrade_amount_minor`` and to the browser money()
    projection, or every task would stop on UPGRADE_PRICE_CHANGED.
    """
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError):
        return None
    if not amount.is_finite() or amount < 0:
        return None
    if amount == amount.to_integral_value():
        return int(amount)
    scale = 10 ** max(0, int(decimals))
    return int((amount * scale).to_integral_value(rounding=ROUND_HALF_UP))


def minor_to_amount(minor: int, decimals: int = 2) -> str:
    decimals = max(0, int(decimals))
    if decimals == 0:
        return str(int(minor))
    return f"{Decimal(int(minor)) / (10 ** decimals):.{decimals}f}"


# 授权额是上限：实时金额 ≤ 授权额时一律放行（实付更少，对用户无损），
# 只拦“高于授权额”的方向。
# 分摊差价随剩余时长连续变化：positive=目标套餐全价（固定），negative=未用时长
# 抵扣（实时递减）→ 越晚取价越贵。实测抵扣每 ~25 秒漂移 ₱0.01（2026-09-19 01:29
# 连续两次 preview：-12047 → -12046），即几秒后重取价通常比报价高 1~2 分钱；
# 因此上行按币种保留最小单位容差（见 AUTHORIZED_TOLERANCE_MINOR）。
# CLP 零小数，5 即 5 CLP；逐币种实测后再校准。
AUTHORIZED_TOLERANCE_MINOR = {"PHP": 5, "EGP": 5, "CLP": 5}

# 2026-09-20: 自动重试退避（秒）。网络抖动默认 5s；上游限流/人机验证另设。
RETRY_BACKOFF_SECONDS = 5
RETRY_RATE_LIMITED_SECONDS = 15
RETRY_CHALLENGE_SECONDS = 10


def authorization_ceiling_minor(authorized_minor: int, currency: str = "PHP") -> int:
    """允许扣款的上界 = 授权额 + 该币种的上行漂移容差。"""
    tolerance = AUTHORIZED_TOLERANCE_MINOR.get(str(currency or "").upper(), 5)
    return int(authorized_minor) + tolerance


def within_authorization(authorized_minor: int, live_minor: int,
                         currency: str = "PHP") -> bool:
    """只做上界校验：live ≤ 授权额 + 币种容差；低于授权额一律放行。"""
    if not authorized_minor:
        return True
    return int(live_minor) <= authorization_ceiling_minor(authorized_minor, currency)


def drift_detail(authorized_minor: int, live_minor: int, currency: str = "PHP") -> dict:
    return {
        "authorized_amount_minor": int(authorized_minor),
        "live_amount_minor": int(live_minor),
        "delta_minor": int(live_minor) - int(authorized_minor),
        "tolerance_minor": AUTHORIZED_TOLERANCE_MINOR.get(str(currency or "").upper(), 5),
        "currency": str(currency or "PHP").upper(),
    }


def plan_rank_of(plan_type: Any) -> int:
    for api, rank in PLAN_RANK.items():
        if ul.plan_matches(plan_type, api):
            return rank
    return 0


def verification_context(pi_id: str, client_secret: str) -> dict[str, Any]:
    return {
        "payment_intent_id": pi_id,
        "client_secret": client_secret,
        "publishable_key": ul.PK_DEFAULT,
        "action_type": "use_stripe_sdk",
    }


def failure_code_for(code: str, decline_code: str) -> str:
    d = (decline_code or "").lower()
    c = (code or "").lower()
    if "card_velocity_exceeded" in {c, d}:
        return "CARD_VELOCITY_EXCEEDED"
    if "generic_decline" in {c, d}:
        return "CARD_GENERIC_DECLINE"
    return "CARD_DECLINED"


def upstream_failure(
    error: ul.UpgradeError, *, step: str
) -> dict[str, Any]:
    """Map a pre-submit upstream error onto the canonical outcome catalog."""
    status = error.status
    if status == 401:
        return result("failed", "SESSION_TOKEN_EXPIRED", "session_refresh",
                      "登录凭证已过期，请重新获取 Session 后再提交。",
                      settlement="NO_CHARGE")
    if status == 429:
        return result("manual_review", "CHECKOUT_RATE_LIMITED", step,
                      "上游请求过于频繁，系统将在数秒后自动重试。",
                      settlement="NO_CHARGE", retryable=True,
                      retry_after_seconds=RETRY_RATE_LIMITED_SECONDS)
    if status is None or status >= 500:
        return result("manual_review", "NETWORK_ERROR", step,
                      "网络或上游服务异常，升级结果未确认，系统将在数秒后自动重试。",
                      settlement="NO_CHARGE", retryable=True)
    return result("failed", "PROTOCOL_UNKNOWN", step,
                  "升级请求被上游拒绝，本次未扣款。",
                  settlement="NO_CHARGE")


def uncertain_upstream_failure(error: ul.UpgradeError, *, step: str,
                               detail: dict[str, Any] | None = None) -> dict[str, Any]:
    """A failed read or uncaught error cannot prove a submitted payment absent."""
    status = error.status
    retryable = status is None or status == 429 or status >= 500
    return result("manual_review", "NETWORK_ERROR", step,
                  "升级支付状态暂时无法核对，请勿重复提交，原支付记录已保留。",
                  settlement="UNKNOWN", retryable=retryable,
                  retry_after_seconds=RETRY_RATE_LIMITED_SECONDS if status == 429 else RETRY_BACKOFF_SECONDS,
                  detail={**(detail or {}), **http_status_detail(error)})


# ---------------------------------------------------------------------------
# 绑卡
# ---------------------------------------------------------------------------

class BindingChallengeRequired(RuntimeError):
    """Binding needs an interactive hCaptcha that could not be solved."""


class BindingDeclined(RuntimeError):
    """The card/account was declined while creating the payment method."""

    def __init__(self, code: str, decline_code: str, status: str):
        super().__init__(f"binding declined status={status} code={code}")
        self.code = code
        self.decline_code = decline_code
        self.status = status


def bind_card(
    client: ul.UpgradeClient, card: dict[str, Any], bill_name: str
) -> tuple[str, dict[str, Any]]:
    """绑新卡并设默认。返回 (pm_id, 诊断信息)；卡资料只在参数与内存中。"""
    created = client.create_setup_intent()
    seti_cs = (
        created.get("client_secret")
        or created.get("setup_intent_client_secret")
        or ""
    )
    if not seti_cs:
        raise ul.UpgradeError("创建绑卡会话失败")
    billing = ul.build_billing("ak", None, bill_name)
    confirmed = client.confirm_setup_intent(seti_cs, card, billing)
    status = str(confirmed.get("status") or "")
    error = confirmed.get("error") or {}
    payment_method = confirmed.get("payment_method") or {}
    pm_id = (
        payment_method.get("id")
        if isinstance(payment_method, dict)
        else str(payment_method or "")
    )
    if status == "requires_action":
        next_action = confirmed.get("next_action") or {}
        challenge = next_action.get("hcaptcha_challenge") or {}
        sitekey = challenge.get("site_key") or challenge.get("sitekey") or ul.SITEKEY_PASSIVE
        rqdata = challenge.get("rqdata") or ""
        diagnostic(f"bind challenge sitekey={sitekey[:24]} rqdata={len(str(rqdata))}B")
        token, tag = ul.solve_hcaptcha_2cap(CAPTCHA_CONFIG, sitekey, rqdata)
        diagnostic(f"captcha solve tag={tag} token_len={len(token)}")
        if not token:
            raise BindingChallengeRequired("绑卡人机验证未通过")
        verified = client.verify_setup_challenge(seti_cs, token)
        status = str(verified.get("status") or "")
        error = verified.get("error") or {}
        payment_method = verified.get("payment_method") or {}
        pm_id = (
            payment_method.get("id")
            if isinstance(payment_method, dict)
            else str(payment_method or "")
        )
    if status != "succeeded":
        code = str(error.get("code") or "")
        decline = str(error.get("decline_code") or "")
        raise BindingDeclined(code, decline, status)
    if not pm_id:
        raise ul.UpgradeError("绑卡成功但未取得 payment_method")
    try:
        client.set_default(pm_id)
    except ul.UpgradeError as exc:
        diagnostic(f"set_default failed status={exc.status}")
        raise ul.UpgradeError("设置默认支付卡失败") from exc
    return pm_id, {"bind_status": status}

# ---------------------------------------------------------------------------
# update 应答对账（回归 TASK-20260917-26311D4D2A98）
#
# 2026-09-17 生产实测：第 2 次 POST /backend-api/subscriptions/update 返回 HTTP 200
# 但响应里没有 status（旧代码只打印 `unknown update status `），处理器直接
# manual_review/PROTOCOL_UNKNOWN 且不重试，任务挂了 6h11m 只能人工终结。
# 现在：未知应答先做只读对账（账号状态 + 本次提交之后的发票），绝不盲目重提交。
# ---------------------------------------------------------------------------

UPDATE_INVOICE_SKEW_SECONDS = 120
CANCEL_CONFIRM_BUDGET_SECONDS = 12.0
CANCEL_CONFIRM_INTERVAL_SECONDS = 2.0


def update_response_facts(response: Any) -> dict[str, Any]:
    """update 响应的脱敏指纹：只记形状，绝不落 body（可能含 id/secret）。"""
    if not isinstance(response, dict):
        return {"update_response_keys": f"type={type(response).__name__}"}
    keys = sorted(str(key) for key in response.keys())
    facts: dict[str, Any] = {
        "update_response_keys": (",".join(keys[:12])[:120] or "empty"),
    }
    if "_raw" in response:
        facts["update_response_raw_len"] = len(str(response.get("_raw") or ""))
    return facts


def _journal_epoch(journal: dict[str, Any]) -> float:
    """journal 写入时刻（秒）；解析失败返回 0。"""
    raw = str(journal.get("updated_at") or "")
    if not raw:
        return 0.0
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).timestamp()
        except ValueError:
            continue
    return 0.0


def _update_invoices(client: ul.UpgradeClient, task_id: str, *,
                     since: float | None = None,
                     limit: int = 10) -> list[dict[str, Any]] | None:
    """本次提交之后的 subscription_update 发票（新→旧）；读失败返回 None。

    None 表示"读不到"，调用方必须按未知处理：既不盲取消挂起单，也不重提交。
    """
    try:
        payload = call_with_session_refresh(
            client, task_id, lambda: client.invoices(limit), step="invoices"
        )
    except SessionLost:
        diagnostic("invoices read failed: session unrecoverable")
        return None
    except ul.UpgradeError as exc:
        diagnostic(f"invoices read failed status={exc.status}")
        return None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, list):
        return []
    found: list[dict[str, Any]] = []
    for invoice in data:
        if not isinstance(invoice, dict):
            continue
        if invoice.get("billing_reason") != "subscription_update":
            continue
        if since:
            try:
                created = int(invoice.get("created") or 0)
            except (TypeError, ValueError):
                created = 0
            if created and created < int(since) - UPDATE_INVOICE_SKEW_SECONDS:
                continue
        found.append(invoice)
    return found


def _paid_update_invoice(client: ul.UpgradeClient, task_id: str, *,
                         since: float | None = None) -> dict[str, Any] | None:
    """已支付的升级发票（权威扣款证据）；读失败返回 None。"""
    invoices = _update_invoices(client, task_id, since=since)
    if invoices is None:
        return None
    for invoice in invoices:
        if invoice.get("paid") or str(invoice.get("status") or "") == "paid":
            return invoice
    return {}


def _pending_update_invoice(client: ul.UpgradeClient, task_id: str, *,
                            since: float | None = None) -> dict[str, Any] | None:
    """仍未支付的升级发票（挂起单）；读失败返回 None。"""
    invoices = _update_invoices(client, task_id, since=since)
    if invoices is None:
        return None
    for invoice in invoices:
        state = str(invoice.get("status") or "")
        if invoice.get("paid") or state in {"paid", "void"}:
            continue
        return invoice
    return {}


def cancel_pending_precisely(client: ul.UpgradeClient, task_id: str) -> dict[str, Any]:
    """取消挂起升级：带发票/PI id 精确取消，并确认发票已 void。

    旧实现只发 account_id 后立刻重提交；服务端取消尚未生效时重提交会拿到无法
    识别的应答（TASK-20260917-26311D4D2A98 即为此竞态）。
    """
    invoice = _pending_update_invoice(client, task_id)
    if invoice is None:
        # 读不到发票时绝不盲取消（无 id 的 cancel_pending 与服务端存在竞态）。
        diagnostic("pending invoice unreadable -> skip blind cancel")
        return {"cancel": "failed"}
    invoice_id = str(invoice.get("id") or "")
    if not invoice_id:
        # A missing invoice is not proof that a concurrent update was cancelled.
        # Without its identity there is no safe cancellation/readback contract.
        return {"cancel": "unconfirmed"}
    payment_intent = invoice.get("payment_intent")
    pi_id = (str(payment_intent.get("id") or "") if isinstance(payment_intent, dict)
             else str(payment_intent or ""))
    try:
        client.cancel_pending(pi=pi_id, invoice=invoice_id)
    except ul.UpgradeError as exc:
        diagnostic(f"cancel_pending failed status={exc.status}")
        return {"cancel": "failed"}
    deadline = time.time() + CANCEL_CONFIRM_BUDGET_SECONDS
    while time.time() < deadline:
        current_list = _update_invoices(client, task_id, limit=10)
        if current_list is None:
            time.sleep(CANCEL_CONFIRM_INTERVAL_SECONDS)
            continue
        for current in current_list:
            if str(current.get("id") or "") != invoice_id:
                continue
            state = str(current.get("status") or "")
            if current.get("paid") or state == "paid":
                return {"cancel": "paid", "invoice_status": "paid"}
            if state == "void":
                return {"cancel": "confirmed", "invoice_status": state}
            break
        time.sleep(CANCEL_CONFIRM_INTERVAL_SECONDS)
    return {"cancel": "unconfirmed"}


def submit_upgrade(client: ul.UpgradeClient, plan_api: str, pm_id: str,
                   task_id: str) -> dict[str, Any]:
    """提交升级；遇 pending（已有挂起升级）先精确取消再重提交一次。

    取消无法确认时返回空响应，交由调用方按“应答不可识别”走只读对账，
    绝不盲目重提交。
    """
    update = client.submit_update(plan_api, pm=pm_id)
    if str(update.get("status") or "") != "pending":
        return update
    diagnostic("update pending -> cancel the pending upgrade precisely")
    cancel = cancel_pending_precisely(client, task_id)
    diagnostic(f"pending cancel result={cancel.get('cancel')}")
    if cancel.get("cancel") != "confirmed" or cancel.get("invoice_status") != "void":
        return {}
    return client.submit_update(plan_api, pm=pm_id)


def reconcile_unrecognized_update(client: ul.UpgradeClient, *, task_id: str,
                                  plan_api: str, auto_cancel: bool, due_minor: int,
                                  proxy_pool: str, submitted_at: float,
                                  currency: str = "PHP",
                                  facts: dict[str, Any]) -> dict[str, Any]:
    """update 应答不可识别时的只读对账：以账号侧状态为准。

    ① 订阅已切到目标档 → 按已支付收尾（ACK 丢失不等于没扣款）；
    ② 本次提交之后的发票已支付 → 等切换（绝不重提）；
    ③ 挂起发票已在处理中 → 人工核对；拒付 → 按拒付码归类，未扣款；
    ④ 其余（发票 void/不存在）→ 已确认未扣款，标 retryable 交 lane 重新对账。
    """
    facts = dict(facts)
    try:
        subscription = call_with_session_refresh(
            client, task_id, client.subscription, step="reconcile"
        )
    except SessionLost:
        return session_lost_result("upgrade_submit", detail=facts)
    except ul.UpgradeError as exc:
        diagnostic(f"reconcile subscription failed status={exc.status}")
        return result("manual_review", "NETWORK_ERROR", "upgrade_submit",
                      "升级提交应答无法识别且暂时无法核对账号状态，系统将自动重试。",
                      settlement="UNKNOWN", retryable=True,
                      detail={**facts, **http_status_detail(exc)})
    plan_type = str(subscription.get("plan_type") or "")
    facts["reconciled_plan_type"] = plan_type[:40]
    if ul.plan_matches(subscription.get("plan_type"), plan_api):
        diagnostic(f"reconciled: plan already {plan_type[:40]}")
        save_journal(task_id, {
            "stage": "paid", "plan_api": plan_api, "amount_minor": due_minor,
            "currency": currency, "proxy_pool": proxy_pool,
        })
        return finish_paid(client, task_id=task_id, plan_api=plan_api,
                           auto_cancel=auto_cancel, due_minor=due_minor,
                           currency=currency, proxy_pool=proxy_pool)
    paid_invoice = _paid_update_invoice(client, task_id, since=submitted_at)
    if paid_invoice is None:
        facts["invoice_status"] = "unreadable"
        return result("manual_review", "NETWORK_ERROR", "upgrade_submit",
                      "升级提交应答无法识别且暂时无法核对账单，系统将自动重试。",
                      settlement="UNKNOWN", retryable=True, detail=facts)
    if paid_invoice:
        diagnostic("reconciled: update invoice already paid")
        facts["invoice_status"] = "paid"
        save_journal(task_id, {
            "stage": "paid", "plan_api": plan_api, "amount_minor": due_minor,
            "currency": currency, "proxy_pool": proxy_pool,
        })
        return finish_paid(client, task_id=task_id, plan_api=plan_api,
                           auto_cancel=auto_cancel, due_minor=due_minor,
                           currency=currency, proxy_pool=proxy_pool)
    pending = _pending_update_invoice(client, task_id, since=submitted_at)
    if pending is None:
        facts["invoice_status"] = "unreadable"
        return result("manual_review", "NETWORK_ERROR", "upgrade_submit",
                      "升级提交应答无法识别且暂时无法核对挂起单，系统将自动重试。",
                      settlement="UNKNOWN", retryable=True, detail=facts)
    if pending:
        facts["invoice_status"] = str(pending.get("status") or "")[:40]
        try:
            detail = client.failure_detail(str(pending.get("id") or ""))
        except ul.UpgradeError as exc:
            return uncertain_upstream_failure(exc, step="upgrade_submit", detail=facts)
        pi_status = str(detail.get("pi_status") or "")
        if pi_status:
            facts["pi_status"] = pi_status[:40]
        diagnostic(f"reconciled: pending invoice pi_status={pi_status[:40]}")
        if pi_status == "succeeded":
            save_journal(task_id, {
                "stage": "paid", "plan_api": plan_api, "amount_minor": due_minor,
                "currency": currency, "proxy_pool": proxy_pool,
            })
            return finish_paid(client, task_id=task_id, plan_api=plan_api,
                               auto_cancel=auto_cancel, due_minor=due_minor,
                               currency=currency, proxy_pool=proxy_pool)
        if pi_status == "processing":
            return result("manual_review", "UPGRADE_SUBSCRIBE_UNCONFIRMED", "upgrade_submit",
                          "升级扣款正在处理中，结果未确认，请人工核对。",
                          settlement="UNKNOWN", retryable=False, detail=facts)
        code = str(detail.get("code") or "")
        decline = str(detail.get("decline_code") or "")
        if pi_status == "requires_payment_method" and code:
            return result("failed", failure_code_for(code, decline), "upgrade_submit",
                          "银行卡未通过本次升级扣款，本次未扣款。",
                          settlement="NO_CHARGE",
                          detail={**facts, "code": code[:60],
                                  "decline_code": decline[:60],
                                  "category": str(detail.get("category") or "")[:40]})
        # 挂起发票需要安全验证或状态未知：交自动重试，由 resume_submission
        # 精确取消旧挂起单、复查金额后重新提交，不在这里重复扣款。
        return result("manual_review", "NETWORK_ERROR", "upgrade_submit",
                      "升级提交应答无法识别且存在挂起发票，系统将自动核对后重试。",
                      settlement="UNKNOWN", retryable=True, detail=facts)
    facts["invoice_status"] = "none"
    return result("manual_review", "NETWORK_ERROR", "upgrade_submit",
                  "升级提交应答无法识别，账号侧确认未产生扣款，系统将自动重试。",
                  settlement="UNKNOWN", retryable=True, detail=facts)


# ---------------------------------------------------------------------------
# 阶段：首次执行
# ---------------------------------------------------------------------------

def run_fresh(
    client: ul.UpgradeClient,
    *,
    task_id: str,
    plan_type: str,
    plan_api: str,
    card: dict[str, Any],
    bill_name: str,
    authorized_minor: int,
    auto_cancel: bool,
    proxy_pool: str,
) -> dict[str, Any]:
    # ① 订阅现状（401 → 解冻刷新一次并落断点，对齐取消续费 lane）
    try:
        subscription = call_with_session_refresh(
            client, task_id, client.subscription, step="subscription"
        )
    except SessionLost as lost:
        # 尚未绑卡/提交：按未扣款放行，卡密可退，用户重新登录取新 Session 再提交。
        return upstream_failure(ul.UpgradeError(str(lost), status=401),
                                step="session_refresh")
    except ul.UpgradeError as exc:
        return upstream_failure(
            exc, step="session_refresh" if exc.status == 401 else "upgrade_preview"
        )
    current_plan = subscription.get("plan_type")
    if plan_rank_of(current_plan) >= PLAN_RANK.get(plan_api, 0):
        return result("failed", "UPGRADE_NOT_ELIGIBLE", "upgrade_preview",
                      "当前订阅已不低于所选套餐，无需升级。",
                      settlement="NO_CHARGE")

    # ② 差价预览（硬校验：只认服务端实时金额）
    try:
        preview = client.preview(plan_api)
    except ul.UpgradeError as exc:
        return upstream_failure(exc, step="upgrade_preview")
    currency = currency_code(preview.get("currency") or "PHP")
    decimals = currency_decimals(currency)
    due_minor = to_minor(preview.get("amount_excluding_tax", preview.get("total_amount")), decimals)
    if due_minor is None or not currency:
        return result("manual_review", "UPGRADE_SUBSCRIBE_UNCONFIRMED", "upgrade_preview",
                      "升级预览金额或币种无法核对，已停止扣款，请人工确认。",
                      settlement="UNKNOWN")
    if not within_authorization(authorized_minor, due_minor, currency):
        diagnostic(f"preview above authorization authorized={authorized_minor} live={due_minor}")
        return result("manual_review", "UPGRADE_PRICE_CHANGED", "upgrade_preview",
                      "实际升级差价高于核对金额，已停止扣款，请重新核对后提交。",
                      settlement="NO_CHARGE",
                      detail=drift_detail(authorized_minor, due_minor, currency))
    if authorized_minor and due_minor != authorized_minor:
        # 实付低于授权额（或在上行容差内）：按实时金额计入 journal（真正扣款的就是它）。
        diagnostic(f"preview drift authorized={authorized_minor} live={due_minor} "
                   f"delta={int(due_minor) - int(authorized_minor)} "
                   f"{'below_authorization' if due_minor < authorized_minor else 'tolerance'}")

    # ②.5 价格优先：还没给卡就先停在这里，把真实差价交回控制台。
    # upgrade 的流程是 preview → bind → submit，preview 已经拿到服务端实时差价，
    # 所以完全可以在绑卡之前中断：控制台按这个金额开卡、回填 payload 后重跑，
    # 处理器会复用同一个 journal 直接绑卡提交，不会重复建单也不会重复扣款。
    # 这样开出来的卡额度就和真实应付严格匹配，不会被发卡行按超额/额不足拒。
    if (not card) and str(os.environ.get("DPR_PRICE_FIRST", "") or "").strip() == "1":
        save_journal(task_id, {
            "stage": "need_card",
            "plan_api": plan_api,
            "amount_minor": due_minor,
            "currency": currency,
            "proxy_pool": proxy_pool,
        })
        diagnostic(f"need_card due={due_minor} {currency}")
        return result(
            "manual_review", "NEED_CARD_FOR_AMOUNT", "tax",
            account_email="",
            failure_reason=(f"已取到真实升级差价 {due_minor / (10 ** decimals):.2f} {currency}，"
                            f"请按此金额开卡后回填重跑"),
            settlement="NO_CHARGE",
            retryable=True,
            outcome_detail={"due": due_minor, "currency": currency,
                            "plan_api": plan_api, "stage": "need_card"},
        )

    # ③ 绑卡 + 设默认
    try:
        pm_id, _ = bind_card(client, card, bill_name)
    except BindingChallengeRequired:
        diagnostic("bind_card challenge unresolved")
        return result("manual_review", "UPGRADE_BINDING_CHALLENGE", "upgrade_bind",
                      "绑卡需要完成一次人机验证，本次未扣款，系统将在数秒后自动重试。",
                      settlement="NO_CHARGE", retryable=True,
                      retry_after_seconds=RETRY_CHALLENGE_SECONDS)
    except BindingDeclined as exc:
        diagnostic(f"bind_card declined code={exc.code} status={exc.status}")
        return result("failed", failure_code_for(exc.code, exc.decline_code), "upgrade_bind",
                      "银行卡未通过本次绑定，本次未扣款。",
                      settlement="NO_CHARGE",
                      detail={"code": exc.code, "decline_code": exc.decline_code,
                              "category": ul.classify_failure(exc.code, exc.decline_code)})
    except ul.UpgradeError:
        return result("manual_review", "NETWORK_ERROR", "upgrade_bind",
                      "绑卡通道网络波动，本次未扣款，系统将在数秒后自动重试。",
                      settlement="NO_CHARGE", retryable=True)
    diagnostic("payment method bound")
    save_journal(task_id, {
        "stage": "bound",
        "plan_api": plan_api,
        "pm_id": pm_id,
        "amount_minor": due_minor,
        "authorized_minor": authorized_minor,
        "currency": currency,
        "proxy_pool": proxy_pool,
    })

    # ④ 恢复续费（官方升级前行为）
    if subscription.get("will_renew") is False:
        try:
            client.renew()
        except ul.UpgradeError as exc:
            diagnostic(f"renew failed status={exc.status}")

    # ⑤ 提交升级（意图先落盘：超时重试绝不重复提交）
    save_journal(task_id, {
        "stage": "submitting",
        "plan_api": plan_api,
        "pm_id": pm_id,
        "amount_minor": due_minor,
        "authorized_minor": authorized_minor,
        "currency": currency,
        "proxy_pool": proxy_pool,
    })
    submitted_at = time.time()
    try:
        update = submit_upgrade(client, plan_api, pm_id, task_id)
    except ul.UpgradeError as exc:
        diagnostic(f"submit failed status={exc.status} -> recovery required")
        return result("manual_review", "NETWORK_ERROR", "upgrade_submit",
                      "升级提交通道异常，结果未确认，系统将自动核对后继续。",
                      settlement="UNKNOWN", retryable=True,
                      detail={"stage": "submitting", **http_status_detail(exc)})
    return handle_update(
        client,
        update,
        task_id=task_id,
        plan_api=plan_api,
        auto_cancel=auto_cancel,
        due_minor=due_minor,
        currency=currency,
        proxy_pool=proxy_pool,
        submitted_at=submitted_at,
    )


# ---------------------------------------------------------------------------
# 阶段：update 响应裁决
# ---------------------------------------------------------------------------

def handle_update(
    client: ul.UpgradeClient,
    update: dict[str, Any],
    *,
    task_id: str,
    plan_api: str,
    auto_cancel: bool,
    due_minor: int,
    currency: str = "PHP",
    proxy_pool: str,
    submitted_at: float | None = None,
) -> dict[str, Any]:
    status = str(update.get("status") or "")
    pi_id = str(update.get("pending_update_payment_intent_id") or "")
    payment_intent = update.get("payment_intent")
    payment_intent = payment_intent if isinstance(payment_intent, dict) else {}
    # PI_ID_FALLBACK：requires_action 时上游把 PI 放在 update["payment_intent"]["id"]，
    # 顶层的 pending_update_payment_intent_id 只在 pending 状态下才有值。
    # 不兜底就会把「能完成 3DS 的单」误判成「未取得原始支付单」。
    if not pi_id:
        pi_id = str(payment_intent.get("id") or "")
    client_secret = str(payment_intent.get("client_secret") or "")
    if status in {"success", "succeeded"}:
        save_journal(task_id, {
            "stage": "paid",
            "plan_api": plan_api,
            "pi_id": pi_id,
            "client_secret": client_secret,
            "amount_minor": due_minor,
            "currency": currency,
            "proxy_pool": proxy_pool,
        })
        return finish_paid(
            client,
            task_id=task_id,
            plan_api=plan_api,
            auto_cancel=auto_cancel,
            due_minor=due_minor,
            currency=currency,
            proxy_pool=proxy_pool,
        )
    if status == "requires_action":
        if not pi_id or not client_secret:
            # RA_DIAG_V2：requires_action 却没拿到 pi_id/client_secret 时，
            # 把上游原始应答完整落盘，才能知道 payment_intent 到底挂在哪个字段下。
            try:
                diagnostic("requires_action raw update=%s" %
                           json.dumps(update, ensure_ascii=False)[:1500])
                save_journal(task_id, {
                    "stage": "requires_action_no_pi",
                    "plan_api": plan_api,
                    "raw_update": update,
                    "amount_minor": due_minor,
                    "currency": currency,
                })
            except Exception as exc:  # noqa: BLE001
                diagnostic("RA_DIAG_V2 记录失败: %r" % (exc,))
            return result("manual_review", "UPGRADE_SUBSCRIBE_UNCONFIRMED", "upgrade_submit",
                          "升级需要安全验证但未取得原始支付单，请人工核对。",
                          settlement="UNKNOWN", detail={"raw_update": update})
        save_journal(task_id, {
            "stage": "awaiting_3ds",
            "plan_api": plan_api,
            "pi_id": pi_id,
            "client_secret": client_secret,
            "amount_minor": due_minor,
            "currency": currency,
            "proxy_pool": proxy_pool,
        })
        diagnostic("update requires_action -> browser verification")
        return result(
            "manual_review",
            "CONFIRM_REQUIRES_ACTION",
            "verification_required",
            "升级付款需要完成一次安全验证，请保持页面打开，勿重复提交。",
            settlement="UNKNOWN",
            verification_context=verification_context(pi_id, client_secret),
        )
    if status in {"payment_method_failed", "failed"}:
        reason = str(update.get("payment_method_failure_reason") or "")
        detail = {}
        try:
            detail = client.failure_detail()
        except Exception:  # noqa: BLE001
            detail = {}
        code = str(detail.get("code") or "")
        decline = str(detail.get("decline_code") or "")
        cleanup_ok = True
        try:
            client.cancel_pending(pi=pi_id)
        except ul.UpgradeError as exc:
            cleanup_ok = False
            diagnostic(f"cancel_pending failed status={exc.status}")
        save_journal(task_id, {"stage": "declined", "plan_api": plan_api,
                               "amount_minor": due_minor, "currency": currency})
        if not cleanup_ok:
            return result("manual_review", "UPGRADE_SUBSCRIBE_UNCONFIRMED", "upgrade_submit",
                          "升级付款被拒且挂起单清理未确认，请人工核对。",
                          settlement="UNKNOWN",
                          detail={"reason": reason[:120]})
        return result("failed", failure_code_for(code, decline), "upgrade_submit",
                      "银行卡未通过本次升级扣款，本次未扣款。",
                      settlement="NO_CHARGE",
                      detail={"code": code, "decline_code": decline,
                              "category": ul.classify_failure(code, decline)})
    if status == "setup_required":
        return result("manual_review", "UPGRADE_SETUP_REQUIRED", "upgrade_bind",
                      "支付方式需要额外认证，本次未扣款，系统将在数秒后自动重试。",
                      settlement="NO_CHARGE", retryable=True,
                      retry_after_seconds=RETRY_CHALLENGE_SECONDS)
    # 未知/空 status（含非 JSON 体的 {"_raw": …}）：先只读对账，不再武断人工。
    facts = update_response_facts(update)
    diagnostic(f"unknown update status {status[:40]} facts={facts}")
    return reconcile_unrecognized_update(
        client,
        task_id=task_id,
        plan_api=plan_api,
        auto_cancel=auto_cancel,
        due_minor=due_minor,
        currency=currency,
        proxy_pool=proxy_pool,
        submitted_at=float(submitted_at or 0.0),
        facts=facts,
    )


# ---------------------------------------------------------------------------
# 阶段：提交中断后的恢复（bound / submitting）
# ---------------------------------------------------------------------------

def resume_submission(
    client: ul.UpgradeClient,
    *,
    task_id: str,
    plan_api: str,
    journal: dict[str, Any],
    auto_cancel: bool,
    proxy_pool: str,
    authorized_minor: int = 0,
) -> dict[str, Any]:
    """Resume after a bound payment method or an interrupted submission.

    Never binds a second card and never blindly re-submits: the live
    subscription is read first, and any pending upgrade is cancelled before a
    new attempt so the server cannot hold two overlapping updates.
    """
    # 上界一律取站点授权额（浏览器核对时的金额）：journal 里的 amount_minor 是
    # 上一次实时预览金额，重试时可能比授权额高或低，不能当作授权基线——
    # 否则每轮重试都会把上界抬高一次（单边容差被逐次叠加），或反过来把仍低于
    # 授权额的报价误拦。旧 journal 无 authorized_minor 时逐级回落。
    journal_amount = int(journal.get("amount_minor") or 0)
    authorized_minor = int(
        authorized_minor or journal.get("authorized_minor") or journal_amount or 0
    )
    pm_id = str(journal.get("pm_id") or "")
    currency = currency_code(journal.get("currency") or "PHP")
    decimals = currency_decimals(currency)
    # A previous attempt may already have succeeded even though its response
    # was lost. The live subscription is the authority, not the missing ACK.
    try:
        subscription = call_with_session_refresh(
            client, task_id, client.subscription, step="resume"
        )
    except SessionLost:
        return session_lost_result("upgrade_poll")
    except ul.UpgradeError as exc:
        diagnostic(f"resume subscription failed status={exc.status}")
        return result("manual_review", "NETWORK_ERROR", "upgrade_poll",
                      "暂时无法确认升级提交状态，系统将自动重试。",
                      settlement="UNKNOWN", retryable=True,
                      detail=http_status_detail(exc))
    if ul.plan_matches(subscription.get("plan_type"), plan_api):
        save_journal(task_id, {**journal, "stage": "paid"})
        return finish_paid(
            client,
            task_id=task_id,
            plan_api=plan_api,
            auto_cancel=auto_cancel,
            due_minor=journal_amount or authorized_minor,
            currency=currency,
            proxy_pool=proxy_pool,
        )
    # 上一次提交可能已经扣款成功而只有 ACK 丢失：已支付的升级发票也是权威证据。
    # （不允许在已支付时重新提交，否则会二次扣款。）
    paid_invoice = _paid_update_invoice(client, task_id, since=_journal_epoch(journal) or None)
    if paid_invoice is None:
        # 读不到发票时“是否已扣款”未知：绝不重提交，交下一轮对账。
        diagnostic("resume: invoices unreadable -> retry without resubmit")
        return result("manual_review", "NETWORK_ERROR", "upgrade_poll",
                      "已提交的升级暂时无法核对扣款状态，系统将自动重试，不会重复提交。",
                      settlement="UNKNOWN", retryable=True,
                      detail={"invoice_status": "unreadable"})
    if paid_invoice:
        diagnostic("resume: update invoice already paid -> wait for plan switch")
        save_journal(task_id, {**journal, "stage": "paid"})
        return finish_paid(
            client,
            task_id=task_id,
            plan_api=plan_api,
            auto_cancel=auto_cancel,
            due_minor=journal_amount or authorized_minor,
            currency=currency,
            proxy_pool=proxy_pool,
        )
    if journal.get("stage") == "submitting":
        # An interrupted POST has an unknown outcome. Empty/lagging invoice
        # lists, pending invoices and later quotes cannot prove it did not pay.
        # Legacy journals do not bind an invoice ID, so only reconcile here;
        # never turn a worker restart into another mutation or NO_CHARGE.
        return reconcile_unrecognized_update(
            client, task_id=task_id, plan_api=plan_api,
            auto_cancel=auto_cancel, due_minor=journal_amount or authorized_minor,
            currency=currency,
            proxy_pool=proxy_pool, submitted_at=_journal_epoch(journal),
            facts={"stage": "submitting", "recovery_query_only": True},
        )
    # The card may only be used again while the live quote stays within the
    # browser-authorized ceiling. Any drift beyond it stops before the update call.
    try:
        preview = call_with_session_refresh(
            client, task_id, lambda: client.preview(plan_api), step="resume_preview"
        )
    except SessionLost:
        return session_lost_result("upgrade_preview")
    except ul.UpgradeError as exc:
        # 升级已提交过：读失败一律按未知处理，绝不能在 resume 里按未扣款放行。
        diagnostic(f"resume preview failed status={exc.status}")
        return result("manual_review", "NETWORK_ERROR", "upgrade_preview",
                      "升级已提交但暂时无法复验差价，系统将自动核对后重试。",
                      settlement="UNKNOWN", retryable=True,
                      detail=http_status_detail(exc))
    currency = currency_code(journal.get("currency") or preview.get("currency") or "PHP")
    decimals = currency_decimals(currency)
    due_minor = to_minor(preview.get("amount_excluding_tax", preview.get("total_amount")), decimals)
    if due_minor is None or not currency:
        return result("manual_review", "UPGRADE_SUBSCRIBE_UNCONFIRMED", "upgrade_preview",
                      "升级预览金额或币种无法核对，已停止提交，请人工确认。",
                      settlement="UNKNOWN")
    if not within_authorization(authorized_minor, due_minor, currency):
        diagnostic(f"resume preview above authorization authorized={authorized_minor} "
                   f"live={due_minor}")
        return result("manual_review", "UPGRADE_PRICE_CHANGED", "upgrade_preview",
                      "实际升级差价高于核对金额，已停止扣款，请重新核对后提交。",
                      settlement="NO_CHARGE",
                      detail=drift_detail(authorized_minor, due_minor, currency))
    if authorized_minor and due_minor != authorized_minor:
        diagnostic(f"resume preview drift authorized={authorized_minor} live={due_minor} "
                   f"delta={int(due_minor) - int(authorized_minor)} "
                   f"{'below_authorization' if due_minor < authorized_minor else 'tolerance'}")
    # 不在这里盲取消旧挂起单（无 id 的 cancel_pending 与服务端存在竞态）。
    # 若服务端仍有挂起升级，submit_upgrade 会先带发票/PI id 精确取消并确认清空，
    # 再重提交一次。
    save_journal(task_id, {
        "stage": "submitting",
        "plan_api": plan_api,
        "pm_id": pm_id,
        "amount_minor": due_minor,
        "authorized_minor": authorized_minor,
        "currency": currency,
        "proxy_pool": proxy_pool,
    })
    submitted_at = time.time()
    try:
        update = submit_upgrade(client, plan_api, pm_id, task_id)
    except ul.UpgradeError as exc:
        diagnostic(f"resume submit failed status={exc.status}")
        return result("manual_review", "NETWORK_ERROR", "upgrade_submit",
                      "升级提交通道异常，结果未确认，系统将自动核对后继续。",
                      settlement="UNKNOWN", retryable=True,
                      detail={"stage": "submitting", **http_status_detail(exc)})
    return handle_update(
        client,
        update,
        task_id=task_id,
        plan_api=plan_api,
        auto_cancel=auto_cancel,
        due_minor=due_minor,
        currency=currency,
        proxy_pool=proxy_pool,
        submitted_at=submitted_at,
    )


# ---------------------------------------------------------------------------
# 阶段：3DS 后继续
# ---------------------------------------------------------------------------

def continue_after_3ds(
    client: ul.UpgradeClient,
    *,
    task_id: str,
    plan_api: str,
    journal: dict[str, Any],
    auto_cancel: bool,
    proxy_pool: str,
) -> dict[str, Any]:
    pi_id = str(journal.get("pi_id") or "")
    client_secret = str(journal.get("client_secret") or "")
    due_minor = int(journal.get("amount_minor") or 0)
    currency = currency_code(journal.get("currency") or "PHP")
    if not pi_id or not client_secret:
        return result("manual_review", "JOURNAL_CORRUPT", "manual_review",
                      "升级恢复记录不完整，请人工核对。",
                      settlement="UNKNOWN")
    try:
        intent = call_with_session_refresh(
            client, task_id,
            lambda: client.get_payment_intent(pi_id, client_secret), step="pi",
        )
    except SessionLost:
        return session_lost_result("upgrade_poll")
    except ul.UpgradeError as exc:
        return result("manual_review", "NETWORK_ERROR", "upgrade_poll",
                      "暂时无法确认升级付款结果，系统将自动重试。",
                      settlement="UNKNOWN", retryable=True,
                      detail=http_status_detail(exc))
    status = str(intent.get("status") or "")
    if status == "succeeded":
        save_journal(task_id, {**journal, "stage": "paid"})
        return finish_paid(
            client,
            task_id=task_id,
            plan_api=plan_api,
            auto_cancel=auto_cancel,
            due_minor=due_minor,
            currency=currency,
            proxy_pool=proxy_pool,
        )
    if status == "requires_action":
        # 银行挑战仍未完成（用户中断/窗口过期）：把同一个原单重新交给验证页。
        return result(
            "manual_review",
            "CONFIRM_REQUIRES_ACTION",
            "verification_required",
            "升级付款仍需完成一次安全验证，请重新打开验证页面。",
            settlement="UNKNOWN",
            verification_context=verification_context(pi_id, client_secret),
        )
    if status in {"requires_payment_method", "canceled"}:
        detail: dict[str, Any] = {}
        try:
            detail = client.failure_detail()
        except Exception:  # noqa: BLE001
            detail = {}
        code = str(detail.get("code") or "")
        decline = str(detail.get("decline_code") or "")
        cleanup_ok = True
        try:
            client.cancel_pending(pi=pi_id)
        except ul.UpgradeError:
            cleanup_ok = False
        save_journal(task_id, {**journal, "stage": "declined"})
        if not cleanup_ok:
            return result("manual_review", "UPGRADE_SUBSCRIBE_UNCONFIRMED", "upgrade_poll",
                          "升级付款未完成且挂起单清理未确认，请人工核对。",
                          settlement="UNKNOWN")
        return result("failed", failure_code_for(code, decline), "upgrade_poll",
                      "银行卡未通过本次升级扣款，本次未扣款。",
                      settlement="NO_CHARGE",
                      detail={"code": code, "decline_code": decline,
                              "category": ul.classify_failure(code, decline)})
    if status == "processing":
        # 记一次轮询等待；下一次由 Worker 重试（retryable）。
        return result("manual_review", "POLL_UNKNOWN", "upgrade_poll",
                      "升级付款正在处理中，系统将自动重试确认结果。",
                      settlement="UNKNOWN", retryable=True)
    return result("manual_review", "POLL_UNKNOWN", "upgrade_poll",
                  "升级付款状态待确认，系统将自动重试。",
                  settlement="UNKNOWN", retryable=True)


# ---------------------------------------------------------------------------
# 阶段：扣款成功后的订阅切换与续费
# ---------------------------------------------------------------------------

def finish_paid(
    client: ul.UpgradeClient,
    *,
    task_id: str,
    plan_api: str,
    auto_cancel: bool,
    due_minor: int,
    currency: str = "PHP",
    proxy_pool: str,
) -> dict[str, Any]:
    decimals = currency_decimals(currency)
    # Leave room for the final cancellation round and result delivery inside
    # the Worker's 600s child-process limit.
    poll_budget = max(5.0, min(float(POLL_SECONDS), remaining_budget() - 90.0))
    deadline = time.time() + poll_budget
    final: dict[str, Any] = {}
    matched = False
    while time.time() < deadline:
        try:
            final = call_with_session_refresh(
                client, task_id, client.subscription, step="finish"
            )
        except SessionLost:
            # 扣款已提交，只是读不到切换结果：保留金额交人工，绝不报未扣款。
            return result("manual_review", "UPGRADE_SUBSCRIBE_UNCONFIRMED", "upgrade_poll",
                          "升级扣款已提交但登录凭证失效，订阅切换未确认，请人工核对。",
                          settlement="UNKNOWN",
                          amount=minor_to_amount(due_minor, decimals),
                          currency=currency,
                          detail={"proxy_pool": proxy_pool, "http_status": 401})
        except ul.UpgradeError as exc:
            diagnostic(f"subscription poll failed status={exc.status}")
            time.sleep(5)
            continue
        if ul.plan_matches(final.get("plan_type"), plan_api):
            matched = True
            break
        time.sleep(5)
    if not matched:
        return result("manual_review", "UPGRADE_SUBSCRIBE_UNCONFIRMED", "upgrade_poll",
                      "升级扣款已提交但订阅切换未确认，请保留任务编号人工核对。",
                      settlement="UNKNOWN",
                      amount=minor_to_amount(due_minor, decimals),
                      currency=currency,
                      detail={"plan_type": final.get("plan_type"),
                              "proxy_pool": proxy_pool})
    cancel_detail: dict[str, Any] = {"cancel_renew": "skipped"}
    if auto_cancel and final.get("will_renew") is not False:
        if remaining_budget() < 60.0:
            # The payment is already settled; report the pending cancellation
            # instead of risking a killed child before the result is written.
            cancel_detail = {"cancel_renew": "unconfirmed",
                             "cancel_reason": "time_budget"}
        else:
            try:
                cancellation = client.cancel_renewal(rounds=2, timeout_rounds=5)
                cancel_detail = {
                    "cancel_renew": "confirmed" if cancellation.get("confirmed") else "unconfirmed",
                    "cancel_attempts": cancellation.get("attempts"),
                }
            except ul.UpgradeError:
                cancel_detail = {"cancel_renew": "unconfirmed"}
    elif auto_cancel:
        cancel_detail = {"cancel_renew": "already_off"}
    detail = {"plan_type": final.get("plan_type"), "proxy_pool": proxy_pool, **cancel_detail}
    return result("completed", "OK_UPGRADE_COMPLETED", "completed",
                  "订阅升级已完成。",
                  settlement="PAID",
                  amount=minor_to_amount(due_minor, decimals),
                  currency=currency,
                  detail=detail)


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def parse_input() -> dict[str, Any] | None:
    raw = sys.stdin.read()
    try:
        task = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    return task if isinstance(task, dict) else None


def main() -> int:
    task = parse_input()
    if task is None:
        emit(result("failed", "SESSION_PARSE_FAILED", "session_parse",
                    "任务输入无法解析。", settlement="NO_CHARGE"))
        return 2
    task_id = str(task.get("task_id") or "")
    if not TASK_ID_PATTERN.fullmatch(task_id):
        emit(result("failed", "PROTOCOL_UNKNOWN", "manual_review",
                    "任务编号无效。", settlement="UNKNOWN"))
        return 2
    plan_type = str(task.get("plan_type") or "")
    plan_api = PLAN_API.get(plan_type)
    if plan_api is None:
        emit(result("failed", "UPGRADE_NOT_ELIGIBLE", "upgrade_preview",
                    "升级目标套餐无效。", settlement="NO_CHARGE"))
        return 2
    raw_session = task.get("session_json") or ""
    try:
        account = json.loads(raw_session)
    except (json.JSONDecodeError, TypeError):
        emit(result("failed", "SESSION_PARSE_FAILED", "session_parse",
                    "Session JSON 无法解析，请重新获取后提交。", settlement="NO_CHARGE"))
        return 2
    if not isinstance(account, dict):
        emit(result("failed", "SESSION_PARSE_FAILED", "session_parse",
                    "Session JSON 无法解析，请重新获取后提交。", settlement="NO_CHARGE"))
        return 2
    # 站点下发的可能是原始（已失效）Session；上一轮刷新换发的凭证断点优先。
    provided_account = dict(account)
    checkpoint = load_session_checkpoint(task_id)
    if checkpoint:
        account = checkpoint
        diagnostic("session checkpoint loaded (refreshed credentials)")
    try:
        journal = load_journal(task_id)
    except JournalCorrupt:
        emit(result("manual_review", "JOURNAL_CORRUPT", "worker_claimed",
                    "升级恢复记录无法核对，已停止提交，请保留任务编号人工核对。",
                    settlement="UNKNOWN"))
        return 0
    stage = str(journal.get("stage") or "")
    # Browser-verification continuation, bound-card resubmission and
    # post-payment settling never need the card again: the journal already
    # owns the payment-method id or the original PI/client_secret, and the
    # site cleared the card when the first attempt resolved.
    needs_card = stage not in {"awaiting_3ds", "paid", "bound", "submitting"}
    card: dict[str, Any] | None = None
    if needs_card:
        card_values = {key: task.get(key) for key in ("cardNumber", "expMonth", "expYear", "cvv")}
        _missing = any(value in (None, "") for value in card_values.values())
        # PF_ALLOW_NOCARD：价格优先模式本轮故意不带卡 —— 顺序是
        # 「preview 拿真实应付 → 按金额(+10U)开卡 → 回填重跑 → 再绑卡提交」。
        # 这里放行到 run_fresh，由 preview 之后的出口返回 NEED_CARD_FOR_AMOUNT。
        _pf = str(os.environ.get("DPR_PRICE_FIRST", "") or "").strip() == "1"
        if _missing and not _pf:
            emit(result("failed", "CARD_MISSING", "session_parse",
                        "未取得支付卡资料，请重新提交。", settlement="NO_CHARGE"))
            return 2
        try:
            card = {
                "number": re.sub(r"\D", "", str(card_values["cardNumber"])),
                "exp_month": f"{int(card_values['expMonth']):02d}",
                "exp_year": str(int(card_values["expYear"])),
                "cvc": str(card_values["cvv"]),
            }
        except (TypeError, ValueError):
            emit(result("failed", "CARD_INCOMPLETE", "session_parse",
                        "支付卡资料不完整。", settlement="NO_CHARGE"))
            return 2
    authorized_minor_raw = task.get("authorized_amount_minor")
    try:
        authorized_minor = int(authorized_minor_raw or 0)
    except (TypeError, ValueError):
        authorized_minor = 0
    bill_name = str(task.get("bill_name") or "").strip()
    auto_cancel = bool(task.get("auto_cancel_renew", True))
    proxy = str(os.environ.get("DPR_PREFETCH_PROXY") or "").strip()
    proxy_pool = str(os.environ.get("DPR_PREFETCH_POOL") or "").strip()
    # 读取出口：生产后续统一改 US；未配置时完全沿用扣款出口。
    read_proxy = str(os.environ.get("DPR_READ_PROXY") or "").strip() or proxy

    try:
        client = ul.UpgradeClient(account, proxy, read_proxy=read_proxy)
    except ul.UpgradeError as exc:
        diagnostic(f"upgrade client init failed: {exc}")
        emit(result("failed", "SESSION_MISSING_TOKEN", "session_parse",
                    "Session 缺少 sessionToken/accessToken，请粘贴完整登录 JSON。",
                    settlement="NO_CHARGE"))
        return 2

    try:
        if stage == "awaiting_3ds":
            output = continue_after_3ds(
                client,
                task_id=task_id,
                plan_api=plan_api,
                journal=journal,
                auto_cancel=auto_cancel,
                proxy_pool=proxy_pool,
            )
        elif stage == "paid":
            due_minor = int(journal.get("amount_minor") or authorized_minor or 0)
            output = finish_paid(
                client,
                task_id=task_id,
                plan_api=plan_api,
                auto_cancel=auto_cancel,
                due_minor=due_minor,
                currency=currency_code(journal.get("currency") or "PHP"),
                proxy_pool=proxy_pool,
            )
        elif stage in {"bound", "submitting"}:
            output = resume_submission(
                client,
                task_id=task_id,
                plan_api=plan_api,
                journal=journal,
                auto_cancel=auto_cancel,
                proxy_pool=proxy_pool,
                authorized_minor=authorized_minor,
            )
        else:
            if card is None:  # defensive: needs_card already rejected this path
                emit(result("failed", "CARD_MISSING", "session_parse",
                            "未取得支付卡资料，请重新提交。", settlement="NO_CHARGE"))
                return 2
            output = run_fresh(
                client,
                task_id=task_id,
                plan_type=plan_type,
                plan_api=plan_api,
                card=card,
                bill_name=bill_name,
                authorized_minor=authorized_minor,
                auto_cancel=auto_cancel,
                proxy_pool=proxy_pool,
            )
    except ul.UpgradeError as exc:
        diagnostic(f"unhandled upgrade error: {type(exc).__name__} status={exc.status}")
        # Known pre-submit failures are mapped beside their request. This
        # outer boundary can run after a fresh attempt has persisted submitting;
        # neither the initial `stage` nor HTTP 401 proves NO_CHARGE here.
        output = uncertain_upstream_failure(exc, step="worker_claimed")
    except Exception as exc:  # noqa: BLE001
        diagnostic(f"processor exception: {type(exc).__name__}")
        output = result("manual_review", "PROTOCOL_UNKNOWN", "worker_claimed",
                        "处理器内部异常，升级结果未确认，请人工核对。",
                        settlement="UNKNOWN")
    snapshot = _account_snapshot(client)
    if isinstance(output, dict) and snapshot and session_changed(provided_account, snapshot):
        # 只经 Worker 加密 spool/回环回传（同支付 lane 的 refreshed_session）。
        output["refreshed_session"] = json.dumps(snapshot, ensure_ascii=False)
    emit(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
