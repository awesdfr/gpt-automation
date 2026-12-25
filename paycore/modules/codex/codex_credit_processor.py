#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Production Codex Credits processor: pure protocol, no browser runtime.

stdin is one exchange-site Worker task; stdout is exactly one ProcessorResult
JSON object. Dependencies are kept silent so sessions, card data, proxy URLs,
checkout identifiers and provider bodies never reach logs.

Safety invariants:
* only a verified route from the isolated Codex queue (task billing region)
  is used;
* one Checkout Session, one Stripe confirm and one OpenAI approve at most;
* checkout, tax quote and authorized tax-exempt amounts must be identical;
  the billing address stays the verified US/DE tax-exempt profile while the
  checkout currency follows the account's live billing currency;
* submit/approve intent is fsynced before its request;
* an ambiguous submitted payment is recovered by query only.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

MODULE_DIR = os.environ.get("DPR_MODULE_DIR", "/opt/dpr/菲区充值")
if MODULE_DIR not in sys.path:
    sys.path.insert(0, MODULE_DIR)
os.environ.setdefault("DPR_FRONT", "")
try:
    import dpr_lib  # type: ignore
    import pure_pay  # type: ignore
    import proxy_prefetch  # type: ignore
except ModuleNotFoundError:
    dpr_lib = pure_pay = proxy_prefetch = None

TASK_ID_PATTERN = re.compile(r"^TASK-\d{8}-[A-F0-9]{12}$")
CHECKOUT_PATH = "/backend-api/payments/checkout"
CHECKOUT_URL = "https://chatgpt.com" + CHECKOUT_PATH
APPROVE_URL = "https://chatgpt.com/backend-api/payments/checkout/approve"
ALLOWED_PROXY_POOLS = {
    pool.strip().lower()
    for pool in (os.environ.get("DPR_PROXY_ALLOWED_POOLS") or "proxyhub,b2proxy").split(",")
    if pool.strip()
} or {"proxyhub", "b2proxy"}
JOURNAL_DIR = Path(os.environ.get(
    "DPR_PROCESSOR_JOURNAL_DIR", "/var/lib/dpr-worker/processor-journal"
))
POLL_SECONDS = max(5, min(180, int(os.environ.get("CODEX_PAYMENT_POLL_SECONDS", "75"))))
SUBMIT_PHASES = {
    "submit_intent", "confirm_submitted", "approval_intent",
    "approval_submitted", "polling", "submitted",  # last = old browser journal
}
BILLING_TAX_FREE = {
    "name": "customer", "line1": "1 Test Ave", "city": "Wilmington",
    "state": "DE", "postal_code": "19801", "country": "US",
}
# Codex 额度按账号实时结算币种计价（2026-10-02）：账单地址固定美国免税区
# （BILLING_TAX_FREE），币种跟随账号 billing_currency。币种→单价（最小货币
# 单位/credit）与站点 app/models.py 同源；未校准币种在解析阶段即 fail-closed，
# 不发出任何支付请求。
CODEX_CREDIT_UNIT_PRICES_MINOR: dict[str, int] = {"PHP": 226}
# ISO 4217 小数位：与订阅升级结算是同一套表。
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
    """Return an ISO-4217-shaped code, or '' when the value is unusable."""
    code = str(value or "").strip().upper()
    return code if re.fullmatch(r"[A-Z]{3}", code) else ""


def pool_provider(pool: Any) -> str:
    """Base provider of a pool id, stripping the -eg/-cl region suffix."""
    value = str(pool or "").strip().lower()
    for suffix in ("-eg", "-cl"):
        if value.endswith(suffix):
            return value[: -len(suffix)]
    return value

# approve 必须与 checkout 下发的收单实体一致：实体不符会被服务端直接 500，
# 因此这里只作为缺省兜底，实际取值以建单响应为准。
DEFAULT_PROCESSOR_ENTITY = "openai_llc"
# Stripe Radar 挑战（hcaptcha）固定 sitekey，与 oaics 链同款。
RADAR_SITEKEY = "24ed0064-62cf-4d42-9960-5dd1a41d4e29"
RADAR_PAGE_URL = "https://chatgpt.com/"
# 软拒付：Stripe 预拦截（未到发卡行）→ 第二轮带 radar token 重试一次。
SOFT_DECLINES = frozenset({"generic_decline", "card_declined"})
# Worker 对处理器子进程有 600s 硬超时（worker.py::_run_processor）；radar 第二轮必须留在预算内，
# 否则子进程被杀会诚实地落到 WORKER_PROCESSOR_TIMEOUT（manual_review/UNKNOWN）而非干净终态。
PROCESSOR_BUDGET_SECONDS = max(120, int(os.environ.get("CODEX_PROCESSOR_BUDGET_SECONDS") or 600))
RADAR_ROUND_RESERVE_SECONDS = max(60, int(os.environ.get("CODEX_RADAR_RESERVE_SECONDS") or 150))
_STARTED_AT = time.monotonic()


def elapsed_seconds() -> float:
    return time.monotonic() - _STARTED_AT


class SafeStop(RuntimeError):
    def __init__(self, value: dict[str, Any]):
        super().__init__(str(value.get("error_code") or "CODEX_PROCESSOR_STOP"))
        self.result = value


class PrechargeRouteError(RuntimeError):
    """A route failed before a Checkout Session request was attempted."""


def diagnostic(message: str) -> None:
    print(str(message)[:240], file=sys.stderr, flush=True)


def _radar_retry_enabled() -> bool:
    value = str(os.environ.get("CODEX_RADAR_RETRY") or "1").strip().lower()
    return value not in {"0", "false", "no", "off"}


def radar_timeout_seconds() -> int:
    return max(30, int(os.environ.get("CODEX_RADAR_TIMEOUT_SECONDS") or 180))


def _captcha_key() -> str:
    path = str(os.environ.get("CODEX_CAPTCHA_CONFIG")
               or os.path.join(MODULE_DIR, "..", "config", "config.json"))
    try:
        with open(path, encoding="utf-8") as handle:
            config = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return ""
    if not isinstance(config, dict):
        return ""
    return str((config.get("captcha") or {}).get("api_key") or "").strip()


def solve_radar_token(timeout: int | None = None) -> str:
    """2cap 解 Stripe Radar 的 hcaptcha（generic_decline 第二轮用）。

    与 oaics 链同款 sitekey；解不出就返回空串，不算失败。
    """
    key = _captcha_key()
    if not key:
        diagnostic("codex radar skipped=no_captcha_key")
        return ""
    limit = max(30, int(timeout or os.environ.get("CODEX_RADAR_TIMEOUT_SECONDS") or 180))
    params = {
        "key": key, "method": "hcaptcha", "sitekey": RADAR_SITEKEY,
        "pageurl": RADAR_PAGE_URL, "json": "1",
    }
    try:
        with urllib.request.urlopen(
            _CONSOLE_CAPTCHA_BASE + "/in.php?" + urllib.parse.urlencode(params), timeout=40
        ) as response:
            submitted = json.loads(response.read())
    except Exception as exc:
        diagnostic("codex radar submit_error=%s" % type(exc).__name__)
        return ""
    if not isinstance(submitted, dict) or submitted.get("status") != 1:
        diagnostic("codex radar submit_rejected")
        return ""
    captcha_id = str(submitted.get("request") or "")
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        time.sleep(3)
        try:
            with urllib.request.urlopen(
                _CONSOLE_CAPTCHA_BASE + "/res.php?key={}&action=get&id={}&json=1".format(
                    urllib.parse.quote(key, safe=""), urllib.parse.quote(captcha_id, safe="")),
                timeout=30,
            ) as response:
                result = json.loads(response.read())
        except Exception as exc:
            diagnostic("codex radar poll_error=%s" % type(exc).__name__)
            return ""
        if not isinstance(result, dict):
            continue
        if result.get("status") == 1:
            token = str(result.get("request") or "")
            diagnostic("codex radar solved len=%d" % len(token))
            return token
        if "NOT_READY" not in str(result.get("request") or ""):
            diagnostic("codex radar rejected")
            return ""
    diagnostic("codex radar timeout")
    return ""


def quiet_call(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Discard dependency stdout so the Worker protocol stays one JSON line."""
    with contextlib.redirect_stdout(io.StringIO()):
        return function(*args, **kwargs)


def result(status: str, code: str, step: str, message: str, *, settlement: str,
           retryable: bool = False, payment_amount: str | None = None,
           proxy_pool: str = "", currency: str = "PHP",
           facts: dict[str, Any] | None = None) -> dict[str, Any]:
    value: dict[str, Any] = {
        "status": status, "error_code": code, "outcome_step": step,
        "settlement": settlement, "failure_reason": message,
        "retryable": retryable,
    }
    if payment_amount is not None:
        value.update(payment_amount=payment_amount,
                     payment_currency=currency_code(currency) or "PHP")
    if pool_provider(proxy_pool) in ALLOWED_PROXY_POOLS:
        detail: dict[str, Any] = {
            "payment_transport": "pure_protocol", "proxy_pool": proxy_pool,
        }
        for key, item in (facts or {}).items():
            if isinstance(item, (str, int, float, bool)) and len(str(item)) <= 64:
                detail[str(key)] = item
        value["outcome_detail"] = detail
    return value


def minor_to_major(amount: int, currency: str = "PHP") -> str:
    decimals = currency_decimals(currency)
    scale = 10 ** decimals
    if decimals == 0:
        return str(int(amount))
    return f"{amount // scale}.{amount % scale:0{decimals}d}"


def journal_path(task_id: str) -> Path:
    if not TASK_ID_PATTERN.fullmatch(task_id):
        raise ValueError("invalid task id")
    return JOURNAL_DIR / f"{task_id}.json"


def load_journal(task_id: str) -> dict[str, Any]:
    path = journal_path(task_id)
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SafeStop(result(
            "manual_review", "JOURNAL_CORRUPT", "worker_claimed",
            "支付恢复记录异常，请人工核对后再处理", settlement="UNKNOWN",
        )) from exc
    if not isinstance(value, dict) or value.get("task_id") != task_id:
        raise SafeStop(result(
            "manual_review", "JOURNAL_CORRUPT", "worker_claimed",
            "支付恢复记录异常，请人工核对后再处理", settlement="UNKNOWN",
        ))
    return value


def save_journal(task_id: str, **changes: Any) -> dict[str, Any]:
    """Atomically persist only payment references/state, never card or Session."""
    JOURNAL_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        JOURNAL_DIR.chmod(0o700)
    except OSError:
        pass
    value = load_journal(task_id)
    value.update(changes)
    value.update(task_id=task_id, version=2, updated_at=int(time.time()))
    path = journal_path(task_id)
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
        try:
            path.chmod(0o600)
        except OSError:
            pass
    finally:
        temporary.unlink(missing_ok=True)
    return value


def finalize(task_id: str, value: dict[str, Any]) -> dict[str, Any]:
    save_journal(task_id, phase="final_result", final_result=value)
    return value


def parse_task(raw: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        task = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise SafeStop(result(
            "failed", "SESSION_PARSE_FAILED", "session_parse",
            "任务资料无法解析，本次未开始支付", settlement="NO_CHARGE",
        )) from exc
    if not isinstance(task, dict) or task.get("plan_type") != "codex_credit":
        raise SafeStop(result(
            "failed", "CODEX_CHECKOUT_UNSUPPORTED", "session_parse",
            "任务类型无效，本次未开始支付", settlement="NO_CHARGE",
        ))
    task_id = str(task.get("task_id") or "")
    if not TASK_ID_PATTERN.fullmatch(task_id):
        raise SafeStop(result(
            "failed", "CODEX_CHECKOUT_UNSUPPORTED", "session_parse",
            "任务编号无效，本次未开始支付", settlement="NO_CHARGE",
        ))
    try:
        session = json.loads(str(task.get("session_json") or ""))
    except json.JSONDecodeError as exc:
        raise SafeStop(result(
            "failed", "SESSION_PARSE_FAILED", "session_parse",
            "Session JSON 无法解析，本次未开始支付", settlement="NO_CHARGE",
        )) from exc
    if not isinstance(session, dict):
        raise SafeStop(result(
            "failed", "SESSION_PARSE_FAILED", "session_parse",
            "Session JSON 无法解析，本次未开始支付", settlement="NO_CHARGE",
        ))
    if any(not isinstance(session.get(key), str) or not session[key]
           for key in ("accessToken", "sessionToken")):
        raise SafeStop(result(
            "failed", "SESSION_MISSING_TOKEN", "session_parse",
            "Session 缺少登录凭证，本次未开始支付", settlement="NO_CHARGE",
        ))
    account = session.get("account") if isinstance(session.get("account"), dict) else {}
    user = session.get("user") if isinstance(session.get("user"), dict) else {}
    if not account.get("id") or not user.get("email"):
        raise SafeStop(result(
            "failed", "SESSION_PARSE_FAILED", "session_parse",
            "Session 缺少账号信息，本次未开始支付", settlement="NO_CHARGE",
        ))
    quantity, authorized = task.get("credit_quantity"), task.get("authorized_amount_minor")
    if (isinstance(quantity, bool) or not isinstance(quantity, int)
            or not 250 <= quantity <= 250_000 or quantity % 250
            or isinstance(authorized, bool) or not isinstance(authorized, int)):
        raise SafeStop(result(
            "failed", "CODEX_AMOUNT_MISMATCH", "tax",
            "额度数量或授权金额无效，本次未开始支付", settlement="NO_CHARGE",
        ))
    # 币种跟随账号（CLI/站点已写入 authorized_currency）；缺省 PHP 兼容回滚期的旧任务。
    currency = currency_code(task.get("authorized_currency") or "PHP")
    region = str(task.get("billing_country") or "").strip().lower()
    if region and not re.fullmatch(r"[a-z]{2}", region):
        region = ""
    unit_price = CODEX_CREDIT_UNIT_PRICES_MINOR.get(currency)
    if not currency or unit_price is None:
        raise SafeStop(result(
            "failed", "CODEX_CURRENCY_UNSUPPORTED", "session_parse",
            "该账号结算币种暂未校准额度单价，本次未开始支付", settlement="NO_CHARGE",
        ))
    if authorized != quantity * unit_price:
        raise SafeStop(result(
            "failed", "CODEX_AMOUNT_MISMATCH", "tax",
            "额度数量或授权金额无效，本次未开始支付", settlement="NO_CHARGE",
        ))
    task["authorized_currency"] = currency
    task["billing_country"] = region
    number, cvv = str(task.get("cardNumber") or ""), str(task.get("cvv") or "")
    month, year = task.get("expMonth"), task.get("expYear")
    if (not re.fullmatch(r"\d{12,19}", number) or not re.fullmatch(r"\d{3,4}", cvv)
            or isinstance(month, bool) or not isinstance(month, int)
            or isinstance(year, bool) or not isinstance(year, int)
            or not 1 <= month <= 12 or not datetime.now(timezone.utc).year <= year <= 9999):
        raise SafeStop(result(
            "failed", "CARD_INCOMPLETE", "session_parse",
            "支付卡资料不完整，本次未开始支付", settlement="NO_CHARGE",
        ))
    return task, session


def build_request(url: str, headers: dict[str, str]) -> urllib.request.Request:
    safe_headers = {key: value for key, value in headers.items()
                    if key.lower() not in {"content-length", "host", "connection", "accept-encoding"}}
    return urllib.request.Request(url, headers=safe_headers, method="GET")


def open_json(request: urllib.request.Request, proxy: str, timeout: int = 45) -> dict[str, Any]:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            value = json.loads(response.read(1_000_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code in {401, 403}:
            raise SafeStop(result(
                "failed", "SESSION_TOKEN_INVALID", "session_refresh",
                "登录凭证无效或已过期，本次未开始支付", settlement="NO_CHARGE",
            )) from exc
        raise
    if not isinstance(value, dict):
        raise ValueError("invalid provider response")
    return value


def acquire_route(failed_pool: str = "", region: str = "") -> tuple[str, str]:
    if proxy_prefetch is None:
        return "", ""
    if failed_pool:
        value = quiet_call(proxy_prefetch.failover_proxy, failed_pool)
    elif region:
        # 任务带地区快照时向池请求对应出口（与升级链同构）。
        value = quiet_call(proxy_prefetch.take_ready, region=region)
    else:
        value = quiet_call(proxy_prefetch.take_ready)
    proxy, pool = value
    pool = str(pool or "").strip().lower()
    if pool_provider(pool) not in ALLOWED_PROXY_POOLS:
        return "", ""
    return str(proxy or ""), pool


def report_route_failure(pool: str, proxy: str, reason: str) -> None:
    if proxy_prefetch is None or pool_provider(pool) not in ALLOWED_PROXY_POOLS or not proxy:
        return
    try:
        quiet_call(proxy_prefetch.report_proxy_failure, pool, proxy, reason)
    except Exception:
        diagnostic("codex proxy health report unavailable")


def prepare_account_environment(session: dict[str, Any], proxy: str) -> tuple[dict[str, str], str]:
    if pure_pay is None or dpr_lib is None:
        raise PrechargeRouteError("runtime_missing")
    try:
        quiet_call(pure_pay.bind_proxy, proxy)
        dpr_lib.FRONT = proxy
        headers, cookie = quiet_call(pure_pay.build_account_env, session)
        headers = quiet_call(pure_pay._rotate_sentinel, headers, cookie)
    except Exception as exc:
        raise PrechargeRouteError(type(exc).__name__.lower()) from exc
    if not isinstance(headers, dict) or not headers.get("openai-sentinel-token"):
        diagnostics: dict[str, Any] = {}
        try:
            diagnostics = quiet_call(pure_pay.last_sentinel_diagnostics)
        except Exception:
            pass
        if diagnostics.get("http_status") == 401:
            raise SafeStop(result(
                "failed", "SESSION_TOKEN_INVALID", "session_refresh",
                "登录凭证无效或已过期，本次未开始支付", settlement="NO_CHARGE",
            ))
        raise PrechargeRouteError(str(diagnostics.get("outcome") or "sentinel_unavailable"))
    headers = {str(key): str(value) for key, value in headers.items()}
    headers.update({
        "Cookie": str(cookie), "X-OpenAI-Target-Path": CHECKOUT_PATH,
        "X-OpenAI-Target-Route": CHECKOUT_PATH,
    })
    return headers, str(cookie)


def prepare_route_with_failover(
    session: dict[str, Any], region: str = "",
) -> tuple[str, str, dict[str, str], str]:
    proxy, pool = acquire_route(region=region)
    if not proxy:
        raise SafeStop(result(
            "failed", "SENTINEL_UNAVAILABLE", "sentinel",
            "支付服务暂时不可用，本次未付款", settlement="NO_CHARGE", retryable=True,
        ))
    try:
        headers, cookie = prepare_account_environment(session, proxy)
        return proxy, pool, headers, cookie
    except PrechargeRouteError as first_error:
        report_route_failure(pool, proxy, str(first_error))
        alternate_proxy, alternate_pool = acquire_route(pool, region=region)
        if not alternate_proxy:
            raise SafeStop(result(
                "failed", "SENTINEL_UNAVAILABLE", "sentinel",
                "支付服务暂时不可用，本次未付款", settlement="NO_CHARGE",
                retryable=True, proxy_pool=pool,
            )) from first_error
        try:
            headers, cookie = prepare_account_environment(session, alternate_proxy)
            return alternate_proxy, alternate_pool, headers, cookie
        except PrechargeRouteError as second_error:
            report_route_failure(alternate_pool, alternate_proxy, str(second_error))
            raise SafeStop(result(
                "failed", "SENTINEL_UNAVAILABLE", "sentinel",
                "支付服务暂时不可用，本次未付款", settlement="NO_CHARGE",
                retryable=True, proxy_pool=alternate_pool,
            )) from second_error


def create_checkout(task: dict[str, Any], session: dict[str, Any],
                    headers: dict[str, str], cookie: str) -> tuple[str, str, str]:
    if pure_pay is None:
        raise SafeStop(result(
            "failed", "SENTINEL_UNAVAILABLE", "sentinel",
            "支付环境未就绪，本次未扣款", settlement="NO_CHARGE", retryable=True,
        ))
    body = {
        "checkout_ui_mode": "custom", "entry_point": "credit_purchase_modal",
        "credit_purchase_data": {
            "quantity": task["credit_quantity"], "unit": "credit",
            "account_id": session["account"]["id"],
        },
        # 账单地址固定美国免税区；币种跟随账号实时结算币种。
        "billing_details": {
            "country": BILLING_TAX_FREE["country"],
            "currency": currency_code(task.get("authorized_currency")) or "PHP",
        },
        "cancel_url": "https://chatgpt.com/settings/usage",
    }
    save_journal(task["task_id"], phase="checkout_create", outcome_step="checkout_create")
    try:
        status, text = quiet_call(
            pure_pay.pure_post, CHECKOUT_URL, headers,
            json.dumps(body, separators=(",", ":")).encode("utf-8"), cookie, timeout=30,
        )
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        raise SafeStop(finalize(task["task_id"], result(
            "failed", "CODEX_CHECKOUT_INTERRUPTED", "checkout_create",
            "额度支付单响应中断，本次未提交卡支付，请重新提交", settlement="NO_CHARGE",
        ))) from exc
    status = int(status)
    if status in {401, 403}:
        raise SafeStop(finalize(task["task_id"], result(
            "failed", "SESSION_TOKEN_INVALID", "session_refresh",
            "登录凭证无效或已过期，本次未开始支付", settlement="NO_CHARGE",
        )))
    if status != 200:
        code = "CODEX_CHECKOUT_UNSUPPORTED" if status in {400, 409, 422} else "CODEX_CHECKOUT_INTERRUPTED"
        message = ("当前账号未能创建 Codex 额度支付单，本次未扣款"
                   if code == "CODEX_CHECKOUT_UNSUPPORTED"
                   else "额度支付单暂时无法创建，本次未扣款，请稍后重新提交")
        raise SafeStop(finalize(task["task_id"], result(
            "failed", code, "checkout_create", message, settlement="NO_CHARGE",
            retryable=code == "CODEX_CHECKOUT_INTERRUPTED",
        )))
    try:
        response = json.loads(str(text))
    except json.JSONDecodeError as exc:
        raise SafeStop(finalize(task["task_id"], result(
            "failed", "CODEX_CHECKOUT_INTERRUPTED", "checkout_create",
            "额度支付单响应异常，本次未提交卡支付，请重新提交", settlement="NO_CHARGE",
        ))) from exc
    if not isinstance(response, dict):
        raise SafeStop(finalize(task["task_id"], result(
            "failed", "CODEX_CHECKOUT_INTERRUPTED", "checkout_create",
            "额度支付单响应异常，本次未提交卡支付，请重新提交", settlement="NO_CHARGE",
        )))
    checkout = response.get("checkout") if isinstance(response, dict) else {}
    checkout = checkout if isinstance(checkout, dict) else {}
    checkout_id = str(response.get("checkout_session_id") or checkout.get("checkout_session_id") or "")
    publishable_key = str(response.get("publishable_key") or checkout.get("publishable_key") or "")
    if not checkout_id.startswith("cs_live_") or not publishable_key.startswith("pk_live_"):
        raise SafeStop(finalize(task["task_id"], result(
            "failed", "CODEX_CHECKOUT_UNSUPPORTED", "checkout_create",
            "当前账号未能创建 Codex 额度支付单，本次未扣款", settlement="NO_CHARGE",
        )))
    processor_entity = str(
        response.get("processor_entity")
        or response.get("processorEntity")
        or checkout.get("processor_entity")
        or DEFAULT_PROCESSOR_ENTITY
    ).strip() or DEFAULT_PROCESSOR_ENTITY
    save_journal(
        task["task_id"], phase="checkout_created", outcome_step="checkout_create",
        checkout_session_id=checkout_id, publishable_key=publishable_key,
        processor_entity=processor_entity,
    )
    return checkout_id, publishable_key, processor_entity


def fetch_amount(checkout_id: str, headers: dict[str, str], proxy: str) -> int:
    """Live amount (minor units, account billing currency) from checkout state.

    2026-09-10 fix: the credit_payment_state payload has no currency field, so
    any currency lookup returned "" and every task was misjudged as an amount
    mismatch. The checkout is priced in the task currency by construction
    (billing_details.currency at creation), so amount_total is the
    authoritative minor amount in that currency and only exact equality with
    the authorized amount is enforced by the caller.
    """
    url = ("https://chatgpt.com/backend-api/payments/checkout/openai_llc/"
           + urllib.parse.quote(checkout_id, safe="") + "?payment_state_source=live")
    payload = open_json(build_request(url, headers), proxy)
    state = payload.get("credit_payment_state")
    if not isinstance(state, dict):
        raise ValueError("missing credit payment state")
    amount = state.get("amount_total")
    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        raise ValueError("invalid amount")
    return amount


def inspect_payment_state(payload: Any) -> tuple[str, str]:
    if not isinstance(payload, dict):
        return "", ""
    intent = payload.get("payment_intent")
    intent = intent if isinstance(intent, dict) else {}
    submission = payload.get("submission_attempt")
    submission = submission if isinstance(submission, dict) else {}
    intent_state = str(intent.get("status") or "").strip().lower()
    submission_state = str(submission.get("state") or "").strip().lower()
    # Only PaymentIntent.succeeded is authoritative proof of payment. A
    # submission_attempt can say succeeded before the final intent is known.
    state = intent_state or (
        "submission_succeeded" if submission_state == "succeeded" else submission_state
    )
    error = intent.get("last_payment_error")
    if not isinstance(error, dict):
        error = submission.get("last_payment_error")
    error = error if isinstance(error, dict) else {}
    decline = str(error.get("decline_code") or error.get("code") or "").strip().lower()
    return state, decline


def final_from_payment_state(state: str, decline: str, amount: int,
                             *, proxy_pool: str = "", currency: str = "PHP",
                             facts: dict[str, Any] | None = None) -> dict[str, Any] | None:
    amount_major = minor_to_major(amount, currency)
    facts = dict(facts or {})
    if decline:
        facts.setdefault("decline", decline)
    if state == "succeeded":
        return result(
            "completed", "OK_PAID", "completed", "Codex 额度支付已完成",
            settlement="PAID", payment_amount=amount_major, proxy_pool=proxy_pool,
            currency=currency, facts=facts,
        )
    if state == "requires_action":
        return result(
            "manual_review", "CONFIRM_REQUIRES_ACTION", "confirm",
            "支付需要 3DS 验证，请勿重复提交，并保留任务编号",
            settlement="UNKNOWN", payment_amount=amount_major, proxy_pool=proxy_pool,
            currency=currency, facts=facts,
        )
    if state == "requires_payment_method":
        code = "CODEX_PAYMENT_DECLINED"
        if decline == "card_velocity_exceeded":
            code = "CARD_VELOCITY_EXCEEDED"
        elif decline in SOFT_DECLINES:
            code = "CARD_GENERIC_DECLINE"
        return result(
            "failed", code, "poll", "银行或支付通道拒绝了本次 Codex 额度支付",
            settlement="NO_CHARGE", payment_amount=amount_major, proxy_pool=proxy_pool,
            currency=currency, facts=facts,
        )
    return None


def unknown_payment_result(amount: int | None, *, proxy_pool: str = "",
                           currency: str = "PHP") -> dict[str, Any]:
    return result(
        "manual_review", "CODEX_PAYMENT_UNKNOWN", "confirm",
        "支付结果尚未确认，请勿重复提交，并保留任务编号", settlement="UNKNOWN",
        payment_amount=minor_to_major(amount, currency) if isinstance(amount, int) else None,
        proxy_pool=proxy_pool, currency=currency,
    )


def query_payment_page(checkout_id: str, publishable_key: str, proxy: str) -> tuple[str, str]:
    if dpr_lib is None:
        return "", ""
    payload = quiet_call(
        dpr_lib.stripe_form,
        f"{dpr_lib.STRIPE}/payment_pages/{checkout_id}?key={urllib.parse.quote(publishable_key, safe='')}",
        {}, "GET", proxy=proxy,
    )
    return inspect_payment_state(payload)


def fetch_tax_due(checkout_id: str, publishable_key: str,
                  stripe_session_id: str, proxy: str) -> int:
    """Apply the verified US/DE tax-exempt quote before card submission."""
    if dpr_lib is None:
        raise ValueError("runtime missing")
    body = {
        "eid": "NA", "key": publishable_key,
        "tax_region[country]": BILLING_TAX_FREE["country"],
        "tax_region[state]": BILLING_TAX_FREE["state"],
        "tax_region[postal_code]": BILLING_TAX_FREE["postal_code"],
        "tax_region[line1]": BILLING_TAX_FREE["line1"],
        "tax_region[city]": BILLING_TAX_FREE["city"],
        "elements_session_client[client_betas][0]": "custom_checkout_server_updates_1",
        "elements_session_client[client_betas][1]": "custom_checkout_manual_approval_1",
        "elements_session_client[elements_init_source]": "custom_checkout",
        "elements_session_client[referrer_host]": "chatgpt.com",
        "elements_session_client[session_id]": "elements_session_placeholder",
        "elements_session_client[stripe_js_id]": stripe_session_id,
        "elements_session_client[locale]": "ms",
    }
    payload = quiet_call(
        dpr_lib.stripe_form,
        f"{dpr_lib.STRIPE}/payment_pages/{checkout_id}", body, "POST", proxy=proxy,
    )
    if not isinstance(payload, dict) or payload.get("_http_error"):
        raise ValueError("tax request failed")
    summary = payload.get("total_summary")
    summary = summary if isinstance(summary, dict) else {}
    due = summary.get("due")
    if due is None:
        due = payload.get("amount_total")
    if isinstance(due, bool) or not isinstance(due, int) or due <= 0:
        raise ValueError("tax amount missing")
    return due


def poll_payment_state(checkout_id: str, publishable_key: str, proxy: str,
                       *, seconds: int = POLL_SECONDS) -> tuple[str, str]:
    """Query immediately, then use short bounded backoff; never submit again."""
    deadline = time.monotonic() + max(0, seconds)
    delays = (0.0, 0.75, 1.25, 2.0, 3.0, 4.0, 5.0)
    attempt, last = 0, ("", "")
    while True:
        delay = delays[min(attempt, len(delays) - 1)]
        if delay:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return last
            time.sleep(min(delay, remaining))
        try:
            last = query_payment_page(checkout_id, publishable_key, proxy)
        except Exception:
            last = ("", "")
        if last[0] in {"succeeded", "requires_payment_method", "requires_action"}:
            return last
        if time.monotonic() >= deadline:
            return last
        attempt += 1


def protocol_pay(task: dict[str, Any], session: dict[str, Any], checkout_id: str,
                 publishable_key: str, headers: dict[str, str], cookie: str,
                 proxy: str, pool: str, live_amount: int,
                 *, processor_entity: str = DEFAULT_PROCESSOR_ENTITY,
                 radar_token: str = "", attempt_round: int = 1) -> dict[str, Any]:
    if dpr_lib is None or pure_pay is None:
        raise SafeStop(result(
            "failed", "SENTINEL_UNAVAILABLE", "sentinel",
            "支付服务暂未就绪，本次未付款", settlement="NO_CHARGE", retryable=True,
        ))
    currency = currency_code(task.get("authorized_currency")) or "PHP"
    stripe_session_id = uuid.uuid4().hex
    init = quiet_call(
        dpr_lib.init_payment_page, checkout_id, publishable_key,
        stripe_session_id, proxy=proxy,
    )
    raw_init = init.get("raw") if isinstance(init, dict) else {}
    raw_init = raw_init if isinstance(raw_init, dict) else {}
    if (not isinstance(init, dict) or raw_init.get("_http_error")
            or not init.get("config_id") or not init.get("init_checksum")):
        raise SafeStop(result(
            "failed", "SENTINEL_UNAVAILABLE", "tokenize",
            "支付通道初始化失败，本次未提交卡支付，请稍后重试",
            settlement="NO_CHARGE", retryable=True, proxy_pool=pool,
        ))
    try:
        due = fetch_tax_due(checkout_id, publishable_key, stripe_session_id, proxy)
    except Exception as exc:
        raise SafeStop(result(
            "failed", "CODEX_AMOUNT_MISMATCH", "tax",
            "实时付款金额无法确认，本次未提交支付",
            settlement="NO_CHARGE", retryable=True, proxy_pool=pool,
        )) from exc
    authorized = int(task["authorized_amount_minor"])
    if due != authorized or live_amount != authorized:
        return finalize(task["task_id"], result(
            "failed", "CODEX_AMOUNT_MISMATCH", "tax",
            "实时付款金额与应付金额不一致，已在付款前停止",
            settlement="NO_CHARGE", proxy_pool=pool,
        ))
    save_journal(
        task["task_id"], phase="protocol_ready", outcome_step="tokenize",
        amount_total=due, stripe_session_id=stripe_session_id,
    )
    card = {
        "number": str(task["cardNumber"]), "exp_month": int(task["expMonth"]),
        "exp_year": int(task["expYear"]), "cvc": str(task["cvv"]),
    }
    confirmation = dpr_lib.build_confirm(
        checkout_id, publishable_key, card, str(session["user"]["email"]),
        stripe_session_id, str(init["config_id"]), str(init["init_checksum"]),
        due, radar_token, billing=BILLING_TAX_FREE,
        bill_name=str(task.get("bill_name") or "").strip() or "customer",
    )
    if radar_token:
        # Radar 挑战轮：保留 passive captcha（hcaptcha token），不再剥离。
        confirmation["passive_captcha_token"] = radar_token
        confirmation["passive_captcha_ekey"] = ""
    else:
        confirmation.pop("passive_captcha_token", None)
        confirmation.pop("passive_captcha_ekey", None)

    save_journal(task["task_id"], phase="submit_intent", outcome_step="confirm", amount_total=due)
    try:
        response = quiet_call(
            dpr_lib.do_confirm, checkout_id, publishable_key, confirmation, proxy=proxy,
        )
    finally:
        confirmation.clear()
        card.clear()
    save_journal(task["task_id"], phase="confirm_submitted", outcome_step="confirm")
    state, decline = inspect_payment_state(response)
    terminal = final_from_payment_state(
        state, decline, due, proxy_pool=pool, currency=currency,
        facts={"round": attempt_round, "radar": bool(radar_token)},
    )
    if terminal is not None:
        return finalize(task["task_id"], terminal)

    approval_result = ""
    approval_status = 0
    if state == "requires_approval":
        save_journal(task["task_id"], phase="approval_intent", outcome_step="approve")
        approval_body = json.dumps(
            {"checkout_session_id": checkout_id, "processor_entity": processor_entity},
            separators=(",", ":"),
        ).encode("utf-8")
        try:
            approval_status, approval_text = quiet_call(
                pure_pay.pure_post, APPROVE_URL, headers, approval_body, cookie, timeout=30,
            )
            try:
                approval_payload = json.loads(str(approval_text))
            except json.JSONDecodeError:
                approval_payload = {}
            approval_result = str(
                approval_payload.get("result") if isinstance(approval_payload, dict) else ""
            ).strip().lower()
            save_journal(
                task["task_id"], phase="approval_submitted", outcome_step="approve",
                approval_http_status=int(approval_status),
                approval_result=approval_result or "missing",
                processor_entity=processor_entity,
            )
            diagnostic(
                "codex approve status=%s result=%s entity=%s round=%s radar=%s"
                % (int(approval_status), approval_result or "missing", processor_entity,
                   attempt_round, bool(radar_token))
            )
        except (OSError, urllib.error.URLError, TimeoutError):
            pass  # The request may have arrived; query only below.

    if approval_result in {"blocked", "rejected", "denied"}:
        # 收单侧的账号级拒绝（不是卡问题，也不是发卡行）：不重试、需人工换账号。
        return finalize(task["task_id"], result(
            "failed", "CODEX_APPROVAL_BLOCKED", "approve",
            "账号当前不具备 Codex 额度购买资格，本次未扣款，请更换账号后重试",
            settlement="NO_CHARGE", payment_amount=minor_to_major(due, currency), proxy_pool=pool,
            currency=currency,
            facts={
                "round": attempt_round, "radar": bool(radar_token),
                "approve_result": approval_result, "approve_http_status": int(approval_status),
            },
        ))
    save_journal(task["task_id"], phase="polling", outcome_step="poll")
    state, decline = poll_payment_state(checkout_id, publishable_key, proxy)
    terminal = final_from_payment_state(
        state, decline, due, proxy_pool=pool, currency=currency,
        facts={"round": attempt_round, "radar": bool(radar_token)},
    )
    if terminal is not None:
        return finalize(task["task_id"], terminal)
    return finalize(task["task_id"], unknown_payment_result(
        due, proxy_pool=pool, currency=currency,
    ))


def recover_after_submit(task: dict[str, Any], journal: dict[str, Any]) -> dict[str, Any]:
    """Recovery is query-only: checkout, confirm and approve are never repeated."""
    raw_amount = journal.get("amount_total")
    amount = raw_amount if isinstance(raw_amount, int) and not isinstance(raw_amount, bool) else None
    currency = currency_code(
        journal.get("currency") or task.get("authorized_currency")
    ) or "PHP"
    region = str(task.get("billing_country") or "")
    checkout_id = str(journal.get("checkout_session_id") or "")
    publishable_key = str(journal.get("publishable_key") or "")
    pool = ""
    if checkout_id and publishable_key:
        proxy, pool = acquire_route(region=region)
        if proxy:
            state, decline = poll_payment_state(
                checkout_id, publishable_key, proxy, seconds=min(POLL_SECONDS, 30),
            )
            if amount is not None:
                terminal = final_from_payment_state(
                    state, decline, amount, proxy_pool=pool, currency=currency,
                )
                if terminal is not None:
                    return finalize(task["task_id"], terminal)
    return finalize(task["task_id"], unknown_payment_result(
        amount, proxy_pool=pool, currency=currency,
    ))


def run(raw: str) -> dict[str, Any]:
    task, session = parse_task(raw)
    task_id = task["task_id"]
    if task.get("billing_country"):
        # 出口区域随任务快照：让所有 take_ready/failover 走同一地区。
        os.environ["DPR_BILLING_REGION"] = str(task["billing_country"])
    save_journal(task_id, currency=task["authorized_currency"])
    journal = load_journal(task_id)
    if isinstance(journal.get("final_result"), dict):
        return dict(journal["final_result"])
    phase = str(journal.get("phase") or "")
    checkout_id = str(journal.get("checkout_session_id") or "")
    publishable_key = str(journal.get("publishable_key") or "")
    if phase == "checkout_create" and not checkout_id:
        return finalize(task_id, result(
            "failed", "CODEX_CHECKOUT_INTERRUPTED", "checkout_create",
            "额度支付单响应中断，本次未提交卡支付，请重新提交", settlement="NO_CHARGE",
        ))
    if phase in SUBMIT_PHASES:
        return recover_after_submit(task, journal)
    if proxy_prefetch is None or pure_pay is None or dpr_lib is None:
        raise SafeStop(result(
            "failed", "SENTINEL_UNAVAILABLE", "sentinel",
            "支付服务暂未就绪，本次未付款", settlement="NO_CHARGE", retryable=True,
        ))
    proxy, pool, headers, cookie = prepare_route_with_failover(
        session, region=task.get("billing_country") or "")
    processor_entity = DEFAULT_PROCESSOR_ENTITY
    if not checkout_id:
        checkout_id, publishable_key, processor_entity = create_checkout(
            task, session, headers, cookie)
    elif not publishable_key:
        return finalize(task_id, result(
            "failed", "CODEX_CHECKOUT_INTERRUPTED", "checkout_create",
            "旧支付单缺少恢复凭证，本次未提交卡支付，请重新提交",
            settlement="NO_CHARGE", proxy_pool=pool,
        ))
    else:
        processor_entity = str(journal.get("processor_entity") or DEFAULT_PROCESSOR_ENTITY)
    amount = fetch_amount(checkout_id, headers, proxy)
    if amount != int(task["authorized_amount_minor"]):
        return finalize(task_id, result(
            "failed", "CODEX_AMOUNT_MISMATCH", "tax",
            "实时付款金额与应付金额不一致，已在付款前停止",
            settlement="NO_CHARGE", proxy_pool=pool,
        ))
    save_journal(task_id, phase="amount_verified", outcome_step="tax", amount_total=amount)
    outcome = protocol_pay(
        task, session, checkout_id, publishable_key, headers, cookie,
        proxy, pool, amount, processor_entity=processor_entity,
    )
    # 软拒付（Stripe 预拦截，未到发卡行）：换出口 + 新单 + 2cap radar token 再试一轮。
    if (isinstance(outcome, dict)
            and outcome.get("error_code") == "CARD_GENERIC_DECLINE"
            and _radar_retry_enabled()):
        # 预算：解 token + 第二轮整链（建单/init/tax/confirm/approve/poll）都得落在
        # Worker 的 600s 硬超时内，否则子进程被杀会把已提交的卡变成 UNKNOWN 人工单。
        radar_budget = PROCESSOR_BUDGET_SECONDS - elapsed_seconds() - RADAR_ROUND_RESERVE_SECONDS
        if radar_budget < 30:
            diagnostic("codex radar skipped=budget elapsed=%.0f" % elapsed_seconds())
            return outcome
        radar_token = solve_radar_token(timeout=min(radar_timeout_seconds(), radar_budget))
        if radar_token:
            try:
                proxy, pool, headers, cookie = prepare_route_with_failover(
                    session, region=task.get("billing_country") or "")
            except SafeStop:
                raise  # 保持原有可重试语义（journal 不动）
            except Exception as exc:
                diagnostic("codex radar round aborted=%s" % type(exc).__name__)
                return outcome
            # 正式进入第二轮前，把首轮的状态清干净：
            #  ① checkout 引用置空 → 建单途中被杀则停在该 phase 且无单号，
            #     恢复路径走 CODEX_CHECKOUT_INTERRUPTED（NO_CHARGE，绝不拿首轮单重提卡）；
            #  ② final_result 置空 → 否则第二轮已提卡后崩溃时，恢复会读到首轮的
            #     CARD_GENERIC_DECLINE，把可能已扣款的单报成 NO_CHARGE。
            save_journal(task_id, phase="checkout_create", outcome_step="checkout_create",
                         checkout_session_id="", publishable_key="", radar_used=True,
                         final_result=None)
            try:
                checkout_id, publishable_key, processor_entity = create_checkout(
                    task, session, headers, cookie)
                if elapsed_seconds() > PROCESSOR_BUDGET_SECONDS - RADAR_ROUND_RESERVE_SECONDS:
                    diagnostic("codex radar round aborted=budget elapsed=%.0f" % elapsed_seconds())
                    return outcome
                amount = fetch_amount(checkout_id, headers, proxy)
            except SafeStop:
                raise
            except Exception as exc:
                diagnostic("codex radar round aborted=%s" % type(exc).__name__)
                return outcome
            if amount != int(task["authorized_amount_minor"]):
                return outcome
            save_journal(task_id, phase="amount_verified", outcome_step="tax",
                         amount_total=amount, radar_used=True)
            diagnostic("codex radar round start pool=%s" % pool)
            outcome = protocol_pay(
                task, session, checkout_id, publishable_key, headers, cookie,
                proxy, pool, amount, processor_entity=processor_entity,
                radar_token=radar_token, attempt_round=2,
            )
    return outcome


def result_after_unhandled_failure(task_id: str) -> dict[str, Any]:
    try:
        journal = load_journal(task_id) if TASK_ID_PATTERN.fullmatch(task_id) else {}
    except SafeStop as exc:
        return exc.result
    if isinstance(journal.get("final_result"), dict):
        return dict(journal["final_result"])
    phase = str(journal.get("phase") or "")
    if phase in SUBMIT_PHASES:
        amount = journal.get("amount_total")
        return unknown_payment_result(
            amount if isinstance(amount, int) else None,
            currency=currency_code(journal.get("currency")) or "PHP",
        )
    if phase == "checkout_create" and not journal.get("checkout_session_id"):
        return result(
            "failed", "CODEX_CHECKOUT_INTERRUPTED", "checkout_create",
            "额度支付单响应中断，本次未提交卡支付，请重新提交", settlement="NO_CHARGE",
        )
    return result(
        "failed", "SENTINEL_UNAVAILABLE", "sentinel",
        "支付服务暂时不可用，本次未付款",
        settlement="NO_CHARGE", retryable=True,
    )


def main() -> int:
    raw = sys.stdin.read()
    task_id = ""
    try:
        candidate = json.loads(raw)
        if isinstance(candidate, dict):
            task_id = str(candidate.get("task_id") or "")
    except (TypeError, json.JSONDecodeError):
        pass
    try:
        output = run(raw)
    except SafeStop as exc:
        output = exc.result
    except (OSError, urllib.error.URLError, TimeoutError):
        output = result_after_unhandled_failure(task_id)
    except Exception as exc:
        diagnostic(f"codex processor exception={type(exc).__name__}")
        output = result_after_unhandled_failure(task_id)
    print(json.dumps(output, ensure_ascii=False, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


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
