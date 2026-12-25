"""PartnerAPI 代充通道客户端（/v1）。

职责边界：
  * 只做「协议调用 + Session 组装 + 订单状态归一化」。
  * 卡号 / CVV 只在这一层出现，不写日志、不进异常文本。
  * 订单落库由 db 层负责，本模块保持无状态，方便单测。

接口契约见 https://api.example.com/docs （GET /v1/docs.md，需 X-API-Key）。
"""
from __future__ import annotations

import base64
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger("partner")

DEFAULT_BASE = "https://api.example.com/v1"
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,95}$")

# 订单终态判定（文档 §8）
TERMINAL_STATUSES = {"completed", "failed", "cancelled"}
POLL_MIN_SECONDS = 5


class PartnerError(RuntimeError):
    """结构化 API 错误，保留 status / code / retry_after。"""

    def __init__(self, status: int, code: str = "", message: str = "", *, detail: Any = None, retry_after: Optional[int] = None):
        self.status = status
        self.code = code or "ERROR"
        self.message = message or ""
        self.detail = detail
        self.retry_after = retry_after
        super().__init__(f"Partner HTTP {status} {self.code}: {self.message}"[:400])


class AcceptanceUnknown(RuntimeError):
    """创建结果不明：必须保留原 request_id，靠 /orders/by-request 找回。"""


def _now_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def new_request_id(prefix: str = "sub") -> str:
    """生成符合 ^[A-Za-z0-9][A-Za-z0-9._:-]{7,95}$ 的幂等请求号。"""
    stamp = time.strftime("%Y%m%d%H%M%S", time.localtime())
    rid = f"{prefix}-{stamp}-{uuid.uuid4().hex[:10]}"
    return rid if REQUEST_ID_RE.match(rid) else f"sub-{uuid.uuid4().hex}"


# ──────────────────────── Session 组装 ────────────────────────


def _decode_jwt_payload(token: str) -> dict:
    parts = str(token or "").split(".")
    if len(parts) < 2:
        return {}
    seg = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(seg).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - 非 JWT 就当作拿不到
        return {}
    return data if isinstance(data, dict) else {}


def build_session(registered: dict) -> dict:
    """把库里的一行 registered 拼成 Partner 要求的完整 Session JSON。

    必需字段（文档 §7.1）：accessToken / sessionToken / expires / user.id /
    user.email / account.id。前两个直接取库，其余三个从 access_token 的 JWT
    里解出来 —— 注册时没有单独落 user.id / account.id，但 AT 里一定带着。
    """
    email = str(registered.get("email") or "").strip().lower()
    access_token = str(registered.get("access_token") or "").strip()
    session_token = str(registered.get("session_token") or "").strip()
    if not access_token:
        raise ValueError(f"{email or '该账号'} 没有 access_token，先补授权再代充")
    if not session_token:
        raise ValueError(f"{email or '该账号'} 没有 session_token，先补授权再代充")

    payload = _decode_jwt_payload(access_token)
    if not payload:
        raise ValueError(f"{email or '该账号'} 的 access_token 不是可解析的 JWT")

    auth = payload.get("https://api.openai.com/auth") or {}
    profile = payload.get("https://api.openai.com/profile") or {}
    if not isinstance(auth, dict):
        auth = {}
    if not isinstance(profile, dict):
        profile = {}

    account_id = str(auth.get("chatgpt_account_id") or "").strip()
    user_id = str(auth.get("chatgpt_user_id") or auth.get("user_id") or payload.get("sub") or "").strip()
    token_email = str(profile.get("email") or "").strip().lower()

    if not account_id:
        raise ValueError(f"{email or '该账号'} 的 access_token 里没有 chatgpt_account_id")
    if not user_id:
        raise ValueError(f"{email or '该账号'} 的 access_token 里没有 user_id")
    if token_email and email and token_email != email:
        raise ValueError(f"access_token 属于 {token_email}，与 {email} 不一致")

    expires_ts = payload.get("exp")
    if not isinstance(expires_ts, (int, float)):
        raise ValueError(f"{email or '该账号'} 的 access_token 缺少 exp")
    if float(expires_ts) <= time.time() + 60:
        raise ValueError(f"{email or '该账号'} 的 access_token 已过期，先刷新再代充")

    return {
        "accessToken": access_token,
        "sessionToken": session_token,
        "expires": _now_iso(float(expires_ts)),
        "user": {"id": user_id, "email": token_email or email},
        "account": {"id": account_id},
    }


def session_plan_type(registered: dict) -> str:
    """当前套餐（free / plus / pro …），只用于展示与前置判断。"""
    payload = _decode_jwt_payload(str(registered.get("access_token") or ""))
    auth = payload.get("https://api.openai.com/auth") or {}
    if not isinstance(auth, dict):
        return ""
    return str(auth.get("chatgpt_plan_type") or "").strip().lower()


# ──────────────────────── HTTP 客户端 ────────────────────────


class PartnerClient:
    def __init__(self, api_key: str, base: str = DEFAULT_BASE, *, timeout: tuple[float, float] = (10, 60)):
        self.api_key = str(api_key or "").strip()
        if not self.api_key:
            raise ValueError("没有配置 Partner API Key")
        self.base = (base or DEFAULT_BASE).rstrip("/")
        self.timeout = timeout
        self.last_acceptance: Optional[dict] = None

    # 用 requests 而不是 curl_cffi：这是自己的服务端 API，不需要 TLS 指纹，
    # 也不需要走注册用的代理。
    def _session(self):
        import requests

        s = requests.Session()
        s.trust_env = False
        return s

    def _request(self, method: str, path: str, *, payload: Optional[dict] = None, fast: bool = False):
        import requests

        headers = {
            "X-API-Key": self.api_key,
            "Accept": "application/json",
            "User-Agent": "dango-register/1.0",
        }
        if fast:
            headers["Prefer"] = "respond-async"
        url = self.base + path
        try:
            resp = self._session().request(
                method,
                url,
                headers=headers,
                json=payload,
                timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise AcceptanceUnknown(f"{method} {path} 网络异常: {type(exc).__name__}") from exc

        try:
            data = resp.json()
        except ValueError:
            data = None
        if not 200 <= resp.status_code < 300:
            detail = data.get("detail") if isinstance(data, dict) else None
            code = ""
            message = ""
            if isinstance(detail, dict):
                code = str(detail.get("code") or "")
                message = str(detail.get("message") or detail.get("reason") or "")
            elif isinstance(detail, str):
                message = detail
            try:
                retry_after = int(resp.headers.get("Retry-After") or 0) or None
            except (TypeError, ValueError):
                retry_after = None
            raise PartnerError(resp.status_code, code, message, detail=detail, retry_after=retry_after)
        if not isinstance(data, dict) or data.get("ok") is not True:
            raise AcceptanceUnknown(f"{method} {path} 返回无法确认（ok!=true）")
        return resp, data

    # ── 只读 ──
    def me(self) -> dict:
        return self._request("GET", "/me")[1]

    def products(self) -> dict:
        return self._request("GET", "/products")[1]

    def error_codes(self) -> dict:
        return self._request("GET", "/error-codes")[1]

    def quote(self, payload: dict) -> dict:
        return self._request("POST", "/quotes", payload=payload)[1]

    # ── 订单 ──
    @staticmethod
    def _order(data: dict) -> dict:
        order = data.get("order") if isinstance(data, dict) else None
        if (
            not isinstance(order, dict)
            or not isinstance(order.get("task_id"), str)
            or type(order.get("polling_required")) is not bool
            or type(order.get("requires_user_action")) is not bool
        ):
            raise AcceptanceUnknown("订单响应不完整；保留原 request_id 等待找回")
        return order

    def create(self, order_payload: dict, *, fast: bool = True) -> dict:
        """创建订单。fast=True 时对 subscription 请求 202 快受理（服务端可忽略）。"""
        self.last_acceptance = None
        rid = str(order_payload.get("request_id") or "")
        if not REQUEST_ID_RE.match(rid):
            raise ValueError(f"request_id 不合法: {rid!r}")
        try:
            resp, data = self._request("POST", "/orders", payload=order_payload, fast=fast)
            if resp.status_code not in (201, 202):
                raise AcceptanceUnknown(f"非预期受理状态 {resp.status_code}")
            order = self._order(data)
        except (PartnerError, AcceptanceUnknown):
            # 超时/5xx/结构异常：只找回，不重发 POST，不换 request_id。
            try:
                return self.recover(rid)
            except PartnerError as exc:
                if exc.status == 404:
                    raise AcceptanceUnknown("订单尚未可查；保留原 request_id 稍后找回") from None
                raise
        self.last_acceptance = {
            "http_status": resp.status_code,
            "preference_applied": resp.headers.get("Preference-Applied"),
            "retry_after": resp.headers.get("Retry-After"),
            "location": resp.headers.get("Location"),
        }
        return order

    def status(self, task_id: str) -> dict:
        return self._order(self._request("GET", f"/orders/{task_id}")[1])

    def recover(self, request_id: str) -> dict:
        return self._order(self._request("GET", f"/orders/by-request/{request_id}")[1])

    def status_batch(self, task_ids: list[str]) -> list[dict]:
        ids = [str(t).strip() for t in (task_ids or []) if str(t).strip()]
        if not ids:
            return []
        data = self._request("POST", "/orders/status", payload={"task_ids": ids[:100]})[1]
        orders = data.get("orders")
        return orders if isinstance(orders, list) else []

    def verification_session(self, task_id: str) -> dict:
        return self._request("POST", f"/orders/{task_id}/verification-session")[1]


# ──────────────────────── 订单归一化 ────────────────────────


def normalize_order(order: dict) -> dict:
    """把远端 order 压成落库需要的扁平字段。"""
    order = order if isinstance(order, dict) else {}
    progress = order.get("progress") or {}
    renewal = order.get("renewal") or {}
    if not isinstance(progress, dict):
        progress = {}
    if not isinstance(renewal, dict):
        renewal = {}
    return {
        "task_id": str(order.get("task_id") or ""),
        "request_id": str(order.get("request_id") or ""),
        "product": str(order.get("product") or ""),
        "plan": str(order.get("plan") or ""),
        "country": str(order.get("country") or ""),
        "status": str(order.get("status") or ""),
        "recharge_result": str(order.get("recharge_result") or ""),
        "settlement": str(order.get("settlement") or ""),
        "authorized_amount_minor": order.get("authorized_amount_minor"),
        "authorized_currency": str(order.get("authorized_currency") or ""),
        "payment_amount": order.get("payment_amount"),
        "payment_currency": str(order.get("payment_currency") or ""),
        "error_code": str(order.get("recharge_error_code") or order.get("error_code") or ""),
        "error_message": str(order.get("recharge_error_reason") or order.get("message") or ""),
        "requires_user_action": bool(order.get("requires_user_action")),
        "next_action": str(order.get("next_action") or ""),
        "polling_required": bool(order.get("polling_required")),
        "processing_stage": str(order.get("processing_stage") or ""),
        "processing_step_label": str(order.get("processing_step_label") or ""),
        "message": str(order.get("message") or ""),
        "renewal_state": str(renewal.get("state") or order.get("autorenew_state") or ""),
        "progress_stage": str(progress.get("stage") or ""),
        "progress_index": progress.get("stage_index"),
        "order_json": json.dumps(order, ensure_ascii=False)[:20000],
    }


def is_terminal(order: dict) -> bool:
    status = str(order.get("status") or "")
    result = str(order.get("recharge_result") or "")
    return status in TERMINAL_STATUSES or result in {"success", "failed", "uncertain"}


def order_error_hint(code: str) -> str:
    """把常见错误码翻译成可操作的中文（完整表见 /error-codes）。"""
    table = {
        "CARD_DECLINED": "卡被拒，未扣款 —— 换卡后用新的 request_id 重下",
        "ACCOUNT_SUBSCRIPTION_ACTIVE": "账号已是付费用户，未扣款",
        "PROXY_WAIT_TIMEOUT": "线路准备超时，未扣款，可直接重试",
        "SESSION_TOKEN_EXPIRED": "Session 过期，未扣款 —— 先刷新凭证",
        "SESSION_INVALID": "Session 无效，未扣款 —— 先刷新凭证",
        "ACCOUNT_BLOCKED": "账号被上游停用，未扣款 —— 换号",
        "INTAKE_DEADLINE_EXCEEDED": "快受理开始截止已过，未扣款",
        "ACCOUNT_CHECK_RETRIES_EXHAUSTED": "账号预检重试耗尽，未扣款",
        "WORKER_START_DEADLINE_EXCEEDED": "执行排队超时，未扣款",
        "PRICE_CHANGED": "金额已变，重新报价后再下",
        "LINE_UNAVAILABLE": "该业务/国家暂停接单，稍后重试",
        "COUNTRY_NOT_OFFERED": "该套餐不提供所选国家，换国家或套餐",
        "IN_FLIGHT_LIMIT": "未完成订单达到上限，等已有订单结束",
        "RATE_LIMITED": "调用过快，按 Retry-After 等待",
        "ACCOUNT_BUSY": "该账号已有未完成订单，查原单即可",
    }
    return table.get(str(code or ""), "")
