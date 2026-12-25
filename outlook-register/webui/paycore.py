"""paycore OpenAPI v1 客户端。

与 partner 的差别（这套是对方自己的号池 + 卡台）：
  * 账号用对方池里的 account_id，不接收我方 Session JSON；
  * 付款走对方卡台，我方不提供卡号；
  * 出口用对方 proxies 池的 proxy_id。

文档：paycore_OpenAPI_v1.md（Base URL http://<host>:8787/v1，头 X-API-Key）。
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger("paycore")

DEFAULT_BASE = os.environ.get("PAYCORE_BASE_URL", "http://127.0.0.1:8787/v1")

# 对方查单返回的是 canceled（单 l），取消接口返回 cancelled（双 l）—— 两种都认
TERMINAL_STATUSES = {"completed", "failed", "cancelled", "canceled"}
STATUS_LABELS = {
    "queued": "排队中",
    "running": "执行中",
    "completed": "成功",
    "failed": "失败",
    "manual_review": "待人工核对",
    "cancelled": "已取消",
    "canceled": "已取消",
}
# subscribe 域支持的国家（文档 §2）；business 支持 ph/eg/cl/jp（日本标准席位 3,050 JPY 年付）
SUBSCRIBE_COUNTRIES = ("ph", "eg", "cl", "jp", "ca")
BUSINESS_COUNTRIES = ("ph", "eg", "cl", "jp")
SUBSCRIBE_PLANS = ("plus", "go", "pro5", "pro20", "promax")

COUNTRY_META = {
    "ph": {"name": "菲律宾", "currency": "PHP"},
    "eg": {"name": "埃及", "currency": "EGP"},
    "cl": {"name": "智利", "currency": "CLP"},
    "jp": {"name": "日本", "currency": "JPY"},
    "ca": {"name": "加拿大", "currency": "CAD"},
    "us": {"name": "美国", "currency": "USD"},
    "gb": {"name": "英国", "currency": "GBP"},
    "id": {"name": "印度尼西亚", "currency": "IDR"},
}


class PaycoreError(RuntimeError):
    def __init__(self, status: int, code: str = "", message: str = "", *, detail: Any = None):
        self.status = status
        self.code = code or "ERROR"
        self.message = message or ""
        self.detail = detail
        super().__init__(f"paycore HTTP {status} {self.code}: {self.message}"[:400])


def _iso(ts: Optional[float]) -> str:
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OSError):
        return ""


class PaycoreClient:
    def __init__(self, api_key: str, base: str = DEFAULT_BASE, *, timeout: tuple[float, float] = (10, 60)):
        self.api_key = str(api_key or "").strip()
        if not self.api_key:
            raise ValueError("没有配置 paycore API Key")
        self.base = (base or DEFAULT_BASE).rstrip("/")
        self.timeout = timeout

    def _request(self, method: str, path: str, *, params: Optional[dict] = None,
                  payload: Optional[dict] = None,
                  timeout: tuple[float, float] | None = None):
        import requests

        url = self.base + path
        headers = {
            "X-API-Key": self.api_key,
            "Accept": "application/json",
            "User-Agent": "dango-register/1.0",
        }
        try:
            resp = requests.request(
                method, url, headers=headers, params=params, json=payload,
                timeout=(timeout or self.timeout), allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise PaycoreError(0, "NETWORK", f"{type(exc).__name__}: {exc}") from exc

        if not resp.content:
            # 端口通但服务没回包（进程半死 / 隧道断开）—— 和「参数错」是两件事
            raise PaycoreError(
                resp.status_code or 0,
                "EMPTY_REPLY",
                f"{method} {path} 返回空响应（HTTP {resp.status_code}）：对方服务或端口映射异常",
            )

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
            elif isinstance(data, dict):
                message = str(data.get("error") or "")
            raise PaycoreError(resp.status_code, code, message or f"HTTP {resp.status_code}", detail=detail)

        if not isinstance(data, dict) or data.get("ok") is not True:
            message = ""
            if isinstance(data, dict):
                message = str(data.get("error") or data.get("detail") or "")
            raise PaycoreError(resp.status_code, "NOT_OK", message or "响应 ok != true", detail=data)
        return data

    # ── 只读 ──
    def ping(self) -> dict:
        return self._request("GET", "/ping")

    def plans(self) -> dict:
        return self._request("GET", "/plans")

    def price(self, *, domain: str = "subscribe", plan: str = "", country: str = "",
              standard: int = 0, premium: int = 0, quantity: int = 0) -> dict:
        params: dict[str, Any] = {"domain": domain}
        if plan:
            params["plan"] = plan
        if country:
            params["country"] = country
        if standard:
            params["standard"] = standard
        if premium:
            params["premium"] = premium
        if quantity:
            params["quantity"] = quantity
        return self._request("GET", "/price", params=params)

    def balance(self) -> dict:
        return self._request("GET", "/balance")

    def accounts(self, status: str = "", limit: int = 200) -> dict:
        params: dict[str, Any] = {"limit": max(1, min(int(limit or 200), 500))}
        if status:
            params["status"] = status
        return self._request("GET", "/accounts", params=params)

    def proxies(self, country: str = "") -> dict:
        params = {"country": country} if country else None
        return self._request("GET", "/proxies", params=params)

    # ── 订单 ──
    def create_order(self, *, domain: str, params: dict, auto_start: bool = True) -> dict:
        payload = {"domain": domain, "params": dict(params or {}), "auto_start": bool(auto_start)}
        return self._request("POST", "/orders", payload=payload)

    def openai_credit(self, *, email: str, password: str, totp_secret: str,
                      amount_usd: float = 5.0, proxy: str = "",
                      key_name: str = "paycore-auto") -> dict:
        """给 OpenAI 平台账号充 API credits 并建 key（单次约 40–120 秒）。"""
        payload = {"email": email, "password": password,
                   "totp_secret": totp_secret, "amount_usd": amount_usd,
                   "proxy": proxy, "key_name": key_name}
        # 这条链要跑浏览器过 Cloudflare + 建单，60 秒读超时不够
        return self._request("POST", "/openai/credit", payload=payload,
                             timeout=(10, 240))

    def get_order(self, task_id: str) -> dict:
        return self._request("GET", f"/orders/{task_id}")

    def cancel_order(self, task_id: str) -> dict:
        return self._request("POST", f"/orders/{task_id}/cancel")


# ──────────────────────── 归一化 ────────────────────────


def normalize(data: dict) -> dict:
    """把 paycore 的订单/建单响应压成 recharge_orders 的字段。"""
    data = data if isinstance(data, dict) else {}
    status = str(data.get("status") or "").lower()
    error_code = str(data.get("error_code") or "")
    completed = status in TERMINAL_STATUSES
    if status == "completed":
        recharge_result = "success"
    elif status in {"failed", "cancelled", "canceled"}:
        recharge_result = "failed"
    elif status == "manual_review":
        recharge_result = "uncertain"
    else:
        recharge_result = "pending"
    settlement = "PAID" if status == "completed" else (
        "NO_CHARGE" if status in {"failed", "cancelled", "canceled"} else "UNKNOWN"
    )
    return {
        "task_id": str(data.get("task_id") or ""),
        "status": status,
        "recharge_result": recharge_result,
        "settlement": settlement,
        "error_code": error_code,
        "error_message": str(data.get("summary") or data.get("message") or ""),
        "message": " · ".join(
            part for part in (
                str(data.get("summary") or ""),
                str(data.get("proxy_exit_ip") or ""),
                str(data.get("card_masked") or ""),
            ) if part
        ),
        "polling_required": 0 if completed else 1,
        "requires_user_action": status == "manual_review",
        "processing_stage": status,
        "processing_step_label": STATUS_LABELS.get(status, status),
        "order_json": json.dumps(data, ensure_ascii=False)[:20000],
    }


def price_display(data: dict) -> str:
    amount = data.get("amount")
    currency = str(data.get("currency") or "")
    if data.get("pending"):
        return f"{currency} 待定（价格优先）".strip()
    if amount is None:
        return ""
    try:
        value = float(amount)
    except (TypeError, ValueError):
        return str(amount)
    if currency in {"JPY", "CLP", "VND", "IDR"}:
        return f"{value:,.0f} {currency}".strip()
    return f"{value:,.2f} {currency}".strip()
