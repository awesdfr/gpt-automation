# -*- coding: utf-8 -*-
"""通用卡台适配层（仅接口占位，不含任何具体卡台实现或商户凭据）。

本源码包只保留 OpenAI / Stripe 协议支付相关代码，不包含具体卡台厂商的私有接口实现。
部署者请按自己使用的卡台文档实现 ``CardPlatformClient`` 中的方法；上层调度器、任务、
协议支付模块只依赖下列方法的返回结构与 ``app.server`` 中的调用约定。

返回约定（与上层代码一致）::

    {"ok": True/False, "code": "...", "msg": "...", "data": {...}}

常用 data 字段：
  create_card   -> cardNo / cvvPassword / validityDate(MMYY) / cardAmount / billAmount /
                   billCurrency / orderNo / cardType / useTime / status / extInfoyx
  query_card    -> 同上
  account_balance -> abroadList: [{"currency": "USD", "balance": "..."}]
  card_list     -> cardInfos: [卡片对象...], total: N
  card_balance  -> balance 等
  cancel_card   -> 受理结果
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

# 未接入卡台时的统一错误码/提示
NOT_CONFIGURED_CODE = "CARD_PLATFORM_NOT_CONFIGURED"
NOT_CONFIGURED_MSG = (
    "未对接卡台：本源码包仅包含协议支付代码；请在 app/cardplatform.py 中实现 "
    "CardPlatformClient 的对应方法以接入你自己的卡台。"
)

DES_BACKEND = "none"
SIGN_MODES = {"off", "on", "auto"}
CARD_STATUS = {"0": "未激活", "1": "激活", "2": "已销卡", "8": "销卡中"}
TRADE_TYPE = {"1": "消费", "2": "退款"}


@dataclass
class CardPlatformConfig:
    """卡台适配器配置；具体字段由部署者按自己的卡台需要扩展。"""

    base_url: str = ""
    app_key: str = ""
    app_secret: str = ""
    card_type: str = ""
    card_currency: str = "USD"
    bill_currency: str = "USD"
    use_time: int = 1
    mcc_group: str = "ecom"
    active_days: int = 30
    company_rate: str = "0.01"
    merchant_private_key: str = ""
    private_key_path: str = ""
    sign_mode: str = "off"

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.app_key and self.app_secret)

    @property
    def sign_material(self) -> str:
        if self.private_key_path:
            try:
                with open(os.path.expanduser(self.private_key_path), encoding="utf-8") as fh:
                    text = fh.read().strip()
                if text:
                    return text
            except OSError:
                pass
        return (self.merchant_private_key or "").strip()

    @property
    def sign_enabled(self) -> bool:
        mode = (self.sign_mode or "off").strip().lower()
        return mode == "on" or (mode == "auto" and bool(self.sign_material))


def _env_first(settings: dict[str, str], key: str, env_name: str) -> str:
    value = (os.environ.get(env_name) or "").strip()
    if value:
        return value
    return str(settings.get(key) or "").strip()


def config_from_settings(settings: dict[str, str]) -> CardPlatformConfig:
    """读取通用卡台配置（环境变量优先于控制台 settings）。"""

    def as_int(key: str, default: int) -> int:
        try:
            return int(str(settings.get(key) or default))
        except (TypeError, ValueError):
            return default

    mode = (settings.get("card_sign_mode") or "off").strip().lower()
    return CardPlatformConfig(
        base_url=_env_first(settings, "card_base_url", "CARD_BASE_URL").rstrip("/"),
        app_key=_env_first(settings, "card_app_key", "CARD_APP_KEY"),
        app_secret=_env_first(settings, "card_app_secret", "CARD_APP_SECRET"),
        card_type=_env_first(settings, "card_type", "CARD_TYPE") or "VISA",
        card_currency=(settings.get("card_currency") or "USD").strip().upper(),
        bill_currency=(settings.get("card_bill_currency") or "USD").strip().upper(),
        use_time=as_int("card_use_time", 1),
        mcc_group=(settings.get("card_mcc_group") or "ecom").strip(),
        active_days=as_int("card_active_days", 30),
        company_rate=(settings.get("card_company_rate") or "0.01").strip(),
        merchant_private_key=_env_first(settings, "card_merchant_private_key", "CARD_MERCHANT_PRIVATE_KEY"),
        private_key_path=_env_first(settings, "card_private_key_path", "CARD_PRIVATE_KEY_PATH"),
        sign_mode=mode if mode in SIGN_MODES else "off",
    )


class CardPlatformError(RuntimeError):
    pass


class CardPlatformClient:
    """卡台客户端占位实现。部署者接入自己的卡台时替换本类方法即可。"""

    def __init__(self, config: CardPlatformConfig, *, timeout: float = 35.0) -> None:
        self.config = config
        self.timeout = timeout

    def _not_configured(self, method: str = "") -> dict[str, Any]:
        return {"ok": False, "code": NOT_CONFIGURED_CODE, "msg": NOT_CONFIGURED_MSG, "data": {}, "method": method}

    def sign_status(self) -> dict[str, Any]:
        return {
            "sign_mode": self.config.sign_mode,
            "sign_enabled": False,
            "private_key_set": bool(self.config.sign_material),
            "rsa_backend": "",
            "sign_ready": False,
            "sign_error": "",
        }

    def invalidate_token(self) -> None:
        return None

    def authenticate(self, *, force: bool = False) -> dict[str, Any]:
        return self._not_configured("authenticate")

    def call(self, method: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._not_configured(method)

    # ------------------------------------------------------------------ 业务接口（部署者需要实现）
    def create_card(self, **kwargs: Any) -> dict[str, Any]:
        return self._not_configured("create_card")

    def cancel_card(self, order_no: str) -> dict[str, Any]:
        return self._not_configured("cancel_card")

    def query_card(self, order_no: str) -> dict[str, Any]:
        return self._not_configured("query_card")

    def account_balance(self) -> dict[str, Any]:
        return self._not_configured("account_balance")

    def card_list(self, *, page: int = 1, size: int = 20, order_no: str = "", **kwargs: Any) -> dict[str, Any]:
        return self._not_configured("card_list")

    def card_balance(self, order_no: str) -> dict[str, Any]:
        return self._not_configured("card_balance")

    def increase_limit(self, order_no: str, amount: str) -> dict[str, Any]:
        return self._not_configured("increase_limit")

    def trade_info(self, *, start_time: str = "", end_time: str = "", page: int = 1, size: int = 20, **kwargs: Any) -> dict[str, Any]:
        return self._not_configured("trade_info")

    def lock_card(self, order_no: str) -> dict[str, Any]:
        return self._not_configured("lock_card")

    def unlock_card(self, order_no: str) -> dict[str, Any]:
        return self._not_configured("unlock_card")


# ------------------------------------------------------------------ 通用辅助
def _maybe_json(value: Any) -> Any:
    """某些卡台会把 data 再包一层 JSON 字符串；占位实现原样返回可解析的值。"""
    import json

    if isinstance(value, str):
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return value
    return value


def parse_validity(validity: str) -> tuple[int, int]:
    """``MMYY``（或 ``MM/YY``）-> (month, year)。"""
    text = str(validity or "").strip().replace("/", "").replace("-", "")
    if len(text) == 4 and text.isdigit():
        return int(text[:2]), 2000 + int(text[2:])
    if len(text) == 6 and text.isdigit():
        return int(text[4:6]), int(text[:4])
    return 0, 0


def _mask(number: str) -> str:
    digits = "".join(ch for ch in str(number or "") if ch.isdigit())
    if len(digits) < 4:
        return "****"
    return f"{digits[:6]}{'*' * max(0, len(digits) - 10)}{digits[-4:]}"


def card_view(item: dict[str, Any]) -> dict[str, Any]:
    month, year = parse_validity(item.get("validityDate") or "")
    return {
        "order_no": item.get("orderNo", ""),
        "card_no": item.get("cardNo", ""),
        "masked": _mask(item.get("cardNo", "")),
        "cvv": item.get("cvvPassword", ""),
        "validity": item.get("validityDate", ""),
        "exp_month": month,
        "exp_year": year,
        "card_type": item.get("cardType", ""),
        "use_time": item.get("useTime"),
        "card_amount": item.get("cardAmount", ""),
        "card_currency": item.get("cardCurrency", ""),
        "bill_amount": item.get("billAmount", ""),
        "bill_currency": item.get("billCurrency", ""),
        "balance": item.get("balance", ""),
        "start_time": item.get("startTime", ""),
        "end_time": item.get("endTime", ""),
        "status": item.get("status", ""),
        "status_text": CARD_STATUS.get(str(item.get("status")), ""),
        "is_locked": item.get("isLocked"),
        "remark": item.get("extInfoyx", ""),
    }


def client_from_settings(settings: dict[str, str]) -> CardPlatformClient:
    return CardPlatformClient(config_from_settings(settings))


def env_defaults() -> dict[str, str]:
    mapping = {
        "card_app_key": "CARD_APP_KEY",
        "card_app_secret": "CARD_APP_SECRET",
        "card_base_url": "CARD_BASE_URL",
        "card_merchant_private_key": "CARD_MERCHANT_PRIVATE_KEY",
        "card_private_key_path": "CARD_PRIVATE_KEY_PATH",
        "card_sign_mode": "CARD_SIGN_MODE",
    }
    out = {}
    for field, env_name in mapping.items():
        value = os.environ.get(env_name)
        if value:
            out[field] = value
    return out


def default_active_date(days: int = 30) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def today_range(days_back: int = 30) -> tuple[str, str]:
    end = datetime.now()
    start = end - timedelta(days=days_back)
    fmt = "%Y-%m-%d %H:%M:%S"
    return start.strftime(fmt), end.strftime(fmt)
