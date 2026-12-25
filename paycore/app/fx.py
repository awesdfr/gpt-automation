"""汇率：把任务金额折算成开卡币种，供"按汇率开卡 + 加固定余量"使用。

任务币种是上游账单币种（PHP / EGP / CLP），卡台结算币种通常是 USD。
`fx_rate_mode=auto` 时抓公开汇率（无需 key），失败自动回退到设置里的手动值，
两条路径都带缓存，避免每个任务都打一次外部接口。
"""
from __future__ import annotations

import time
from decimal import ROUND_UP, Decimal
from typing import Any

import httpx

# 1 USD = X 该币种；手动兜底值仅在没有网络或接口异常时使用
MANUAL_DEFAULTS = {"PHP": "58.50", "EGP": "48.50", "CLP": "950.00"}
CACHE_TTL_SEC = 3600
_CACHE: dict[str, Any] = {"at": 0.0, "rates": {}, "source": ""}

# 免费、无需 key 的汇率源；按顺序回退
SOURCES = (
    ("open.er-api.com", "https://open.er-api.com/v6/latest/USD", "rates"),
    ("frankfurter.app", "https://api.frankfurter.app/latest?from=USD", "rates"),
)


def _fetch_auto(timeout: float = 6.0) -> tuple[dict[str, float], str]:
    for name, url, key in SOURCES:
        try:
            resp = httpx.get(url, timeout=timeout)
            if resp.status_code != 200:
                continue
            payload = resp.json()
            rates = payload.get(key)
            if not isinstance(rates, dict):
                continue
            clean = {}
            for code, value in rates.items():
                try:
                    clean[str(code).upper()] = float(value)
                except (TypeError, ValueError):
                    continue
            if clean.get("USD"):
                return clean, name
        except Exception:  # noqa: BLE001 - 汇率源失败必须静默回退
            continue
    return {}, ""


def usd_rates(*, force: bool = False, mode: str = "auto") -> tuple[dict[str, float], str]:
    """返回 {币种: 1 USD 等于多少该币种} 与来源标识。"""
    if mode != "auto":
        return {}, "manual"
    now = time.time()
    if not force and _CACHE["rates"] and now - _CACHE["at"] < CACHE_TTL_SEC:
        return _CACHE["rates"], _CACHE["source"]
    rates, source = _fetch_auto()
    if rates:
        _CACHE.update({"at": now, "rates": rates, "source": source})
        return rates, source
    return _CACHE["rates"] or {}, _CACHE["source"] or "unavailable"


def usd_rate_for(currency: str, *, settings: dict[str, str] | None = None,
                 force: bool = False) -> tuple[Decimal, str]:
    """1 USD 等于多少 <currency>，附带来源（api 名 / manual / identity）。"""
    settings = settings or {}
    code = (currency or "USD").strip().upper()
    if code == "USD":
        return Decimal("1"), "identity"
    mode = (settings.get("fx_rate_mode") or "auto").strip().lower()
    manual_raw = settings.get(f"fx_manual_{code.lower()}") or MANUAL_DEFAULTS.get(code, "")
    manual = Decimal(str(manual_raw)) if manual_raw else Decimal("0")
    if mode == "auto":
        rates, source = usd_rates(force=force, mode="auto")
        value = rates.get(code)
        if value:
            return Decimal(str(value)), source or "api"
    if manual > 0:
        return manual, "manual"
    return Decimal("0"), "missing"


def card_amount(minor: int, currency: str, *, settings: dict[str, str],
                mode: str = "") -> dict[str, Any]:
    """按汇率算出开卡额度。

    两种模式，由 `card_charge_currency_mode` 决定：

    * `usd`（默认，旧行为）：把账单金额换算成结算币种再开卡，
      公式 `目标金额 ÷ 汇率 × 缓冲 + 固定余量(U)`，`open_card_extra_usd` 默认 10。
    * `billing`：**直接用账单币种开卡**（刷卡币种 = PHP/EGP/CLP …，结算币种仍为 USD）。
      汇率波动交给卡台的 `companyRate` 预收（默认 1%，上限 3%），本端只按
      `card_extra_pct` 再留一层余量，少一次本端换算误差。
    """
    settings = settings or {}
    mode = (mode or settings.get("card_charge_currency_mode") or "usd").strip().lower()
    code = (currency or "PHP").upper()
    decimals = 0 if code in {"CLP", "JPY", "KRW", "VND"} else 2
    quant = Decimal("1") if decimals == 0 else Decimal("0.01")
    target = Decimal(int(minor)) / (Decimal(10) ** decimals)

    if mode == "billing":
        try:
            pct = Decimal(str(settings.get("card_extra_pct") or "3")) / Decimal("100")
        except Exception:  # noqa: BLE001
            pct = Decimal("0.03")
        if pct < 0:
            pct = Decimal("0")
        # PF_EXTRA_USD_IN_BILLING：这个分支原本只留百分比余量，把
        # open_card_extra_usd（默认 10 USD）完全丢掉了 —— 结果卡额度刚好贴着
        # 实付金额，一分钱余量都没有，授权时极易被判「授权金额超上限」。
        # 按用户要求的规则补回来：真实应付 + 10U（折算成账单币种）。
        extra_usd = Decimal("0")
        try:
            extra_usd = Decimal(str(settings.get("open_card_extra_usd") or "0"))
        except Exception:  # noqa: BLE001
            extra_usd = Decimal("0")
        extra_local = Decimal("0")
        if extra_usd > 0:
            try:
                fx_rate, _fx_src = usd_rate_for(code, settings=settings)
            except Exception:  # noqa: BLE001
                fx_rate = Decimal("0")
            if fx_rate > 0:
                extra_local = extra_usd * fx_rate
        amount = (target * (Decimal("1") + pct) + extra_local).quantize(
            quant, rounding=ROUND_UP)
        return {
            "ok": True,
            "amount": str(amount),
            "currency": code,
            "target": str(target.quantize(quant, rounding=ROUND_UP)),
            "target_currency": code,
            "rate": "1",
            "rate_source": "billing-currency",
            "buffer": "1",
            "extra": (f"{pct * 100:.0f}% + {extra_usd:.0f}U"
                      if extra_local > 0 else f"{pct * 100:.0f}%"),
            "note": (f"按账单币种开卡：{target} {code} + {pct * 100:.0f}% 余量 "
                     + (f"+ {extra_usd:.0f}USDEAR≈{extra_local:.2f} {code} "
                        if extra_local > 0 else "")
                     + f"= {amount} {code}"),
        }

    card_currency = (settings.get("card_currency") or "USD").upper()
    try:
        buffer = Decimal(str(settings.get("auto_open_card_buffer") or "1"))
    except Exception:  # noqa: BLE001
        buffer = Decimal("1")
    if buffer <= 0:
        buffer = Decimal("1")
    try:
        extra = Decimal(str(settings.get("open_card_extra_usd") or "0"))
    except Exception:  # noqa: BLE001
        extra = Decimal("0")

    rate, source = usd_rate_for(currency, settings=settings)
    if rate <= 0:
        return {"ok": False, "error": f"缺少 {currency}→{card_currency} 汇率（可手动填 fx_manual_{currency.lower()}）"}

    if card_currency == "USD":
        usd_target = target / rate
    else:
        # 卡台结算币种不是美元时，先经 USD 再折算到目标币种
        other, other_source = usd_rate_for(card_currency, settings=settings)
        if other <= 0:
            return {"ok": False, "error": f"缺少 {card_currency} 汇率"}
        usd_target = target / rate * other
        source = f"{source}+{other_source}"

    raw = usd_target * buffer + extra
    amount = raw.quantize(quant, rounding=ROUND_UP)
    return {
        "ok": True,
        "amount": str(amount),
        "currency": card_currency,
        "target": str(target.quantize(quant, rounding=ROUND_UP)),
        "target_currency": currency.upper(),
        "rate": str(rate),
        "rate_source": source,
        "buffer": str(buffer),
        "extra": str(extra),
        "note": (f"{target} {currency.upper()} ÷ {rate} ({source}) × {buffer} + {extra} {card_currency} "
                 f"= {amount} {card_currency}"),
    }
