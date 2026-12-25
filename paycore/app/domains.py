"""业务域注册表：处理器路径、任务契约、金额护栏。

契约来源：`dev/task_factory.py`（实测确定的 stdin/stdout 字段）与各域 README。
护栏不是装饰——处理器自身会在扣款前把 `authorized_amount_minor` 与实际
`due` 逐分比对，不符即硬停；这里负责在投递前就算对，避免白跑一轮。
"""
from __future__ import annotations

import random
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import names, static_ip

TASK_ID_RE = re.compile(r"^TASK-\d{8}-[A-F0-9]{12}$")

# 注册默认驱动。cloak = CloakBrowser 反检测 Chromium，比纯协议抗风控得多；
# 需要纯协议时在任务参数里显式传 driver=protocol。
DEFAULT_REGISTER_DRIVER = "cloak"

# ------------------------------------------------------------------ 金额表
# jp = 305,000 分 = ¥3,050/席/月（官方日本年付价）。JPY 零小数位，
# 因此 305000 直接对应 ¥3,050，不需要再除 100。
BUSINESS_STANDARD_UNIT_MINOR = {"ph": 145000, "eg": 115000, "cl": 21600, "jp": 3850}
BUSINESS_PREMIUM_MULTIPLIER = 5
BUSINESS_CURRENCY = {"ph": "PHP", "eg": "EGP", "cl": "CLP", "jp": "JPY"}
CODEX_CREDIT_UNIT_MINOR = {"PHP": 226}
CODEX_QUANTITY_STEP = 250
CODEX_QUANTITY_MIN = 250
CODEX_QUANTITY_MAX = 250000

UPGRADE_PLAN_NET_MINOR = {
    "ph": {"upgrade_pro5": 579464, "upgrade_pro20": 891964, "upgrade_promax": 2900893},
    "eg": {"upgrade_pro5": 473684},
    "cl": {"upgrade_pro5": 86365, "upgrade_promax": 428563},
    # CA / JP 没有官方差价表：若这里缺席，authorize_preview 会返回 minor=0，
    # 控制台就会拿 0 去开卡 —— 开出来的是 0 限额卡，支付必然失败
    # （TASK-20261022-* 全线 card_velocity_exceeded 的真实原因）。
    # 这里给的是**足够覆盖 PRO 20x 差价**的额度（CAD 200 / JPY 22000 ≈ USD 146），
    # 开卡多开的钱销卡可退，只承担 1 USD 开卡手续费。
    # 真实应付仍以处理器 preview 返回的金额为准（pay_price_first 会再校一次）。
    "ca": {"upgrade_pro20": 25000},
    "jp": {"upgrade_pro20": 22000},
}
UPGRADE_PLAN_API = {
    "upgrade_pro5": "chatgptprolite",
    "upgrade_pro20": "chatgptpro",
    "upgrade_promax": "chatgptpromax",
}


def new_task_id() -> str:
    stamp = time.strftime("%Y%m%d")
    suffix = f"{random.getrandbits(48):012X}"
    return f"TASK-{stamp}-{suffix}"


def business_authorized(country: str, standard: int, premium: int = 0) -> int:
    unit = BUSINESS_STANDARD_UNIT_MINOR[country]
    return int(standard) * unit + int(premium) * BUSINESS_PREMIUM_MULTIPLIER * unit


def codex_authorized(quantity: int, currency: str = "PHP") -> int:
    return int(quantity) * CODEX_CREDIT_UNIT_MINOR[currency.upper()]


# ------------------------------------------------------------------ 域定义
@dataclass
class DomainSpec:
    key: str
    title: str
    queue: str
    processor: str                    # 相对 modules 根的路径
    description: str
    plan_type: str = ""
    fields: list[dict[str, Any]] = field(default_factory=list)
    build: Callable[..., dict[str, Any]] | None = None
    guard: Callable[[dict[str, Any]], str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "title": self.title,
            "queue": self.queue,
            "processor": self.processor,
            "description": self.description,
            "plan_type": self.plan_type,
            "fields": self.fields,
        }


def _select(name: str, label: str, options: list[dict[str, str]], default: str = "",
            hint: str = "") -> dict[str, Any]:
    return {"name": name, "label": label, "type": "select", "options": options,
            "default": default or (options[0]["value"] if options else ""), "hint": hint}


def _number(name: str, label: str, default: float = 0, minimum: float = 0,
            maximum: float = 0, step: float = 1, hint: str = "") -> dict[str, Any]:
    return {"name": name, "label": label, "type": "number", "default": default,
            "min": minimum, "max": maximum, "step": step, "hint": hint}


COUNTRY_OPTIONS = [
    {"value": "ph", "label": "菲律宾 PH（PHP）"},
    {"value": "eg", "label": "埃及 EG（EGP）"},
    {"value": "cl", "label": "智利 CL（CLP）"},
    {"value": "jp", "label": "日本 JP（JPY，需价格优先）"},
    {"value": "ca", "label": "加拿大 CA（CAD，需价格优先）"},
    {"value": "us", "label": "美国 US（USD，需价格优先）"},
    {"value": "gb", "label": "英国 GB（GBP，需价格优先）"},
    {"value": "au", "label": "澳洲 AU（AUD，需价格优先）"},
    {"value": "sg", "label": "新加坡 SG（SGD，需价格优先）"},
]

# --------------------------------------------------------------- subscribe 域
# 个人版订阅充值（PLUS / GO）。与 business 走同一个处理器
# （redeem_processor/oaics_processor.py），差异只在 plan_type 与金额表。
# 金额取自处理器的 PLAN_NET_BY_COUNTRY，必须逐分一致，否则处理器的
# due 护栏会在提交卡之前硬停。
SUBSCRIBE_NET_MINOR = {
    # JP PLUS：官方 checkout_pricing_config 是 amount=3000（含税）/
    # psp_amount=2727（税外）。这里跟 pro20 一样存 psp 金额，因为它才是
    # Stripe 实际扣款额，开卡额度按它算才够。
    "plus": {"ph": 98214, "jp": 2727},
    "go": {"ph": 26786, "eg": 19298, "jp": 1273},
    # pro20 原先完全缺席，于是 subscribe+pro20+JP/CA 走「价格优先 pending」
    # 分支返回 minor=0，控制台拿 0 去开卡 → 开出来只有 open_card_extra_usd
    # 那 10U（实测 1570 JPY / 14 CAD），支付必然被发卡行拒成
    # card_velocity_exceeded。这里的值是建单实测的真实应付：
    #   JP pro20 = 27,273 JPY、CA pro20 = 250.00 CAD、PH pro20 = 891,964 PHP
    # pro5（prolite）在 ALLOWED_COUNTRIES 里本来就允许 jp，但这张表一直没有
    # jp 条目，authorize_preview 就走 pending 返回 0，控制台按 0 开卡
    # （只剩 10U 折算的 1579 JPY），任务在 checkout 之前就死。
    "pro5": {"jp": 15273},
    "pro20": {"ph": 891964, "jp": 27273, "ca": 25000},
    "promax": {"jp": 76364},
}
SUBSCRIBE_CURRENCY = {"ph": "PHP", "eg": "EGP", "cl": "CLP"}
# 价格优先模式下可售、但还没有价格表的国家。授权金额由处理器建单后实时决定，
# 控制台这边只需要知道币种（开卡按账单币种走）。
EXTRA_CURRENCY = {"jp": "JPY", "ca": "CAD", "us": "USD", "gb": "GBP",
                  "au": "AUD", "sg": "SGD", "mx": "MXN", "br": "BRL"}
SUBSCRIBE_PLAN_API = {"plus": "chatgptplusplan", "go": "chatgptgoplan",
                      # free 账号直接购买 Pro 20x：走订阅而不是升级差价
                      "pro20": "chatgptpro"}
SUBSCRIBE_LABEL = {"plus": "PLUS 个人版", "go": "GO 入门版", "pro20": "PRO 20x"}


def subscribe_authorized(plan: str, country: str) -> int:
    table = SUBSCRIBE_NET_MINOR.get(plan) or {}
    if country not in table:
        raise ValueError(f"{plan} 不支持的国家 {country}")
    return int(table[country])


def build_subscribe(params: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    plan = (params.get("subscribe_plan") or "plus").lower()
    country = (params.get("billing_country") or "ph").lower()
    # 新国家（JP/CA/…）没有价格表：授权金额留 0，等处理器建单后把真实应付带回来。
    # 直接抛 KeyError 会让整个域不可用，所以这里显式兜底。
    try:
        authorized = subscribe_authorized(plan, country)
        currency = SUBSCRIBE_CURRENCY[country]
    except (KeyError, ValueError):
        authorized = 0
        currency = EXTRA_CURRENCY.get(country) or SUBSCRIBE_CURRENCY.get(country) or "USD"
    task = {
        "task_id": ctx["task_id"],
        "plan_type": plan,                    # plus / go
        "session_json": ctx["session_json"],
        "bill_name": params.get("bill_name") or names.random_name(country),
        "billing_country": country,
        "authorized_amount_minor": authorized,
        "authorized_currency": currency,
    }
    task.update(ctx["card_fields"])
    return task


def guard_subscribe(params: dict[str, Any]) -> str:
    plan = (params.get("subscribe_plan") or "plus").lower()
    if plan not in SUBSCRIBE_NET_MINOR and plan not in SUBSCRIBE_PLAN_API:
        return f"不支持的套餐 {plan}（可选：{' / '.join(SUBSCRIBE_PLAN_API)}）"
    country = (params.get("billing_country") or "ph").lower()
    if country == "auto":
        # 自动国家此阶段还没分配出口，真实国家在 server 拿到出口后再复核一次
        return ""
    allowed = tuple((SUBSCRIBE_NET_MINOR.get(plan) or {}).keys())
    if not allowed:
        # 没有价格表的套餐（如 pro20）：价格优先模式下由建单实时决定金额
        return ""
    if country not in allowed:
        if country in EXTRA_CURRENCY:
            # 价格优先模式：金额由处理器建单后实时决定，这里不拦。
            # 若 pay_price_first=0，处理器的 tax 护栏会用 due≠expected 把它挡住。
            return ""
        return (f"{SUBSCRIBE_LABEL.get(plan, plan)} 目前只支持 "
                f"{'、'.join(c.upper() for c in allowed)}")
    return ""


# --------------------------------------------------------------- business 域
def build_business(params: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    country = (params.get("billing_country") or "ph").lower()
    standard = int(params.get("business_standard_seats") or 2)
    premium = int(params.get("business_premium_seats") or 0)
    task = {
        "task_id": ctx["task_id"],
        "plan_type": "business",
        "session_json": ctx["session_json"],
        "bill_name": params.get("bill_name") or names.random_name(country),
        "billing_country": country,
        "business_standard_seats": standard,
        "business_premium_seats": premium,
        "authorized_amount_minor": business_authorized(country, standard, premium),
        "authorized_currency": BUSINESS_CURRENCY[country],
    }
    task.update(ctx["card_fields"])
    return task


def guard_business(params: dict[str, Any]) -> str:
    country = (params.get("billing_country") or "ph").lower()
    if country != "auto" and country not in BUSINESS_STANDARD_UNIT_MINOR:
        return f"不支持的国家 {country}"
    standard = int(params.get("business_standard_seats") or 0)
    premium = int(params.get("business_premium_seats") or 0)
    total = standard + premium
    if total < 2 or total > 200:
        return f"席位总数须在 2–200，当前 {total}"
    if standard == 0:
        return "至少需要 1 个标准席位"
    return ""


# --------------------------------------------------------------- codex 域
def build_codex(params: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    quantity = int(params.get("credit_quantity") or CODEX_QUANTITY_MIN)
    currency = (params.get("authorized_currency") or "PHP").upper()
    task = {
        "task_id": ctx["task_id"],
        "plan_type": "codex_credit",
        "session_json": ctx["session_json"],
        "bill_name": params.get("bill_name") or "bill holder",
        "billing_country": (params.get("billing_country") or "ph").lower(),
        "credit_quantity": quantity,
        "authorized_amount_minor": codex_authorized(quantity, currency),
        "authorized_currency": currency,
    }
    task.update(ctx["card_fields"])
    return task


def guard_codex(params: dict[str, Any]) -> str:
    quantity = int(params.get("credit_quantity") or 0)
    if quantity < CODEX_QUANTITY_MIN or quantity > CODEX_QUANTITY_MAX:
        return f"额度须在 {CODEX_QUANTITY_MIN}–{CODEX_QUANTITY_MAX}"
    if quantity % CODEX_QUANTITY_STEP:
        return f"额度必须是 {CODEX_QUANTITY_STEP} 的整数倍"
    return ""


# --------------------------------------------------------------- upgrade 域
def make_upgrade_builder(plan_key: str):
    def build(params: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        country = (params.get("billing_country") or "ph").lower()
        # 价格优先国家（JP/CA/…）没有差价表：授权金额留 0，
        # 由处理器建单后把 Stripe 实时差价带回来。
        try:
            authorized = UPGRADE_PLAN_NET_MINOR[country][plan_key]
            currency = BUSINESS_CURRENCY[country]
        except KeyError:
            authorized = 0
            currency = EXTRA_CURRENCY.get(country) or BUSINESS_CURRENCY.get(country) or "USD"
        task = {
            "task_id": ctx["task_id"],
            "plan_type": plan_key,
            "session_json": ctx["session_json"],
            "bill_name": params.get("bill_name") or "bill holder",
            "billing_country": country,
            "authorized_amount_minor": authorized,
            "authorized_currency": currency,
        }
        task.update(ctx["card_fields"])
        return task

    return build


def make_upgrade_guard(plan_key: str):
    def guard(params: dict[str, Any]) -> str:
        country = (params.get("billing_country") or "ph").lower()
        if country in EXTRA_CURRENCY and country not in UPGRADE_PLAN_NET_MINOR:
            # 价格优先国家：差价由处理器实时计算，这里不按差价表拦。
            # 若 pay_price_first=0，处理器的 tax 护栏会用 due≠expected 挡住。
            return ""
        if plan_key not in UPGRADE_PLAN_NET_MINOR.get(country, {}):
            return f"{country.upper()} 不支持 {plan_key}"
        return ""

    return guard


def _upgrade_countries(key: str) -> list[str]:
    """该升级套餐可用的国家。

    有差价表的按表列；JP/CA 这类没有表的国家在价格优先模式下也能跑
    （金额由 Stripe 实时返回），所以一并列出并标注前提。
    """
    base = [c for c in ("ph", "eg", "cl") if key in UPGRADE_PLAN_NET_MINOR.get(c, {})]
    extra = [c for c in ("jp", "ca", "us", "gb", "au", "sg") if c not in base]
    return base + extra


def _upgrade_fields(key: str, country_default: str = "ph") -> list[dict[str, Any]]:
    allowed = _upgrade_countries(key)
    options = [o for o in COUNTRY_OPTIONS if o["value"] in allowed]
    options.append({"value": "auto", "label": "自动（按出口 IP 所在国家匹配）"})
    priced = [c.upper() for c in ("ph", "eg", "cl") if key in UPGRADE_PLAN_NET_MINOR.get(c, {})]
    return [
        _select("billing_country", "账单国家", options, country_default,
                f"有差价表的国家：{' / '.join(priced)}；"
                "其余国家需先开 pay_price_first，金额由 Stripe 实时返回"),
    ]


COMMON_FIELDS = {
    "account": {"name": "account_id", "label": "账号", "type": "account", "hint": "从账号库选择，或稍后手动填 session"},
    "card": {"name": "card_id", "label": "支付卡", "type": "card", "hint": "从卡库选择"},
}


def _account_card_fields() -> list[dict[str, Any]]:
    return [
        dict(COMMON_FIELDS["account"]),
        dict(COMMON_FIELDS["card"]),
        {"name": "bill_name", "label": "持卡人姓名", "type": "text", "default": "",
         "hint": "留空则按账单国家随机生成（如 JUAN DELA CRUZ），不会传空值给上游"},
    ]


DOMAINS: dict[str, DomainSpec] = {}


def _register(spec: DomainSpec) -> None:
    DOMAINS[spec.key] = spec


_register(DomainSpec(
    key="subscribe",
    title="订阅充值 PLUS / GO",
    queue="payment",
    processor="redeem_processor/oaics_processor.py",
    plan_type="subscribe",
    description=("个人版订阅充值：refresh + Sentinel → 建单 → 免税账单 → "
                 "提交卡 → approve → 轮询。PLUS 仅 PH，GO 支持 PH/EG。"),
    fields=[
        _select("subscribe_plan", "订阅套餐", [
            {"value": "plus", "label": "PLUS 个人版（PH ₱982.14）"},
            {"value": "go", "label": "GO 入门版（PH ₱267.86 / EG E£192.98）"},
            {"value": "pro20", "label": "PRO 20x（free 账号直接订阅，需开价格优先）"},
        ], "plus", "PLUS 仅 PH，GO 支持 PH/EG；PRO 20x 无价格表，走价格优先按实时金额下单"),
        _select("billing_country", "账单国家", [
            {"value": "ph", "label": "菲律宾 PH（PHP 计价）"},
            {"value": "eg", "label": "埃及 EG（EGP 计价，仅 GO）"},
            {"value": "jp", "label": "日本 JP（JPY，需开价格优先）"},
            {"value": "ca", "label": "加拿大 CA（CAD，需开价格优先）"},
            {"value": "auto", "label": "自动（按出口 IP 所在国家）"},
        ], "ph", "代理出口国家需与账单国家一致；JP/CA 需先开启 pay_price_first"),
        *_account_card_fields(),
    ],
    build=build_subscribe,
    guard=guard_subscribe,
))

_register(DomainSpec(
    key="business",
    title="Business 团队版",
    queue="payment",
    processor="redeem_processor/oaics_processor.py",
    plan_type="business",
    description="chatgptteamplan 建单 → 折扣与席位 → DPR 兜底全链路。2 标准席位的实付约 ₱2,900。",
    fields=[
        _select("billing_country", "账单国家", [
            {"value": "ph", "label": "菲律宾 PH（145,000/标准席位 分）"},
            {"value": "eg", "label": "埃及 EG（115,000/标准席位 分）"},
            {"value": "cl", "label": "智利 CL（21,600/标准席位 分）"},
            {"value": "jp", "label": "日本 JP（3,850/标准席位 = ¥3,850 月付）"},
            {"value": "auto", "label": "自动（按出口 IP 所在国家）"},
        ], "ph", "授权金额 = 标准席位×单价 + 高级席位×5×单价"),
        _number("business_standard_seats", "标准席位", 2, 1, 200, 1),
        _number("business_premium_seats", "高级席位", 0, 0, 200, 1),
        *_account_card_fields(),
    ],
    build=build_business,
    guard=guard_business,
))

_register(DomainSpec(
    key="codex_credit",
    title="Codex 额度充值",
    queue="codex",
    processor="codex/codex_credit_processor.py",
    plan_type="codex_credit",
    description="credits 纯协议充值，金额双端点校验（Stripe due 与站点 live_amount 必须同时等于授权额）。",
    fields=[
        _number("credit_quantity", "Credits 数量", 250, CODEX_QUANTITY_MIN, CODEX_QUANTITY_MAX,
                CODEX_QUANTITY_STEP, "必须是 250 的整数倍；授权额 = 数量 × ₱2.26"),
        _select("billing_country", "账单国家",
                [{"value": "ph", "label": "菲律宾 PH（PHP 计价）"}], "ph"),
        _select("authorized_currency", "计价币种",
                [{"value": "PHP", "label": "PHP（226 分/credit）"}], "PHP"),
        *_account_card_fields(),
    ],
    build=build_codex,
    guard=guard_codex,
))

for _key, _title, _desc in (    ("upgrade_pro5", "升级 PRO 5x", "现有 PLUS/GO 个人订阅升级到 Pro 5x（chatgptprolite），Stripe 差价账单 + approve。"),
    ("upgrade_pro20", "升级 PRO 20x", "升级到 Pro 20x（chatgptpro），差价按实时 preview 计算。"),
    ("upgrade_promax", "升级 PRO MAX", "升级到 Pro Max，金额最高，务必确认实时差价。"),
):
    _register(DomainSpec(
        key=_key,
        title=_title,
        queue="upgrade",
        processor="upgrade/upgrade_processor.py",
        plan_type=_key,
        description=_desc,
        fields=_upgrade_fields(_key) + _account_card_fields(),
        build=make_upgrade_builder(_key),
        guard=make_upgrade_guard(_key),
    ))


def build_register(params: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    """注册域不走支付处理器契约，交给 /opt/turb-register 的注册链路。

    driver 决定用哪种注册方式，由 turb 侧的 REGISTRATION_DRIVER 定义：
      protocol    纯协议（curl_cffi），无需浏览器，但最容易被风控
      cloak       CloakBrowser 反检测 Chromium（推荐）
      roxy        RoxyBrowser 指纹浏览器（需本地 GUI 客户端）
      browser_use / skyvern   云端浏览器（需 API Key）

    这里曾经写死 "protocol"，导致 turb 侧无论怎么配都被压回纯协议。
    """
    driver = str(params.get("driver") or "").strip() or DEFAULT_REGISTER_DRIVER
    payload = {
        "task_id": ctx["task_id"],
        "count": int(params.get("count") or 1),
        "email_source": str(params.get("email_source") or ""),
        "register_name": str(params.get("register_name") or ""),
        "driver": driver,
    }

    # 出口模式与注册驱动相互独立：
    #   dynamic = 老路子，交给注册子系统从动态住宅池现取（ProxyApi/ProxyGateway/proxyhub）
    #   static  = 静态 socks5 专线，账号与 IP 一对一，且后续支付沿用同一 IP
    # 两种模式并存、按任务独立；static 下池不可用会明确失败，绝不静默退回动态池。
    ip_mode = str(params.get("ip_mode") or "dynamic").strip().lower()
    if ip_mode not in ("dynamic", "static"):
        ip_mode = "dynamic"
    payload["ip_mode"] = ip_mode
    if ip_mode == "static":
        settings: dict[str, str] = ctx.get("settings") or {}
        store = ctx.get("store")
        if not static_ip.enabled(settings):
            payload["static_proxy_error"] = (
                "选了静态 socks5 专线，但总开关没开（设置项 static_ip_enabled=0）。"
                "先在设置里配好池并把开关设为 1，避免误用动态出口。")
        else:
            usage = store.count_bindings_by_host() if store is not None else {}
            # 出口代理页手动添加的静态出口也参与分配（优先于文本框里的）
            extra_entries = ctx.get("static_entries") or []
            count = max(1, int(payload.get("count") or 1))
            picked: list[str] = []
            used: set[str] = set()
            for _ in range(count):
                entry, _note = static_ip.allocate(settings, usage, exclude=used,
                                                  extra_entries=extra_entries,
                                                  exclusive=True)
                if entry is None:
                    break
                picked.append(entry.url)
                used.add(entry.key)
                usage[entry.key] = usage.get(entry.key, 0) + 1
            if not picked:
                payload["static_proxy_error"] = (
                    "静态 socks5 池里没有未使用过的出口（专线不复用，用掉即销）。"
                    "请到「出口代理」页补充新的静态 IP，或把 count 调到池子剩余数量以内。")
            elif len(picked) < count:
                # 专线一账号一 IP：不够就整单拒绝，不做部分分配（否则剩下的会静默复用）
                payload["static_proxy_error"] = (
                    f"静态池只有 {len(picked)} 条未使用的出口，不够 {count} 个账号。"
                    "专线不复用，请补充静态 IP 或把注册数量降到池子剩余量以内。")
            else:
                payload["proxy_list"] = picked
                payload["proxy"] = picked[0]
                payload["static_proxy_note"] = f"{len(used)} 个独立出口 / {count} 个账号"
    return payload


def guard_register(params: dict[str, Any]) -> str:
    try:
        count = int(params.get("count") or 1)
    except (TypeError, ValueError):
        return "注册数量必须是数字"
    if count < 1 or count > 100:
        return "单次注册数量 1–100（批次内按 2 路并发自动排队执行）"
    ip_mode = str(params.get("ip_mode") or "dynamic").strip().lower()
    if ip_mode not in ("dynamic", "static"):
        return f"未知的出口模式 {ip_mode}，只支持 dynamic / static"
    return ""


_register(DomainSpec(
    key="register",
    title="注册 ChatGPT 账号",
    queue="register",
    processor="app/register_adapter.py",
    plan_type="register",
    description=("调用 turp（turb-gpt-free-register）的注册链路：领邮箱 → OAuth → "
                 "收验证码 → 建号 → 拿 accessToken，成功后自动写入账号库。"
                 "可选 CloakBrowser 反检测浏览器或纯协议驱动。需要邮箱素材与可用出口。"),
    fields=[
        _number("count", "注册数量", 1, 1, 100, 1,
                "设好数量即自动排队：批次内保持 2 路并发跑完，无需分批提交"),
        _select("email_source", "邮箱来源", [
            {"value": "", "label": "跟随项目配置（.env 的 EMAIL_SOURCE）"},
            {"value": "outlook", "label": "Outlook 邮箱池（email----密码----clientId----refreshToken）"},
            {"value": "generic_api", "label": "接码 API 邮箱（email----code_url）"},
            {"value": "imap", "label": "IMAP 邮箱（email----imap密码）"},
            {"value": "cloudmail", "label": "CloudMail"},
            {"value": "remail", "label": "Remail"},
        ], "", "素材文件放在 /opt/turb-register/ 下"),
        _select("driver", "注册驱动", [
            {"value": "cloak", "label": "CloakBrowser（反检测 Chromium，免费版仅 1 并发）"},
            {"value": "camoufox", "label": "Camoufox（反检测 Firefox，免费且无并发限制）"},
            {"value": "protocol", "label": "纯协议 curl_cffi（快，但容易被风控）"},
        ], DEFAULT_REGISTER_DRIVER,
            "camoufox 与 cloak 走同一套注册流程，只是内核不同；"
            "要并发注册请选 camoufox（Cloak 免费版同时只允许一个会话）"),
        _select("ip_mode", "出口模式", [
            {"value": "dynamic", "label": "动态住宅池（原有模式，每次现取）"},
            {"value": "static", "label": "静态 socks5 专线（账号与 IP 一对一）"},
        ], "dynamic",
            "两种模式并存、按任务独立：拉专线的账号记录绑定 IP 且后续支付沿用；"
            "动态模式的账号行为完全不变"),
        {"name": "register_name", "label": "显示名称", "type": "text", "default": "",
         "hint": "留空由注册链路自动生成（仅字母与空格）"},
    ],
    build=build_register,
    guard=guard_register,
))


def domain_catalog() -> list[dict[str, Any]]:
    return [spec.to_dict() for spec in DOMAINS.values()]


def authorize_preview(domain: str, params: dict[str, Any]) -> dict[str, Any]:
    spec = DOMAINS.get(domain)
    if not spec:
        return {"ok": False, "error": f"未知业务域: {domain}"}
    error = spec.guard(params) if spec.guard else ""
    if error:
        return {"ok": False, "error": error}

    country = (params.get("billing_country") or "ph").lower()

    if spec.queue == "register":
        # 注册不涉及支付金额，也不走 authorize 护栏；前端选域时会来问一次预估，
        # 这里明确返回「不适用」，而不是让它落到升级域查表里 KeyError。
        return {"ok": True, "minor": 0, "currency": "PHP", "display": "不适用（注册不涉及支付）",
                "country": country.upper(), "plan_api": "register"}

    if country == "auto":
        # 自动国家的币种与金额要等出口分配完才知道，这里不做虚假报价：
        # 明确返回「待定」，避免前端展示一个与实际授权不一致的小数。
        return {"ok": True, "minor": 0, "currency": "", "country": "AUTO", "pending": True,
                "display": "账单国家自动：按分配到的出口所在国家（PH 菲律宾 PHP / EG 埃及 EGP / "
                           "CL 智利 CLP）实时计算，提交后以任务详情的授权金额为准",
                "plan_api": params.get("plan_api") or ""}

    if domain == "subscribe":
        plan = (params.get("subscribe_plan") or "plus").lower()
        # SUBSCRIBE_PRICE_TABLE_FIRST：只要这个套餐对该国有明确价格，
        # 就必须用它报价 —— 否则会掉进下面的「价格优先 pending」短路，
        # 返回 minor=0，控制台拿 0 开卡，开出来只有 open_card_extra_usd 的
        # 那 10U（实测 1570 JPY），支付必被发卡行拒成 card_velocity_exceeded。
        _tbl = SUBSCRIBE_NET_MINOR.get(plan) or {}
        if country in EXTRA_CURRENCY and country not in SUBSCRIBE_CURRENCY \
                and country not in _tbl:
            # 价格优先国家：没有价格表，报价要等处理器建单后才知道
            return {"ok": True, "minor": 0, "currency": EXTRA_CURRENCY[country],
                    "country": country.upper(), "pending": True,
                    "display": (f"{country.upper()} 走价格优先：金额由 Stripe 结账会话实时返回，"
                                f"币种 {EXTRA_CURRENCY[country]}，提交后以任务详情的授权金额为准"),
                    "plan_api": SUBSCRIBE_PLAN_API.get(plan, plan)}
        minor = subscribe_authorized(plan, country)
        currency = (SUBSCRIBE_CURRENCY.get(country)
                    or EXTRA_CURRENCY.get(country) or "PHP")
        plan_api = SUBSCRIBE_PLAN_API.get(plan, plan)
    elif domain == "business":
        standard = int(params.get("business_standard_seats") or 0)
        premium = int(params.get("business_premium_seats") or 0)
        minor = business_authorized(country, standard, premium)
        currency = BUSINESS_CURRENCY.get(country, "PHP")
        plan_api = "business"
    elif domain == "codex_credit":
        minor = codex_authorized(int(params.get("credit_quantity") or 0),
                                 (params.get("authorized_currency") or "PHP").upper())
        currency = (params.get("authorized_currency") or "PHP").upper()
        plan_api = "codex_credit"
    elif domain in UPGRADE_PLAN_API:
        table = UPGRADE_PLAN_NET_MINOR.get(country) or {}
        if domain not in table:
            if country in EXTRA_CURRENCY:
                # 价格优先国家：差价要等建单后才知道，这里不做虚假报价
                return {"ok": True, "minor": 0, "currency": EXTRA_CURRENCY[country],
                        "country": country.upper(), "pending": True,
                        "display": (f"{country.upper()} 走价格优先：升级差价由 Stripe "
                                    f"preview 实时返回，提交后以任务详情的授权金额为准"),
                        "plan_api": UPGRADE_PLAN_API[domain]}
            return {"ok": False, "error": f"{domain} 不支持的国家 {country}"}
        minor = table[domain]
        # CA/JP 等价格优先国家不在 BUSINESS_CURRENCY 里，直接 .get(...,"PHP")
        # 会把币种错标成比索 —— 开卡额度按 PHP 算，只有 3 美元量级，支付必失败。
        currency = (EXTRA_CURRENCY.get(country)
                    or BUSINESS_CURRENCY.get(country, "PHP"))
        plan_api = UPGRADE_PLAN_API[domain]
    else:
        # 以前这里直接按升级域查表，任何新增业务域都会 KeyError 打成 500。
        # 现在显式兜底，返回可读错误而不是让接口崩掉。
        return {"ok": False,
                "error": f"业务域 {domain} 尚未实现金额预估，请补齐 authorize_preview 分支"}

    zero_decimal = currency in {"CLP", "JPY", "KRW", "VND"}
    display = f"{minor:,} {currency}" if zero_decimal else f"{minor / 100:,.2f} {currency}"
    return {"ok": True, "minor": minor, "currency": currency, "display": display,
            "country": country.upper(), "plan_api": plan_api}
