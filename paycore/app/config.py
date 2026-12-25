"""运行时路径与默认设置。

部署根目录默认 `/opt/paycore`，可用 `PAYCORE_HOME` 覆盖（本地开发用）。
"""
from __future__ import annotations

import os
from pathlib import Path

HOME = Path(os.environ.get("PAYCORE_HOME") or "/opt/paycore")
APP_DIR = Path(__file__).resolve().parent
CONSOLE_DIR = APP_DIR.parent
MODULES_DIR = Path(os.environ.get("PAYCORE_MODULES") or (HOME / "modules"))
DATA_DIR = Path(os.environ.get("PAYCORE_DATA") or (HOME / "data"))
LOGS_DIR = Path(os.environ.get("PAYCORE_LOGS") or (HOME / "logs"))
RUN_DIR = Path(os.environ.get("PAYCORE_RUN") or (HOME / "run"))
STATIC_DIR = CONSOLE_DIR / "static"

DB_PATH = DATA_DIR / "paycore.db"
TASK_LOG_DIR = LOGS_DIR / "tasks"
JOURNAL_DIR = RUN_DIR / "journal"
HANDOFF_DIR = RUN_DIR / "handoff"
TIMING_DIR = RUN_DIR / "timing"
CAPTCHA_DIR = RUN_DIR / "config"
WORK_DIR = RUN_DIR / "work"

VERSION = "1.0.0"

# 模块搜索顺序：共享运行库优先，随后是各域目录。
MODULE_ORDER = ("shared", "redeem_processor", "codex", "upgrade", "business")

# 各域处理器的绝对路径
PROCESSORS = {
    "business": MODULES_DIR / "redeem_processor" / "oaics_processor.py",
    "codex_credit": MODULES_DIR / "codex" / "codex_credit_processor.py",
    "upgrade_pro5": MODULES_DIR / "upgrade" / "upgrade_processor.py",
    "upgrade_pro20": MODULES_DIR / "upgrade" / "upgrade_processor.py",
    "upgrade_promax": MODULES_DIR / "upgrade" / "upgrade_processor.py",
    # 注册账号：调用 /opt/turb-register 的注册链路（纯协议驱动）
    "register": APP_DIR / "register_adapter.py",
}

# 注册子系统（turp）位置，可由环境变量覆盖
TURB_ROOT = os.environ.get("TURB_ROOT", "/opt/turb-register")

# 只读 / 辅助 CLI（不产出 ProcessorResult，走通用命令通道）
CLI_TOOLS = {
    "query_codex": {
        "title": "Codex 额度查询（只读）",
        "path": MODULES_DIR / "codex_query" / "query_codex.py",
        "args": ["--session", "{session_file}"],
        "timeout": 180,
    },
    "redeem_pay": {
        "title": "订阅兑换（01 精简链路 CLI）",
        "path": MODULES_DIR / "redeem" / "redeem_pay.py",
        "args": ["--plan", "{plan}", "--region", "{region}", "--session", "{session_file}",
                 "--card", "{card}"],
        "timeout": 480,
    },
    "upgrade_pure": {
        "title": "订阅升级 CLI 单笔跑通",
        "path": MODULES_DIR / "upgrade" / "upgrade_pure.py",
        "args": ["--plan", "{plan}", "--session", "{session_file}", "--card", "{card}"],
        "timeout": 540,
    },
    "business_price": {
        "title": "Business 报价探测（只读）",
        "path": MODULES_DIR / "business" / "business_price.py",
        "args": ["--country", "{country}", "--standard", "{standard}", "--premium", "{premium}"],
        "timeout": 120,
    },
}

DEFAULT_SETTINGS: dict[str, str] = {
    # 调度
    "concurrency": "1",
    "task_timeout": "1800",
    "auto_proxy": "1",
    "default_country": "ph",
    "default_sticky_minutes": "5",
    "auto_rotate_on_fail": "0",
    # 出口池自愈：低于阈值时后台自动补一条并测活
    "proxy_autosupply": "1",
    "proxy_pool_min_healthy": "2",
    "proxy_supply_interval": "180",
    # ProxyGateway 网关（账密面）
    # 以下代理/卡台凭据默认留空：部署后由使用者在控制台「设置」或环境变量里填写自己的账号。
    "pgw_gateway_host": os.environ.get("PROXYGATEWAY_GATEWAY_HOST", ""),
    "pgw_gateway_port": os.environ.get("PROXYGATEWAY_GATEWAY_PORT", ""),
    "pgw_username": os.environ.get("PROXYGATEWAY_USERNAME", ""),
    "pgw_password": os.environ.get("PROXYGATEWAY_PASSWORD", ""),
    "pgw_dev_token": os.environ.get("PROXYGATEWAY_DEV_TOKEN", ""),
    "pgw_api_base": "https://proxygateway.com",
    "pgw_extract_base": "http://usdata.adv.proxygateway.com:9090",
    "pgw_plan": "advanced_traffic",
    "pgw_protocol": "http",
    # 每国家独立的取号接口：不同账号/额度分开时填这里，留空回退 proxyapi_api_url。
    # 接口里的 region= 参数会被替换成实际国家，所以同一套 URL 也能复用。
    "proxyapi_api_url_ph": "",
    "proxyapi_api_url_eg": "",
    "proxyapi_api_url_cl": "",
    # 判据参数（供处理器使用）
    "captcha_config_path": str(CAPTCHA_DIR / "config.json"),
    "processor_budget_seconds": "600",
    "upgrade_time_budget_seconds": "480",
    "settle_poll_seconds": "180",
    "captcha_api_key": "",
    "captcha_api_base": "",
    "proxy_timeout": "20",
    # 价格优先：1 = 先建单取真实应付、再按该金额开卡（支持任意国家，无需价格表）。
    # 0 = 沿用事前查表 + 开卡的旧链路。切换前务必先用小额单验证一次。
    "pay_price_first": "0",
    # 注册并发：CloakBrowser 免费版只允许 1 个并发会话，多开会互相抢同一个 profile
    # 并卡死到超时（实测 TASK-EXAMPLE）。买了 license 才往上调。
    "register_workers": "1",
    # 卡台（卡台 cardplatform 协议）；部署后请填写自己的卡台地址 / appKey / appSecret
    "card_base_url": os.environ.get("CARD_BASE_URL", ""),
    "card_app_key": os.environ.get("CARD_APP_KEY", ""),
    "card_app_secret": os.environ.get("CARD_APP_SECRET", ""),
    "card_type": "",
    "card_currency": "USD",
    "card_bill_currency": "USD",
    "card_use_time": "0",
    "card_mcc_group": "ecom",
    "card_active_days": "30",
    "card_company_rate": "0.01",
    # 开卡币种策略：usd = 先换算成结算币种再开卡（旧行为）；
    # billing = 刷卡币种直接用账单币种（PHP/EGP/CLP…），结算币种仍为 USD，
    # 汇率波动交给卡台 companyRate 预收（默认 1%，上限 3%），本端只留 card_extra_pct 余量。
    "card_charge_currency_mode": "usd",
    "card_extra_pct": "3",
    # 双签（卡台 2026-10-20 起）：off=旧协议；on=强制签名；auto=有私钥就签
    "card_sign_mode": "off",    "card_merchant_private_key": os.environ.get("CARD_MERCHANT_PRIVATE_KEY", ""),
    "card_private_key_path": os.environ.get("CARD_PRIVATE_KEY_PATH", ""),
    # 卡台异步回调（授权通知 + 开卡通知）
    "card_notify_enabled": "1",
    "card_notify_token": os.environ.get("CARD_NOTIFY_TOKEN", ""),
    "card_notify_allow_ips": os.environ.get("CARD_NOTIFY_ALLOW_IPS", ""),
    # 静态 socks5 专用通道：注册时一个账号绑一个固定出口，账号与 IP 一对一
    "static_ip_enabled": "0",
    "static_ip_scheme": "socks5h",
    "static_ip_file": os.environ.get("STATIC_IP_FILE", ""),
    "static_ip_pool": "",
    # 自动开卡：任务未选卡时按授权金额即时开卡（开卡真实扣费）
    "auto_open_card": "1",
    "open_card_dry_run": "0",
    "auto_open_card_buffer": "1",
    "open_card_extra_usd": "10",
    "fx_rate_mode": "auto",
    "fx_manual_php": "58.50",
    "fx_manual_egp": "48.50",
    "fx_manual_clp": "950.00",
    # 支付成功即销卡：下次任务重新开卡
    "auto_cancel_card_on_success": "1",
    # 白名单自愈：每次启动/执行前确保本机出口在白名单里
    "whitelist_self_heal": "0",
}

SENSITIVE_SETTING_KEYS = {
    "pgw_password", "pgw_dev_token", "admin_password_hash", "session_secret",
    "card_app_secret", "card_merchant_private_key", "card_notify_token",
}

# 一次性设置迁移：早期默认值与新业务规则冲突时强制校正一次，之后用户可自由修改。
SETTING_MIGRATIONS: dict[str, dict[str, str]] = {
    "v2_open_card_rules": {
        # 开卡币种跟随卡台实际结算币种（USD），额外加 10U，不再叠加百分比缓冲
        "card_currency": "USD",
        "card_bill_currency": "USD",
        "auto_open_card": "1",
        "auto_open_card_buffer": "1",
        "open_card_extra_usd": "10",
        "auto_cancel_card_on_success": "1",
        "fx_rate_mode": "auto",
    },
}


def ensure_dirs() -> None:
    for path in (HOME, MODULES_DIR, DATA_DIR, LOGS_DIR, RUN_DIR, STATIC_DIR,
                 TASK_LOG_DIR, JOURNAL_DIR, HANDOFF_DIR, TIMING_DIR, CAPTCHA_DIR, WORK_DIR):
        Path(path).mkdir(parents=True, exist_ok=True)


def module_path_string() -> str:
    parts = [str(MODULES_DIR / name) for name in MODULE_ORDER]
    return os.pathsep.join(parts)
