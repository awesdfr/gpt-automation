"""为共享运行库生成/维护 `config/config.json`。

两个用途：

1. 把 ProxyGateway 账密网关登记成 `proxyhub` 池 —— `proxy_prefetch._fresh_proxyhub()` 在没有
   提取 API URL 时会走"账密模板"分支（`username_template` + `password` + `host` +
   `port`），这正是 ProxyGateway 的接入形态；`_pool_options()` 只认
   `proxyhub / 1024 / b2proxy / novproxy` 四个 provider 名，复用 `proxyhub` 侵入最小。
2. 保留 `captcha.api_key` 等其他段 —— 多个处理器从
   `${DPR_MODULE_DIR}/../config/config.json` 读 2captcha key
   （`oaics_processor.py:522-524`、`codex_credit_processor.py:149-150`），
   所以写入必须是**合并且原子**的，不能整文件覆盖。
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from . import config


def config_path() -> Path:
    return config.MODULES_DIR / "config" / "config.json"


def read_config() -> dict:
    path = config_path()
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return {}


def build_pool(settings: dict[str, str], *, country: str = "", sticky_minutes: int = 0) -> dict:
    username = (settings.get("pgw_username") or "").strip()
    region = (country or settings.get("default_country") or "ph").strip().upper() or "PH"
    try:
        sticky = int(sticky_minutes or settings.get("default_sticky_minutes") or 5)
    except ValueError:
        sticky = 5
    template = f"{username}-loc-{region}-sid-{{session}}-minute-{sticky}"
    pool = {
        "type": (settings.get("pgw_protocol") or "http").lower(),
        "kind": "template",
        "pools": ["proxyhub"],
        "host": settings.get("pgw_gateway_host") or "",
        "port": int(settings.get("pgw_gateway_port") or 0),
        "username_template": template,
        "password": settings.get("pgw_password") or "",
        "session": "{session}",
        "sessTime": sticky,
        "timeout": int(settings.get("proxy_timeout") or 20),
    }
    # ProxyApi 才是 `outlet_provider` 指定的实时出口来源 ——
    # `scheduler._fresh_pay_proxy()` 读的就是它的 /gen 接口，支付任务真正跑的
    # 出口全部来自这里。若只登记 proxyhub，processor 换出口时永远只会去取
    # ProxyGateway，而那条线在 2026-10-15 已经连 trace 都不通（12006/12022 全 0），
    # 等于把重试机会一次次浪费在死端点上——现象就是风控换出口后立刻
    # transport URLError，再退化成 SENTINEL_UNAVAILABLE。
    proxyapi_api = str(settings.get("proxyapi_api_url") or "").strip()
    outlet = str(settings.get("outlet_provider") or "").strip().lower()
    if proxyapi_api:
        try:
            proxyapi_timeout = int(settings.get("proxyapi_timeout") or 20)
        except (TypeError, ValueError):
            proxyapi_timeout = 20
        pool["proxyapi"] = {"api_url": proxyapi_api, "timeout": proxyapi_timeout}
        if outlet == "proxyapi":
            # 只用 proxyapi：proxy_prefetch._pick_pool 是把 pools 里的项**交替**
            # 轮转选择的，把 proxyhub 留在列表里等于让一半的换出口机会撞死在死池上
            # （2026-10-15 实测 12006/12022 连 trace 都不通，现象就是换完出口
            #  立刻 transport URLError，再退化成 SENTINEL_UNAVAILABLE）。
            pool["pools"] = ["proxyapi"]
        else:
            pool["pools"] = ["proxyhub", "proxyapi"]
    return pool


def write_config(settings: dict[str, str], *, country: str = "",
                 sticky_minutes: int = 0) -> dict:
    """合并写入 proxy_pool（保留 captcha 等既有段），返回关键字段。"""
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = read_config()
    if not isinstance(payload, dict):
        payload = {}
    pool = build_pool(settings, country=country, sticky_minutes=sticky_minutes)
    payload["proxy_pool"] = pool

    captcha_key = (settings.get("captcha_api_key") or "").strip()
    captcha_base = (settings.get("captcha_api_base") or "").strip()
    if captcha_key or captcha_base:
        captcha = payload.get("captcha")
        if not isinstance(captcha, dict):
            captcha = {}
        if captcha_key:
            captcha["api_key"] = captcha_key
        if captcha_base:
            # 兼容 2captcha 协议的服务商（YesCaptcha / CapSolver / Anti-Captcha…）
            captcha["api_base"] = captcha_base.rstrip("/")
        else:
            captcha.pop("api_base", None)
        payload["captcha"] = captcha

    data = json.dumps(payload, ensure_ascii=False, indent=2)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".config-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return {"path": str(path), "pools": pool["pools"], "host": pool["host"],
            "port": pool["port"], "username_template": pool["username_template"],
            "captcha": bool(captcha_key) or bool(payload.get("captcha"))}


def pool_summary() -> dict:
    pool = (read_config().get("proxy_pool") or {})
    return {
        "username_template": pool.get("username_template", ""),
        "host": pool.get("host", ""),
        "port": pool.get("port", ""),
        "pools": pool.get("pools", []),
    }
