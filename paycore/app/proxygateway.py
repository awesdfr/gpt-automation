"""ProxyGateway 动态住宅代理客户端。

两个控制面：

1. 网关面（账密 / 提取）：`<user>-loc-<CC>-sid-<sid>-minute-<N>` 形式的用户名，
   直连 `gateway_host:gateway_port`；提取接口 `/gen`、切链 `/change`、释放 `/clean`
   挂在提取服务器（默认 `usdata.adv.proxygateway.com:9090`）上。
2. 开放 API 面：`https://proxygateway.com/api/...`，用 `X-Dev-Token` 鉴权，
   且要求调用方源 IP 在 Dev IP 白名单内。

只依赖 httpx。所有方法都把上游错误归一化成结构化的 dict，不抛业务异常给调用方，
唯一的例外是 `ProxyError`（网络层不可达时）。
"""
from __future__ import annotations

import json
import os
import random
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode

import httpx

DEFAULT_API_BASE = "https://www.proxygateway.com"
DEFAULT_GATEWAY_HOST = "usdata.adv.proxygateway.com"
DEFAULT_GATEWAY_PORT = 4104
DEFAULT_EXTRACT_BASE = "http://usdata.adv.proxygateway.com:9090"
DEFAULT_PLAN = "advanced_traffic"

# 用户名段：`<base>-loc-PH-sid-123456-minute-5`，各段均可选（除基础用户名）。
_SEG_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


class ProxyError(RuntimeError):
    """网关不可达或凭据被拒。"""


@dataclass
class ProxyEndpoint:
    """一条可直接喂给处理器的出口。"""

    url: str
    host: str
    port: int
    username: str
    password: str
    country: str = ""
    city: str = ""
    sid: str = ""
    sticky_minutes: int = 0
    source: str = "userpass"          # userpass | extract | manual
    label: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    def masked(self) -> str:
        """脱敏展示形式，日志与前端列表用。"""
        return f"http://{self.username}:***@{self.host}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        data = dict(self.__dict__)
        data["url"] = self.masked()
        return data


def _now() -> float:
    return time.time()


class ProxyGatewayClient:
    def __init__(
        self,
        *,
        gateway_host: str = DEFAULT_GATEWAY_HOST,
        gateway_port: int = DEFAULT_GATEWAY_PORT,
        username: str = "",
        password: str = "",
        dev_token: str = "",
        api_base: str = DEFAULT_API_BASE,
        extract_base: str = DEFAULT_EXTRACT_BASE,
        plan: str = DEFAULT_PLAN,
        protocol: str = "http",
        timeout: float = 25.0,
    ) -> None:
        self.gateway_host = gateway_host.strip() or DEFAULT_GATEWAY_HOST
        self.gateway_port = int(gateway_port or DEFAULT_GATEWAY_PORT)
        self.username = username.strip()
        self.password = password
        self.dev_token = dev_token.strip()
        self.api_base = (api_base or DEFAULT_API_BASE).rstrip("/")
        # 裸域会 301 到 www，直接归一，省掉一次跳转与随跳转丢失的鉴权头
        if self.api_base == "https://proxygateway.com":
            self.api_base = DEFAULT_API_BASE
        self.extract_base = (extract_base or DEFAULT_EXTRACT_BASE).rstrip("/")
        self.plan = plan or DEFAULT_PLAN
        self.protocol = (protocol or "http").lower()
        self.timeout = timeout

    # ------------------------------------------------------------------ 构造
    @staticmethod
    def new_sid() -> str:
        return str(random.randint(1000000, 9999999))

    def build_username(
        self,
        *,
        country: str | None = None,
        state: str | None = None,
        city: str | None = None,
        sid: str | None = None,
        sticky_minutes: int | None = None,
        rotate: bool = False,
        extra: dict[str, str] | None = None,
    ) -> str:
        """按供应商的段式语法拼用户名。

        `rotate=True` 表示不粘会话（每次请求换出口）；否则必须带 `sid`，
        并可选 `minute-<N>` 指定粘性时长。
        """
        if not self.username:
            raise ProxyError("未配置基础用户名")
        parts = [self.username]
        if country:
            parts += ["loc", country.upper()]
        if state:
            parts += ["state", str(state)]
        if city:
            parts += ["city", str(city)]
        if not rotate:
            parts += ["sid", str(sid or self.new_sid())]
            if sticky_minutes:
                parts += ["minute", str(int(sticky_minutes))]
        for key, value in (extra or {}).items():
            if value in (None, ""):
                continue
            parts += [str(key), str(value)]
        return "-".join(parts)

    def endpoint(
        self,
        *,
        country: str = "PH",
        state: str | None = None,
        city: str | None = None,
        sid: str | None = None,
        sticky_minutes: int | None = 5,
        rotate: bool = False,
        label: str = "",
    ) -> ProxyEndpoint:
        use_sid = "" if rotate else str(sid or self.new_sid())
        user = self.build_username(country=country, state=state, city=city,
                                   sid=use_sid, sticky_minutes=sticky_minutes,
                                   rotate=rotate)
        url = (f"{self.protocol}://{quote(user, safe='-_.')}:"
               f"{quote(self.password, safe='')}@{self.gateway_host}:{self.gateway_port}")
        return ProxyEndpoint(
            url=url, host=self.gateway_host, port=self.gateway_port,
            username=user, password=self.password,
            country=(country or "").upper(), city=city or "",
            sid=use_sid, sticky_minutes=0 if rotate else int(sticky_minutes or 0),
            source="userpass", label=label or f"{country or ''} 粘性出口",
        )

    # ------------------------------------------------------------------ HTTP
    def _api_post(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.dev_token:
            return {"code": 401, "message": "未配置 Dev Token", "error": "dev_token_missing"}
        headers = {"X-Dev-Token": self.dev_token, "Content-Type": "application/json"}
        try:
            resp = httpx.post(f"{self.api_base}{path}", headers=headers,
                              content=json.dumps(body or {}), timeout=self.timeout,
                              follow_redirects=True)
            if resp.history:
                # 跳转后要保留 X-Dev-Token（httpx 会带上，但跨域跳转会被剥掉）
                resp = httpx.post(resp.url, headers=headers,
                                  content=json.dumps(body or {}), timeout=self.timeout)
        except httpx.HTTPError as exc:
            return {"code": -1, "message": f"网络错误: {exc}", "error": "network"}
        try:
            data = resp.json()
        except ValueError:
            return {"code": resp.status_code, "message": resp.text[:300], "error": "bad_response"}
        if isinstance(data, dict):
            data.setdefault("http_status", resp.status_code)
            return data
        return {"code": resp.status_code, "data": data}

    def _extract_get(self, path: str, params: dict[str, Any]) -> dict[str, Any]:
        try:
            resp = httpx.get(f"{self.extract_base}{path}", params=params,
                             timeout=self.timeout,
                             headers={"Accept": "*/*"})
        except httpx.HTTPError as exc:
            return {"ok": False, "error": f"网络错误: {exc}", "raw": ""}
        text = resp.text or ""
        if resp.status_code != 200:
            return {"ok": False, "error": f"HTTP {resp.status_code}: {text[:200]}", "raw": text}
        return {"ok": True, "raw": text}

    # -------------------------------------------------------- 开放 API 封装
    def usage(self) -> dict[str, Any]:
        """高级动态住宅用量摘要。"""
        data = self._api_post("/api/plan/advanced_traffic", {})
        payload = data.get("data") if isinstance(data.get("data"), dict) else {}
        def g(key: str) -> int:
            try:
                return int(payload.get(key) or 0)
            except (TypeError, ValueError):
                return 0
        return {
            "ok": data.get("code") == 0,
            "code": data.get("code"),
            "message": data.get("message") or data.get("error") or "",
            "remaining_bytes": g("remaining_bytes"),
            "purchase_bytes": g("cumulative_purchase_bytes"),
            "usage_bytes": g("cumulative_usage_bytes"),
            "enterprise_remaining_bytes": g("enterprise_remaining_bytes"),
            "expiration_time": payload.get("expiration_time"),
            "raw": data,
        }

    def userpass_list(self, page: int = 1, page_size: int = 50) -> dict[str, Any]:
        return self._api_post("/api/userpass/list", {"page": page, "page_size": page_size,
                                                     "plan_name": self.plan})

    def userpass_autoadd(self, max_usage_bytes: int = 0) -> dict[str, Any]:
        return self._api_post("/api/userpass/autoadd",
                              {"plan_name": self.plan, "max_usage_bytes": max_usage_bytes})

    def userpass_status(self, record_id: int, status: int) -> dict[str, Any]:
        return self._api_post("/api/userpass/status", {"id": int(record_id), "status": int(status)})

    def userpass_delete(self, record_id: int) -> dict[str, Any]:
        return self._api_post("/api/userpass/delete", {"id": int(record_id)})

    def whitelist_list(self, page: int = 1, page_size: int = 50) -> dict[str, Any]:
        return self._api_post("/api/whitelist/list", {"page": page, "page_size": page_size,
                                                      "plan_name": self.plan})

    def whitelist_add(self, ip: str, remark: str = "") -> dict[str, Any]:
        return self._api_post("/api/whitelist/add",
                              {"ip": ip, "plan_name": self.plan, "remark": remark})

    def whitelist_status(self, record_id: int, status: int) -> dict[str, Any]:
        return self._api_post("/api/whitelist/status", {"id": int(record_id), "status": int(status)})

    def whitelist_delete(self, record_id: int) -> dict[str, Any]:
        return self._api_post("/api/whitelist/delete", {"id": int(record_id)})

    def sub_account_list(self, page: int = 1, page_size: int = 50) -> dict[str, Any]:
        return self._api_post("/api/sub_account/list", {"page": page, "page_size": page_size})

    def sub_account_create(self) -> dict[str, Any]:
        return self._api_post("/api/sub_account/create", {})

    def traffic_transfer(self, to_email: str, mb: int, source: str = "personal",
                         remark: str = "") -> dict[str, Any]:
        return self._api_post("/api/sub_account/traffic/transfer",
                              {"to_email": to_email, "source": source,
                               "mb_bytes": int(mb), "remark": remark})

    # ------------------------------------------------------------- 网关面
    def gen_ips(self, *, count: int = 1, country: str | None = None,
                state: str | None = None, city: str | None = None,
                fmt: str = "txt", split: str = "\\r\\n",
                sid: str | None = None, sticky_minutes: int | None = None) -> dict[str, Any]:
        """提取出口 IP:PORT 列表（需要源 IP 已在白名单）。"""
        params: dict[str, Any] = {
            "plan_name": self.plan,
            "count": int(count),
            "format": fmt,
            "split": split,
        }
        if country:
            params["country"] = country.upper()
        if state:
            params["state"] = state
        if city:
            params["city"] = city
        if sid:
            params["sid"] = sid
        if sticky_minutes:
            params["minute"] = int(sticky_minutes)
        result = self._extract_get("/gen", params)
        if not result["ok"]:
            return result
        raw = (result["raw"] or "").strip()
        items: list[str] = []
        for token in re.split(r"[\s,;]+", raw):
            token = token.strip()
            if not token:
                continue
            if ":" in token and not token.startswith("<"):
                items.append(token)
            elif fmt == "json":
                pass
        return {"ok": True, "raw": raw, "items": items}

    def change_ip(self, ip: str, port: int) -> dict[str, Any]:
        """对某条已提取的出口换 IP（保持端口不变）。"""
        return self._extract_get_on(ip, "/change", {"port": int(port), "plan_name": self.plan})

    def clean_port(self, ip: str, port: int) -> dict[str, Any]:
        """释放某条已提取的端口。"""
        return self._extract_get_on(ip, "/clean", {"port": int(port), "plan_name": self.plan})

    def _extract_get_on(self, host: str, path: str, params: dict[str, Any]) -> dict[str, Any]:
        url = f"http://{host}:9090{path}?{urlencode(params)}"
        try:
            resp = httpx.get(url, timeout=self.timeout)
        except httpx.HTTPError as exc:
            return {"ok": False, "error": f"网络错误: {exc}", "raw": ""}
        return {"ok": resp.status_code == 200, "raw": resp.text[:300],
                "http_status": resp.status_code}


# ------------------------------------------------------------------ 出口探测
# 先走明文 HTTP：住宅网关对 CONNECT 的偶发 500 明显多于明文请求，而 ipinfo
# 两个端点都能给出同一份地域信息。
IP_ECHO_URLS = (
    "http://ipinfo.io/json",
    "https://ipinfo.io/json",
    "https://api.ipify.org?format=json",
)


def probe_proxy(url: str, *, timeout: float = 20.0, attempts: int = 2,
                url_hint: str = "") -> dict[str, Any]:
    """通过给定出口请求 IP 回显服务，返回出口 IP / 地区 / 延迟。

    网关侧对"同一账号短时间内的密集会话"比较敏感（实测连续快速建会话会连续返回
    HTTP 500），所以这里刻意放慢：目标之间 0.3s、轮次之间 1.5s，并只重试 2 轮。
    """
    started = _now()
    errors: list[str] = []
    targets = ([url_hint] if url_hint else []) + list(IP_ECHO_URLS)
    for attempt in range(max(1, attempts)):
        for index, target in enumerate(targets):
            if index:
                time.sleep(0.3)
            try:
                with httpx.Client(proxy=url, timeout=timeout, follow_redirects=True) as client:
                    resp = client.get(target)
                if resp.status_code >= 400:
                    errors.append(f"{resp.status_code} {target}")
                    continue
                latency = int((_now() - started) * 1000)
                info: dict[str, Any] = {}
                try:
                    info = resp.json()
                except ValueError:
                    info = {"ip": (resp.text or "").strip()[:64]}
                ip = info.get("ip") or info.get("query") or ""
                if not ip:
                    errors.append(f"empty-body {target}")
                    continue
                return {
                    "ok": True,
                    "ip": ip,
                    "country": (info.get("country") or "").upper(),
                    "region": info.get("region") or "",
                    "city": info.get("city") or "",
                    "org": info.get("org") or info.get("isp") or "",
                    "timezone": info.get("timezone") or "",
                    "latency_ms": latency,
                    "attempts": attempt + 1,
                    "raw": info,
                }
            except Exception as exc:  # noqa: BLE001 - 探测面需要吞掉全部网络异常
                errors.append(f"{type(exc).__name__}: {str(exc)[:80]}")
        if attempt < attempts - 1:
            time.sleep(1.5)
    return {"ok": False, "ip": "", "error": " | ".join(errors[-4:]) or "unknown",
            "latency_ms": int((_now() - started) * 1000), "attempts": max(1, attempts)}


def probe_direct(*, timeout: float = 15.0) -> dict[str, Any]:
    """不带代理的本机出口，用于确认白名单与网络可达性。"""
    started = _now()
    last = ""
    for target in IP_ECHO_URLS:
        try:
            resp = httpx.get(target, timeout=timeout)
            info = resp.json()
            return {"ok": True, "ip": info.get("ip") or "", "country": (info.get("country") or "").upper(),
                    "city": info.get("city") or "", "org": info.get("org") or "",
                    "latency_ms": int((_now() - started) * 1000)}
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {exc}"
    return {"ok": False, "ip": "", "error": last}


def client_from_settings(settings: dict[str, str]) -> ProxyGatewayClient:
    """从设置字典（数据库 settings 表）构造客户端。"""
    return ProxyGatewayClient(
        gateway_host=settings.get("pgw_gateway_host") or DEFAULT_GATEWAY_HOST,
        gateway_port=int(settings.get("pgw_gateway_port") or DEFAULT_GATEWAY_PORT),
        username=settings.get("pgw_username") or "",
        password=settings.get("pgw_password") or "",
        dev_token=settings.get("pgw_dev_token") or "",
        api_base=settings.get("pgw_api_base") or DEFAULT_API_BASE,
        extract_base=settings.get("pgw_extract_base") or DEFAULT_EXTRACT_BASE,
        plan=settings.get("pgw_plan") or DEFAULT_PLAN,
        protocol=settings.get("pgw_protocol") or "http",
    )


def env_defaults() -> dict[str, str]:
    """允许用环境变量预置供应商凭据，便于 systemd 注入。"""
    keys = {
        "pgw_gateway_host": "PROXYGATEWAY_GATEWAY_HOST",
        "pgw_gateway_port": "PROXYGATEWAY_GATEWAY_PORT",
        "pgw_username": "PROXYGATEWAY_USERNAME",
        "pgw_password": "PROXYGATEWAY_PASSWORD",
        "pgw_dev_token": "PROXYGATEWAY_DEV_TOKEN",
        "pgw_plan": "PROXYGATEWAY_PLAN",
    }
    out: dict[str, str] = {}
    for field_name, env_name in keys.items():
        value = os.environ.get(env_name)
        if value:
            out[field_name] = value
    return out
