"""统一出口池：注册与支付共用同一份动态 IP 池。

现状问题：控制台有自己的出口表，turp 的 `.env` 里另写死一份 PROXY_POOL —— 两套池子
互不知情，一边失败另一边不知道。这里把池子收敛成**一个权威实现**：

* `lease()`  —— 按用途(target)与国家发一条出口，带租约期，避免并发抢占同一条；
* `report()` —— 使用者回灌成败，失败累计触发熔断与补货；
* `status()` —— 池子健康度、熔断状态，供界面与自检使用。

设计取舍（为了稳）：
1. 一条出口同一时刻只租给一个使用者（内存租约表 + TTL），避免注册与支付撞同一个 IP；
2. 失败不是立刻判死，而是累计计数；连续失败到阈值才熔断并触发补货；
3. 熔断只影响"新任务的取用"，不打断已在跑的任务；
4. 任何异常都不向外抛，取不到出口返回 None，由调用方决定降级策略。
"""
from __future__ import annotations

import re
import threading
import time
import urllib.parse
import urllib.request
from typing import Any

from . import config
from .db import Store
from .security import Cipher
from .proxygateway import ProxyEndpoint, client_from_settings, probe_proxy


class ProxyPool:
    def __init__(self, store: Store, cipher: Cipher) -> None:
        self.store = store
        self.cipher = cipher
        self._lock = threading.Lock()
        self._leases: dict[int, dict[str, Any]] = {}      # proxy_id -> lease 信息
        self._failures: dict[int, int] = {}               # proxy_id -> 连续失败次数
        self._breaker: dict[str, float] = {}              # target -> 熔断解除时间
        self._rr: dict[str, int] = {}                     # target -> 轮询游标
        self._last_supply = 0.0

    # ------------------------------------------------------------------ 工具
    def _country_of(self, country: str = "") -> str:
        return (country or self.store.get_setting("default_country", "ph") or "ph").upper()

    def _row_to_endpoint(self, row: dict[str, Any]) -> ProxyEndpoint | None:
        url = self.cipher.open(row.get("url_enc") or "")
        if not url:
            return None
        endpoint = ProxyEndpoint(
            url=url, host=row.get("host") or "", port=int(row.get("port") or 0),
            username=row.get("username") or "",
            password=self.cipher.open(row.get("password_enc") or ""),
            country=row.get("country") or "", city=row.get("city") or "",
            sid=row.get("sid") or "", sticky_minutes=int(row.get("sticky_minutes") or 0),
            source=row.get("kind") or "userpass", label=row.get("label") or "",
        )
        endpoint.meta["proxy_id"] = row.get("id")
        endpoint.meta["exit_ip"] = row.get("exit_ip") or ""
        return endpoint

    def _rows(self, country: str) -> list[dict[str, Any]]:
        # Filter after loading, so one large country pool cannot crowd every
        # other country out of the global candidate window.
        rows = self.store.usable_proxies(limit=1000)
        matched = [r for r in rows if (r.get("country") or "").upper() == country.upper()]
        return matched or rows

    def _reap(self) -> None:
        now = time.time()
        for pid, lease in list(self._leases.items()):
            if lease.get("until", 0) < now:
                self._leases.pop(pid, None)

    # ------------------------------------------------------------------ 熔断
    def breaker_open(self, target: str) -> dict[str, Any]:
        until = self._breaker.get(target, 0.0)
        if until > time.time():
            return {"open": True, "retry_after": int(until - time.time())}
        return {"open": False, "retry_after": 0}

    def trip_breaker(self, target: str, seconds: int) -> None:
        self._breaker[target] = time.time() + max(10, int(seconds))
        self.store.log_event("", f"出口池对 {target} 熔断 {seconds}s（连续失败触发）", "warn")

    # ------------------------------------------------------------------ 租约
    def lease(self, *, target: str = "payment", country: str = "",
              ttl: int = 300, prefer_id: int | None = None) -> dict[str, Any] | None:
        country = self._country_of(country)
        with self._lock:
            self._reap()
            if prefer_id:
                row = self.store.get_proxy(int(prefer_id))
                if row and row["id"] not in self._leases:
                    endpoint = self._row_to_endpoint(row)
                    if endpoint:
                        self._leases[row["id"]] = {"until": time.time() + ttl, "target": target,
                                                   "country": country, "at": time.time()}
                        return self._lease_payload(endpoint, row["id"], ttl)
            rows = self._rows(country)
            if not rows:
                return None
            start = self._rr.get(target, 0) % len(rows)
            self._rr[target] = start + 1
            for offset in range(len(rows)):
                row = rows[(start + offset) % len(rows)]
                if row["id"] in self._leases:
                    continue
                if row.get("status") == "dead":
                    continue
                endpoint = self._row_to_endpoint(row)
                if endpoint is None:
                    continue
                self._leases[row["id"]] = {"until": time.time() + ttl, "target": target,
                                           "country": country, "at": time.time()}
                return self._lease_payload(endpoint, row["id"], ttl)
            # 全被租出去了：返回一条最旧租约（宁可复用也别断供）
            oldest = min(self._leases.items(), key=lambda kv: kv[1].get("at", 0))[0]
            row = self.store.get_proxy(oldest)
            endpoint = self._row_to_endpoint(row) if row else None
            if endpoint:
                self._leases[oldest] = {"until": time.time() + ttl, "target": target,
                                        "country": country, "at": time.time()}
                return self._lease_payload(endpoint, oldest, ttl)
            return None

    def _lease_payload(self, endpoint: ProxyEndpoint, proxy_id: int, ttl: int) -> dict[str, Any]:
        return {
            "ok": True,
            "proxy_id": proxy_id,
            "url": endpoint.url,
            "http_url": endpoint.url.replace("socks5h://", "http://").replace("socks5://", "http://"),
            "masked": endpoint.masked(),
            "country": endpoint.country,
            "exit_ip": endpoint.meta.get("exit_ip", ""),
            "expires_in": ttl,
        }

    def release(self, proxy_id: int) -> None:
        with self._lock:
            self._leases.pop(int(proxy_id), None)

    # ------------------------------------------------------------------ 回灌
    def report(self, proxy_id: int, ok: bool, reason: str = "") -> dict[str, Any]:
        pid = int(proxy_id)
        if ok:
            self._failures.pop(pid, None)
            self.store.update_proxy(pid, status="healthy", last_error="", checked_at=time.time())
            return {"ok": True, "failures": 0}
        count = self._failures.get(pid, 0) + 1
        self._failures[pid] = count
        threshold = self._int_setting("pool_fail_threshold", 3)
        self.store.update_proxy(pid, last_error=str(reason)[:200], checked_at=time.time())
        self.store.log_event("", f"出口 #{pid} 使用失败（第 {count} 次）：{str(reason)[:80]}", "warn")
        if count >= threshold:
            self.store.update_proxy(pid, status="dead")
            self._failures.pop(pid, None)
            self.release(pid)
            self.store.log_event("", f"出口 #{pid} 连续失败 {count} 次，已剔除并触发补货", "warn")
            threading.Thread(target=self.ensure, kwargs={"minimum": self._int_setting("proxy_pool_min_healthy", 2)},
                             daemon=True).start()
        return {"ok": True, "failures": count, "dead": count >= threshold}

    # ------------------------------------------------------------------ 巡检
    def check(self, proxy_id: int) -> dict[str, Any]:
        row = self.store.get_proxy(int(proxy_id))
        if not row:
            return {"ok": False, "error": "not_found"}
        endpoint = self._row_to_endpoint(row)
        if endpoint is None:
            return {"ok": False, "error": "no_url"}
        result = probe_proxy(endpoint.url)
        if result.get("ok"):
            self.report(int(proxy_id), True)
            self.store.update_proxy(int(proxy_id), exit_ip=result.get("ip", ""),
                                    exit_country=result.get("country", ""),
                                    exit_org=result.get("org", ""),
                                    latency_ms=int(result.get("latency_ms") or 0))
        else:
            self.report(int(proxy_id), False, str(result.get("error") or "")[:120])
        return result

    def _fresh_proxyapi(self, country: str) -> ProxyEndpoint | None:
        """从 ProxyApi 取一条粘性出口（extract 模式，无账密，端口即会话）。

        与 ProxyGateway 的账密网关不是一回事：鉴权靠调用方公网 IP 白名单，取号打一个
        /gen 接口，返回 ``ip:port``。**端口唯一即粘性会话** —— 同一对 ip:port 在
        sessTime 窗口内固定落到同一个出口 IP，窗口外自动更换。sid 记端口号，
        排查时能从池记录直接对上是哪条会话。
        """
        api = (self.store.get_setting("proxyapi_api_url", "") or "").strip()
        if not api:
            return None
        parsed = urllib.parse.urlsplit(api)
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query = [(key, country.upper() if key.lower() == "region" else value)
                 for key, value in query]
        target = urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query)))

        timeout = self._int_setting("proxyapi_timeout", 20)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(
            target, headers={"User-Agent": "paycore-outlet/1", "Accept": "text/plain,*/*"})
        with opener.open(request, timeout=timeout) as response:
            body = response.read(4096).decode("utf-8", "replace")

        entry = ""
        for line in body.splitlines():
            item = line.strip()
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}", item):
                entry = item
                break
        if not entry:
            raise ValueError("取号返回里没有 ip:port：%s"
                             % body[:120].replace("\n", " ").replace("\r", ""))
        host, _, port_text = entry.rpartition(":")
        minutes = self._int_setting("proxyapi_sticky_minutes", 180)
        scheme = (self.store.get_setting("proxyapi_scheme", "http") or "http").strip()
        return ProxyEndpoint(
            url="%s://%s:%s" % (scheme, host, port_text),
            host=host, port=int(port_text), username="", password="",
            country=country.upper(), sid=port_text, sticky_minutes=minutes,
            source="extract", label="%s ProxyApi 粘性 %dm" % (country.upper(), minutes),
        )

    def ensure(self, *, minimum: int | None = None, country: str = "") -> dict[str, Any]:
        """补货：低于阈值就生成新出口（生成后立刻测活，失败也算占用名额避免风控）。"""
        if self.store.get_setting("proxy_autosupply", "1") != "1":
            return {"ok": False, "reason": "autosupply_disabled"}
        minimum = minimum or self._int_setting("proxy_pool_min_healthy", 2)
        country = self._country_of(country)
        rows = [r for r in self.store.usable_proxies(limit=1000)
                if (r.get("country") or "").upper() == country]
        if len(rows) >= minimum:
            return {"ok": True, "action": "skip", "available": len(rows), "minimum": minimum}
        if time.time() - self._last_supply < 5:
            return {"ok": False, "reason": "too_soon"}
        self._last_supply = time.time()
        settings = self.store.all_settings()
        endpoint = None
        provider = (self.store.get_setting("outlet_provider", "proxygateway")
                    or "proxygateway").strip().lower()
        if provider == "proxyapi":
            try:
                endpoint = self._fresh_proxyapi(country)
            except Exception as exc:  # noqa: BLE001
                # 取号失败不能让池子断供：回退账密网关，并在事件里留痕
                self.store.log_event(
                    "", "ProxyApi 取号失败，回退 ProxyGateway：%s" % str(exc)[:120], "warn")
                endpoint = None
        if endpoint is None:
            client = client_from_settings(settings)
            if not client.username:
                return {"ok": False, "reason": "gateway_not_configured"}
            default_minutes = self._int_setting("default_sticky_minutes", 5)
            endpoint = client.endpoint(country=country, sticky_minutes=default_minutes,
                                       label=f"{country} 粘性 {default_minutes}m")
        minutes = endpoint.sticky_minutes or self._int_setting("default_sticky_minutes", 5)
        result = probe_proxy(endpoint.url, timeout=20, attempts=1)
        status = "healthy" if result.get("ok") else "unknown"
        proxy_id = self.store.add_proxy(
            label=endpoint.label, kind=endpoint.source, country=country, sid=endpoint.sid,
            sticky_minutes=minutes, rotate=0, url_enc=self.cipher.seal(endpoint.url),
            host=endpoint.host, port=endpoint.port, username=endpoint.username,
            password_enc=self.cipher.seal(endpoint.password), status=status,
            exit_ip=result.get("ip", "") if result.get("ok") else "",
            exit_country=result.get("country", "") if result.get("ok") else "",
            exit_org=result.get("org", "") if result.get("ok") else "",
            latency_ms=int(result.get("latency_ms") or 0),
            last_error="" if result.get("ok") else str(result.get("error") or "")[:200],
            checked_at=time.time(),
        )
        self.store.log_event("", f"池补货 #{proxy_id} {endpoint.masked()} "
                                 + (f"→ {result.get('ip')} {result.get('country')}"
                                    if result.get("ok") else "→ 未通过测活"),
                             "info" if result.get("ok") else "warn")
        return {"ok": True, "action": "spawn", "proxy_id": proxy_id,
                "exit_ip": result.get("ip", ""), "healthy": bool(result.get("ok"))}

    def status(self) -> dict[str, Any]:
        rows = self.store.usable_proxies(limit=1000)
        row = self.store.conn.execute(
            "SELECT COUNT(*) AS total, SUM(CASE WHEN status='healthy' THEN 1 ELSE 0 END) AS healthy, "
            "SUM(CASE WHEN status='dead' THEN 1 ELSE 0 END) AS dead FROM proxies").fetchone()
        with self._lock:
            active = len(self._leases)
        return {
            "total": int(row["total"] or 0),
            "healthy": int(row["healthy"] or 0),
            "dead": int(row["dead"] or 0),
            "usable": len(rows),
            "leased": active,
            "breakers": {t: round(max(0.0, until - time.time()), 1)
                         for t, until in self._breaker.items() if until > time.time()},
        }

    def _int_setting(self, key: str, default: int) -> int:
        try:
            return int(self.store.get_setting(key, str(default)) or default)
        except ValueError:
            return default
