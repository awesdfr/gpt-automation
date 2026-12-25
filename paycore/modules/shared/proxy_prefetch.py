#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PH 住宅代理提取与预取（无 sentinel / 无 dpr_lib / 无支付绑定）。

Worker 只 import 本模块做 warmup；支付进程通过 pure_pay.rotate_proxy 绑定
dpr_lib.FRONT。白名单提取（proxyhub / 1024 / b2proxy / novproxy）、健康检查与
durable cursor 都在这里。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows unit tests
    fcntl = None  # type: ignore

HERE = os.path.dirname(os.path.abspath(__file__))

_POOLS_LOCK = threading.Lock()
_POOLS_CURSOR = {"idx": 0}
# 2026-09-07：代理池停用 1024（仅 proxyhub + b2proxy 轮换）。1024 生成器代码保留，
# 但轮换/warmup/显式 pools 配置一律过滤；env DPR_ENABLE_1024=1 显式恢复。
_KNOWN_POOLS = ("proxyhub", "1024", "b2proxy", "novproxy", "proxyapi")


_POOL_REGIONS = ("ph", "eg", "cl")
# 非 PH 区域池沿用同一供应商，只改 region 参数与验收国家；池名用
# <provider>-<region> 区分（-eg / -cl），PH 池名保持历史值
# （proxyhub / b2proxy / novproxy）以兼容既有状态文件与文档。
_POOL_REGION_SUFFIXES = {"eg": "-eg", "cl": "-cl"}
# 区域 → 可用供应商白名单（缺失/None = 不限制）。proxyhub 无 CL 出口
# （2026-09-20 实测：region-CL 连接被远端关闭），CL 只用 b2proxy/novproxy/1024。
_REGION_PROVIDER_ALLOW: dict[str, tuple[str, ...] | None] = {
    "ph": None,
    "eg": None,
    "cl": ("b2proxy", "novproxy", "1024", "proxyhub"),
}


def _pool_provider(pool: str) -> str:
    """Provider part of a pool id (``b2proxy-eg`` -> ``b2proxy``)."""
    name = str(pool or "").strip().lower()
    for suffix in _POOL_REGION_SUFFIXES.values():
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _pool_region(pool: str) -> str:
    """Egress region of a pool id (unknown names default to PH)."""
    name = str(pool or "").strip().lower()
    for region, suffix in _POOL_REGION_SUFFIXES.items():
        if name.endswith(suffix):
            return region
    return "ph"


def _pool_name(provider: str, region: str) -> str:
    provider = str(provider or "").strip().lower()
    suffix = _POOL_REGION_SUFFIXES.get(str(region or "ph").strip().lower(), "")
    return f"{provider}{suffix}"


def _with_region(api_url: str, region: str) -> str:
    """Rewrite the ``region`` query parameter of a provider extract URL."""
    value = str(api_url or "").strip()
    if not value:
        return ""
    wanted = str(region or "ph").strip().upper()
    parsed = urllib.parse.urlsplit(value)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    updated = [
        (key, wanted if key.lower() == "region" else item)
        for key, item in query
    ]
    if not any(key.lower() == "region" for key, _ in query):
        updated.append(("region", wanted))
    return urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(updated)))


def _regions_hint_path() -> Path:
    """Worker-written hint listing regions the reserve pool must keep warm.

    Derived from the lane's prefetch file name so the payment, upgrade and
    Codex reserves never share one hint (each lane keeps its own stock).
    """
    configured = str(os.environ.get("DPR_PROXY_REGIONS_FILE") or "").strip()
    if configured:
        return Path(configured)
    prefetch = _prefetch_path()
    return prefetch.with_name(prefetch.stem + "-regions.json")


def _enabled_regions() -> tuple[str, ...]:
    """Regions to prefetch.  PH is always on; EG requires the admin switch.

    The exchange Worker mirrors the admin redemption parameters into the hint
    file after every wait/claim response.  A missing or malformed hint keeps
    the historical PH-only behaviour, so a rollback never leaves EG stock hot.
    """
    regions = {"ph"}
    raw = str(os.environ.get("DPR_PROXY_REGIONS") or "").strip()
    if not raw:
        try:
            payload = json.loads(_regions_hint_path().read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                raw = ",".join(str(item) for item in (payload.get("regions") or []))
        except Exception:
            raw = ""
    for item in raw.split(","):
        name = item.strip().lower()
        if name in _POOL_REGIONS:
            regions.add(name)
    return tuple(sorted(regions))


def enabled_regions() -> tuple[str, ...]:
    """Public view of the regions the reserve scheduler keeps verified."""
    return _enabled_regions()


def sync_enabled_regions(regions) -> bool:
    """Persist the admin-selected egress regions for the reserve scheduler.

    The exchange Worker calls this on every wait response so an admin
    redemption-parameter switch turns EG prefetch on/off without a restart.
    Returns True when the hint changed.  Unknown values are dropped, so a
    malformed response can never enable an unverified region.
    """
    wanted = sorted({
        str(item).strip().lower()
        for item in (regions or [])
        if str(item).strip().lower() in _POOL_REGIONS
    })
    if "ph" not in wanted:
        wanted = ["ph", *wanted]
    path = _regions_hint_path()
    try:
        previous = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        previous = {}
    if isinstance(previous, dict) and previous.get("regions") == wanted:
        return False
    payload = json.dumps(
        {"regions": wanted, "updated_at": int(time.time())},
        separators=(",", ":"),
    )
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(payload, encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except OSError as exc:
        print("[prefetch] regions hint write failed %s" % type(exc).__name__)
        return False
    return True


def _pool_enabled(name: str) -> bool:
    """Apply a per-worker provider allowlist, 1024 still default-disabled."""
    provider = _pool_provider(name)
    allowed = {
        item.strip().lower()
        for item in str(os.environ.get("DPR_PROXY_ALLOWED_POOLS") or "").split(",")
        if item.strip().lower() in _KNOWN_POOLS
    }
    if allowed and provider not in allowed:
        return False
    if provider != "1024":
        return True
    return str(os.environ.get("DPR_ENABLE_1024", "")).strip().lower() in (
        "1", "true", "yes",
    )


def _new_gen_gate(min_interval: float) -> dict:
    return {"lock": threading.Lock(), "last": 0.0, "min_interval": min_interval}


# proxyhub / b2 各自 1 次/秒；1024 white API 不与它们排队。
_GEN_GATES = {
    "proxyhub": _new_gen_gate(1.05),
    "b2proxy": _new_gen_gate(1.05),
    "novproxy": _new_gen_gate(1.05),
    "1024": _new_gen_gate(0.0),
    "gen": _new_gen_gate(1.05),
}
_PREFETCH_THREAD_LOCK = threading.Lock()
_REFILL_THREAD_LOCK = threading.Lock()
_REFILLING: set[str] = set()
# The payment lane owns exactly two long-lived reserve workers.  Every producer
# trigger (cold start, periodic sweep and post-consumption refill) is merged in
# this condition-protected scheduler so a pool can have at most one queued or
# in-flight network job.  The legacy transient-thread path remains available
# until start_reserve_workers() is called, which provides an env-only rollback.
_RESERVE_CONDITION = threading.Condition(threading.RLock())
_RESERVE_THREADS: list[threading.Thread] = []
_RESERVE_PENDING: dict[str, dict] = {}
_RESERVE_INFLIGHT: set[str] = set()
_RESERVE_FAILURES: dict[str, int] = {}
_RESERVE_NEXT_AT: dict[str, float] = {}
_RESERVE_STATS: dict[str, object] = {
    "submitted": 0,
    "started": 0,
    "stored": 0,
    "failed": 0,
    "duplicate": 0,
    "busy": 0,
    "max_busy": 0,
}
_RESERVE_SEQUENCE = 0
_RESERVE_GENERATION = 0
_RESERVE_STOP = True
_RESERVE_ON_READY = None
_NOVPROXY_BATCH_LOCK = threading.Lock()
_NOVPROXY_BATCH: dict[str, object] = {
    "source_id": "",
    "loaded_at": 0.0,
    "items": [],
}
# 2026-09-17: 1024 白名单 API 支持 num=10 批量（txt 一行一个 ip:port）。
# 逐条消费同一批候选，避免每次只取第一条（那是坏端点，且浪费配额）。
_1024_BATCH_LOCK = threading.Lock()
_1024_BATCH: dict[str, object] = {
    "source_id": "",
    "loaded_at": 0.0,
    "items": [],
}
PREFETCH_PATH = os.environ.get(
    "PROXY_PREFETCH_PATH", "/var/lib/dpr-worker/proxy-prefetch.json"
)
# sticky window minus a minute so we never hand a near-expiry IP to checkout
# proxyapi 的 sessTime=180（粘性 180 分钟），与 proxyhub 的 5 分钟模板不同量级，
# 取 240s 会造成一个还活着的端点被频繁丢弃，这里给足余量。
POOL_TTL_SEC = {"proxyhub": 240, "1024": 540, "b2proxy": 240, "novproxy": 240,
                "proxyapi": 900}


def _pool_ttl(pool: str) -> int:
    """Hard lifetime of a verified ready entry; env-overridable per pool.

    2026-09-17: novproxy/1024 sticky sessions live up to ~10 minutes, so a
    240s TTL made the reserve replace entries faster than the provider could
    hand out usable ones.  Operators can extend a slow pool without touching
    code: ``DPR_PROXY_TTL_<POOL|PROVIDER>`` (e.g. DPR_PROXY_TTL_NOVPROXY=480)
    or the generic ``DPR_PROXY_TTL``.
    """
    provider = _pool_provider(pool)
    default = int(POOL_TTL_SEC.get(provider, 180))
    suffix = re.sub(r"[^A-Z0-9]+", "_", str(pool or "").upper()).strip("_")
    for key in (
        f"DPR_PROXY_TTL_{suffix}",
        f"DPR_PROXY_TTL_{provider.upper()}",
        "DPR_PROXY_TTL",
    ):
        if key in os.environ:
            return _env_int(key, default, 30, 1800)
    return default
PREFETCH_STATE_VERSION = 3
PROXY_GEO_PROBE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
PROXY_BUSINESS_PROBE_URL = "https://chatgpt.com/api/auth/session"
_B2_IP_PORT = re.compile(
    r"^(?:https?://)?((?:\d{1,3}\.){3}\d{1,3}):(\d{2,5})(?:/.*)?$"
)


def _env_bool(name: str, default: bool) -> bool:
    raw = str(os.environ.get(name, "1" if default else "0") or "").strip().lower()
    return raw not in ("", "0", "false", "no", "off")


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)) or default)
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


def _env_float(name: str, default: float, lo: float, hi: float) -> float:
    try:
        value = float(os.environ.get(name, str(default)) or default)
    except (TypeError, ValueError):
        value = default
    if not math.isfinite(value):
        value = default
    return max(lo, min(hi, value))


def _reserve_owned_by_other_process() -> bool:
    """Return whether this process is a child of the reserve-owning Worker.

    Processor children may consume the durable verified queue, but background
    provider work remains exclusively owned by the parent Worker's fixed-size
    producer pool. Manual CLI use has no owner PID and keeps the legacy
    self-contained behaviour.
    """
    raw = str(os.environ.get("DPR_PROXY_RESERVE_OWNER_PID") or "").strip()
    if not raw:
        return False
    try:
        return int(raw) != os.getpid()
    except (TypeError, ValueError):
        return False


def _probe_enabled(pool: str) -> bool:
    """Every production PH pool is verified unless operators explicitly opt out."""
    if not _env_bool("DPR_PROXY_HEALTHCHECK", True):
        return False
    configured = {
        item.strip().lower()
        for item in str(
            os.environ.get("DPR_PROXY_PROBE_POOLS", "proxyhub,b2proxy,novproxy,proxyapi")
        ).split(",")
        if item.strip()
    }
    return _pool_provider(pool) in configured


def _prefetch_depth(pool: str) -> int:
    # Payment concurrency is four.  Keep a deeper B2Proxy reserve because it is
    # the steadier provider in normal operation, while retaining two verified
    # proxyhub exits for provider-level failover.  A service-wide legacy override
    # (used by the isolated Codex lane) still wins unless a pool-specific value
    # is supplied explicitly.
    provider = _pool_provider(pool)
    if provider in ("b2proxy", "proxyapi"):
        default = 4
    elif provider == "novproxy":
        default = 3
    elif provider == "proxyhub":
        default = 2
    else:
        default = 1
    suffix = re.sub(r"[^A-Z0-9]+", "_", str(pool or "").upper()).strip("_")
    specific = f"DPR_PROXY_PREFETCH_DEPTH_{suffix}"
    # 2026-09-17: depth cap raised 8 -> 16 (operator asked for 10 per pool).
    if specific in os.environ:
        return _env_int(specific, default, 1, 16)
    if "DPR_PROXY_PREFETCH_DEPTH" in os.environ:
        return _env_int("DPR_PROXY_PREFETCH_DEPTH", default, 1, 16)
    return default


def _prefetch_low_water(pool: str) -> int:
    """Per-pool refill trigger; high water remains ``_prefetch_depth``.

    With four concurrent payments, keeping one verified spare below each
    provider's high-water mark gives the reserve workers time to replace a
    consumed route without turning every small fluctuation into API churn.
    """
    high = _prefetch_depth(pool)
    default = max(0, high - 1)
    suffix = re.sub(r"[^A-Z0-9]+", "_", str(pool or "").upper()).strip("_")
    specific = f"DPR_PROXY_PREFETCH_LOW_{suffix}"
    if specific in os.environ:
        return _env_int(specific, default, 0, max(0, high - 1))
    if "DPR_PROXY_PREFETCH_LOW" in os.environ:
        return _env_int("DPR_PROXY_PREFETCH_LOW", default, 0, max(0, high - 1))
    return default


def _refresh_ahead_seconds(pool: str) -> int:
    """Replace a verified route before its hard TTL, without deleting it first."""
    ttl = _pool_ttl(pool)
    # A single reserve job is bounded to one extraction + two six-second
    # probes. Ninety seconds leaves enough runway even while the other worker
    # is serving a slow provider.
    default = min(90, max(10, ttl // 2))
    requested = _env_int("DPR_PROXY_REFRESH_AHEAD_SEC", default, 10, 300)
    return min(requested, max(10, ttl - 10))


def _sticky_pools() -> set[str]:
    """Pools where repeated extraction normally returns the same route.

    Once one of these providers returns a quarantined network, asking it two
    more times in the same acquisition cannot create useful redundancy.  The
    periodic prefetch loop will probe it again later and can still accept a
    genuinely different network immediately.
    """
    return {
        item.strip().lower()
        for item in str(
            os.environ.get("DPR_PROXY_STICKY_POOLS", "b2proxy,novproxy,proxyapi")
        ).split(",")
        if item.strip()
    }


def _pool_is_sticky(pool: str) -> bool:
    """Sticky check that also matches the ``-eg``/``-cl`` sibling of a provider."""
    return _pool_provider(pool) in _sticky_pools()


def _probe_attempts(pool: str) -> int:
    return _env_int("DPR_PROXY_PROBE_ATTEMPTS", 3 if _probe_enabled(pool) else 1, 1, 5)


def _probe_timeout() -> float:
    return _env_float("DPR_PROXY_PROBE_TIMEOUT", 6.0, 1.0, 15.0)


def _load_pay_cfg() -> dict:
    try:
        with open(os.path.join(os.path.dirname(HERE), "config", "config.json"),
                  encoding="utf-8") as fh:
            return json.load(fh) or {}
    except Exception:
        return {}


def _b2proxy_cfg(pp: dict) -> dict:
    raw = pp.get("b2proxy")
    return raw if isinstance(raw, dict) else {}


def _b2proxy_api_url(pp: dict, region: str = "ph") -> str:
    return _with_region(
        str(
            os.environ.get("B2PROXY_API_URL")
            or _b2proxy_cfg(pp).get("api_url")
            or pp.get("b2proxy_api_url")
            or ""
        ).strip(),
        region,
    )


def _novproxy_cfg(pp: dict) -> dict:
    raw = pp.get("novproxy")
    return raw if isinstance(raw, dict) else {}


def _novproxy_api_url(pp: dict, region: str = "ph") -> str:
    return _with_region(
        str(
            os.environ.get("NOVPROXY_API_URL")
            or _novproxy_cfg(pp).get("api_url")
            or pp.get("novproxy_api_url")
            or ""
        ).strip(),
        region,
    )


def parse_b2proxy_extract(body: str) -> list[str]:
    """Parse B2Proxy API extract body into http://ip:port URLs.

    Dashboard TXT is one ``ip:port`` per line. JSON variants and a leading
    ``http://`` are accepted. Whitelist failures raise.
    """
    text = (body or "").strip().lstrip("\ufeff")
    if not text:
        return []
    lowered = text.lower()
    if "whitelist check failed" in lowered or "ip whitelist" in lowered:
        raise RuntimeError("B2Proxy 白名单校验失败")
    found: list[str] = []

    def _accept(host: str, port: int) -> None:
        if not (1 <= port <= 65535):
            return
        parts = host.split(".")
        if len(parts) != 4 or any(not p.isdigit() or int(p) > 255 for p in parts):
            return
        url = f"http://{host}:{port}"
        if url not in found:
            found.append(url)

    def _from_line(line: str) -> None:
        item = line.strip().strip("\"'")
        if not item:
            return
        match = _B2_IP_PORT.match(item)
        if match:
            _accept(match.group(1), int(match.group(2)))

    def _walk(node: object) -> None:
        if isinstance(node, str):
            _from_line(node)
            return
        if isinstance(node, dict):
            host = node.get("ip") or node.get("host") or node.get("proxy")
            port = node.get("port")
            if isinstance(host, str) and port is not None:
                if ":" in host and not str(port).isdigit():
                    _from_line(host)
                else:
                    try:
                        _accept(host.split(":")[0], int(port))
                    except (TypeError, ValueError):
                        pass
            for value in node.values():
                _walk(value)
            return
        if isinstance(node, list):
            for item in node:
                _walk(item)

    if text[:1] in "{[":
        try:
            _walk(json.loads(text))
        except json.JSONDecodeError:
            pass
        if found:
            return found
    for raw_line in text.replace(",", "\n").splitlines():
        _from_line(raw_line)
    return found


def _base_pool_options(pp: dict) -> list[str]:
    """PH 候选池：proxy_pool.pools 显式配置 > kind 指定 > 默认 proxyhub。

    b2proxy / novproxy 仅在配置了提取 API 时进入轮换，避免空 URL 占一轮失败。
    1024 一律被 _pool_enabled 过滤（默认禁用，DPR_ENABLE_1024=1 恢复）。
    """
    pools = [
        str(x).lower()
        for x in (pp.get("pools") or [])
        if str(x).lower() in _KNOWN_POOLS and _pool_enabled(str(x).lower())
    ]
    if "b2proxy" in pools and not _b2proxy_api_url(pp):
        pools = [name for name in pools if name != "b2proxy"]
    if "novproxy" in pools and not _novproxy_api_url(pp):
        pools = [name for name in pools if name != "novproxy"]
    if pools:
        return pools
    kind = str(pp.get("kind") or "").lower()
    if kind == "b2proxy":
        return ["b2proxy"] if _b2proxy_api_url(pp) else ["proxyhub"]
    if kind == "novproxy":
        return ["novproxy"] if _novproxy_api_url(pp) else ["proxyhub"]
    if kind in ("proxyhub", "template", "static"):
        return ["proxyhub"]
    if kind == "1024":
        # 仅 DPR_ENABLE_1024=1 时可用；禁用时保守回退 proxyhub（保证有出口）
        return ["1024"] if _pool_enabled("1024") else ["proxyhub"]
    return ["proxyhub"]


def _pool_options(pp: dict, region: str | None = None) -> list[str]:
    """Expand the provider list into the enabled egress regions.

    Pool ids keep the historical provider name for PH and use
    ``<provider>-<region>`` (``-eg`` / ``-cl``) for the verified non-PH exits.
    ``region=None`` returns every region the reserve scheduler must keep warm.
    """
    providers = _base_pool_options(pp)
    regions = (
        (str(region).strip().lower(),)
        if region
        else _enabled_regions()
    )
    pools: list[str] = []
    for name in regions:
        allowed = _REGION_PROVIDER_ALLOW.get(name)
        for provider in providers:
            if allowed is not None and provider not in allowed:
                continue
            pools.append(_pool_name(provider, name))
    return list(dict.fromkeys(pools))


def _pick_pool(pp: dict) -> str:
    """从候选池中选一个：rotate_mode=random 随机；否则交替轮换（默认）。"""
    pools = _pool_options(pp)
    if pp.get("rotate_mode") == "random":
        return random.choice(pools)
    with _POOLS_LOCK:
        p = pools[_POOLS_CURSOR["idx"] % len(pools)]
        _POOLS_CURSOR["idx"] += 1
    return p


def _scheduler_order(pools: list[str], start: int) -> list[str]:
    """Round-robin by default; optional production preference promotes stable pools."""
    if not pools:
        return []
    ordered = [pools[(start + offset) % len(pools)] for offset in range(len(pools))]
    known = set(pools) | {_pool_provider(pool) for pool in pools}
    configured = [
        item.strip().lower()
        for item in str(os.environ.get("DPR_PROXY_PREFERRED_POOLS", "")).split(",")
        if item.strip().lower() in known
    ]
    if not configured:
        return ordered
    # Rank by provider as well so an ``-eg`` sibling inherits the provider's
    # configured preference instead of falling behind every ranked pool.
    rank: dict[str, int] = {}
    for index, name in enumerate(dict.fromkeys(configured)):
        rank[name] = index
        rank.setdefault(_pool_provider(name), index)
    fallback = len(rank)
    return sorted(
        ordered,
        key=lambda name: rank.get(name, rank.get(_pool_provider(name), fallback)),
    )


def _proxyhub_api_url(pp: dict, region: str = "ph") -> str:
    return _with_region(
        str(
            os.environ.get("PROXY_proxyhub_API_URL")
            or pp.get("api_url")
            or (pp.get("gen") or {}).get("api_url")
            or ""
        ).strip(),
        region,
    )


def _wait_for_provider_slot(label: str) -> None:
    key = label if label in _GEN_GATES else "gen"
    gate = _GEN_GATES[key]
    interval = float(gate["min_interval"])
    if interval <= 0:
        return
    with gate["lock"]:
        if fcntl is None:  # Standalone Windows tools retain thread-level pacing.
            wait = interval - (time.monotonic() - float(gate["last"]))
            if wait > 0:
                time.sleep(wait)
            gate["last"] = time.monotonic()
            return
        # 2026-09-20: 取源限速锁默认跨 lane 共享（历史行为）；升级 lane 可用
        # DPR_PROXY_PROVIDER_LOCK_SCOPE=lane 切到自己的锁，避免专用预留线程
        # 排在支付 lane 的 8 个取源线程后面。
        if str(os.environ.get("DPR_PROXY_PROVIDER_LOCK_SCOPE") or "").strip().lower() == "lane":
            prefetch = _prefetch_path()
            path = prefetch.with_name(f"{prefetch.stem}-provider-{key}.lock")
        else:
            path = _prefetch_path().with_name(f"proxy-provider-{key}.lock")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(descriptor, "r+", encoding="ascii") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                try:
                    previous = float(handle.read(128))
                except ValueError:
                    previous = 0.0
                now = time.monotonic()
                # A reboot or damaged timestamp must not impose an unbounded wait.
                if not math.isfinite(previous) or not 0 <= previous <= now:
                    previous = 0.0
                wait = interval - (now - previous)
                if wait > 0:
                    time.sleep(wait)
                started = time.monotonic()
                handle.seek(0)
                handle.write(str(started))
                handle.truncate()
                handle.flush()
                gate["last"] = started
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _extract_ip_port_proxies(
    api_url: str, *, timeout: int = 20, label: str = "gen"
) -> list[str]:
    """Whitelist extract API → unique ``http://ip:port`` entries.

    The request always goes directly from this VPS.  Returning the complete
    response is important for providers such as Novproxy: a batch can contain a
    mixture of healthy and unhealthy endpoints, so every endpoint must get its
    own strict PH/business probe instead of repeatedly testing only line one.
    """
    if not api_url:
        return []
    _wait_for_provider_slot(label)
    # Only scheduling owns the lock; a slow response must not serialize other requests.
    request = urllib.request.Request(
        api_url,
        headers={"User-Agent": "oaics-proxy-gen/1", "Accept": "text/plain,application/json,*/*"},
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=max(5, int(timeout))) as response:
            body = response.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        extra = exc.read(2048).decode("utf-8", "replace")
        raise RuntimeError(f"{label} 提取 HTTP {exc.code} {extra[:120]}") from exc
    lines = parse_b2proxy_extract(body)
    if not lines:
        raise RuntimeError(f"{label} 提取为空")
    return list(dict.fromkeys(lines))


def _extract_ip_port_proxy(api_url: str, *, timeout: int = 20, label: str = "gen") -> str:
    """Whitelist extract API → first ``http://ip:port`` entry."""
    lines = _extract_ip_port_proxies(api_url, timeout=timeout, label=label)
    return lines[0] if lines else ""


def _api_quantity(api_url: str, quantity: int) -> str:
    """Return an extraction URL with a bounded ``num`` value, preserving secrets.

    2026-09-17: upper bound raised 8 -> 20 so the 1024 white-list API can be
    asked for its full batch (``num=10``) instead of one sticky endpoint.
    """
    parsed = urllib.parse.urlsplit(api_url)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    updated: list[tuple[str, str]] = []
    replaced = False
    for key, value in query:
        if key.lower() == "num":
            if not replaced:
                updated.append((key, str(max(1, min(20, quantity)))))
                replaced = True
            continue
        updated.append((key, value))
    if not replaced:
        updated.append(("num", str(max(1, min(20, quantity)))))
    return urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(updated)))


def _fresh_proxyhub(pp: dict, region: str = "ph") -> str:
    """proxyhub 池：优先白名单 /gen 抽粘性 ip:port；失败再回退账密 session 模板。"""
    api = _proxyhub_api_url(pp, region)
    if api:
        try:
            return _extract_ip_port_proxy(
                api,
                timeout=int(pp.get("timeout") or 20),
                label="proxyhub",
            )
        except Exception as exc:
            print("[warn] proxyhub gen 失败，回退账密模板: %s" % str(exc)[:120])
    sess = "pay" + str(int(time.time())) + str(random.randint(1000, 9999))
    # 区域占位：原先只认字面量 "region-PH"，而实际模板常见写法是 loc-PH
    # （ProxyGateway）、country-PH、region-ph 等，导致切 EG/CL 时区域根本不替换，
    # 换了账单国家仍拿 PH 出口 —— 而协议链要求出口国家与建单区一致。
    raw_template = str(pp.get("username_template", ""))
    region_code = str(region or "ph").upper()
    template = re.sub(
        r"(?<![A-Za-z])(region|loc|country)([-_])(PH|EG|CL|US|GB|SG|JP|ID|TH|VN|MY|MX)(?![A-Za-z])",
        lambda m: "%s%s%s" % (m.group(1), m.group(2), region_code),
        raw_template,
        flags=re.IGNORECASE,
    )
    user = template.replace("{session}", sess)
    password = pp.get("password") or ""
    if not (pp.get("host") and pp.get("port") and user and password):
        return ""
    return f"{pp.get('type', 'http')}://{user}:{password}@{pp['host']}:{pp['port']}"


def _1024_cfg(pp: dict, cfg: dict) -> dict:
    raw = pp.get("1024")
    if isinstance(raw, dict):
        return raw
    chain = cfg.get("chain") if isinstance(cfg.get("chain"), dict) else {}
    return chain


def _1024_api_url(pp: dict, cfg: dict, region: str = "ph") -> str:
    extra = _1024_cfg(pp, cfg)
    return _with_region(
        str(
            os.environ.get("PROXY_1024_API_URL")
            or extra.get("api_url")
            or extra.get("white_api")
            or pp.get("white_api_url")
            or ""
        ).strip(),
        region,
    )


def _fresh_1024(pp: dict, cfg: dict, region: str = "ph") -> str:
    """1024 池：白名单 API 批量取 10 个候选逐条消费；失败再回退 chain_proxy。

    2026-09-17: 原先每次只取 num=1 的第一条，而第一条长期是坏端点
    （某条候选 TLS 失败），导致 1024 池永远为空。批量提取后
    同一响应里的其它候选（PH/EG 均有 loc 正确者）可正常验收。
    """
    api = _1024_api_url(pp, cfg, region)
    extra = _1024_cfg(pp, cfg)
    if api:
        batch_size = _env_int(
            "DPR_1024_BATCH_SIZE", int(extra.get("batch_size") or 10), 1, 20
        )
        cache_seconds = _env_float(
            "DPR_1024_BATCH_CACHE_SEC",
            float(extra.get("batch_cache_seconds") or 120),
            10.0,
            240.0,
        )
        source_id = hashlib.sha256(api.encode("utf-8")).hexdigest()
        try:
            with _1024_BATCH_LOCK:
                now = time.time()
                items = _1024_BATCH.get("items")
                try:
                    loaded_at = float(_1024_BATCH.get("loaded_at") or 0)
                except (TypeError, ValueError):
                    loaded_at = 0.0
                if (
                    _1024_BATCH.get("source_id") != source_id
                    or now - loaded_at > cache_seconds
                    or not isinstance(items, list)
                ):
                    items = []
                if not items:
                    items = _extract_ip_port_proxies(
                        _api_quantity(api, batch_size),
                        timeout=int(extra.get("timeout") or pp.get("timeout") or 20),
                        label="1024",
                    )
                    _1024_BATCH.update({
                        "source_id": source_id,
                        "loaded_at": now,
                        "items": items,
                    })
                selected = str(items.pop(0))
                _1024_BATCH["items"] = items
                return selected
        except Exception as exc:
            print("[warn] 1024 white API 失败，回退 chain_proxy: %s" % str(exc)[:120])
    ctrl = int(pp.get("control_port")
               or extra.get("control_port")
               or cfg.get("chain", {}).get("control_port") or 7896)
    base = "http://127.0.0.1:%d" % ctrl
    with urllib.request.urlopen(base + "/rotate", data=b"", timeout=10) as r:
        resp = json.loads(r.read())
    sid = resp.get("sid", "")
    if not sid:
        raise RuntimeError("1024 /rotate 未返回 sid")
    return "http://127.0.0.1:7895"


def _fresh_b2proxy(pp: dict, region: str = "ph") -> str:
    """B2Proxy 白名单 API 提取：VPS 直连拉 1 条粘性 HTTP ``ip:port``。"""
    api = _b2proxy_api_url(pp, region)
    if not api:
        return ""
    return _extract_ip_port_proxy(
        api,
        timeout=int(_b2proxy_cfg(pp).get("timeout") or 20),
        label="b2proxy",
    )


def _proxyapi_cfg(pp: dict) -> dict:
    raw = pp.get("proxyapi")
    return raw if isinstance(raw, dict) else {}


def _proxyapi_api_url(pp: dict, region: str = "ph") -> str:
    """ProxyApi extract URL: env override, then config.json, then flat key."""
    return _with_region(
        str(
            os.environ.get("DPR_PROXYAPI_API_URL")
            or _proxyapi_cfg(pp).get("api_url")
            or pp.get("proxyapi_api_url")
            or ""
        ).strip(),
        region,
    )


def _fresh_proxyapi(pp: dict, region: str = "ph") -> str:
    """ProxyApi 白名单 API 提取：VPS 直连拉 1 条粘性 HTTP ``ip:port``。

    与 ProxyGateway 的账密网关不是一回事：鉴权靠调用方公网 IP 白名单，取号打一个
    /gen 接口，返回 ``ip:port``——端口唯一即粘性会话。控制台侧
    ``scheduler._fresh_pay_proxy`` 用的就是这个接口；支付任务真正跑的出口就来自
    这里，只是过去 processor 侧的换出口路径不认识这个池，导致 ready 队列里
    只有 proxyhub、风控换出口时取不到任何东西。
    """
    # 2026-10-16：静态粘性会话池为主路径。
    # /gen 白名单提取的 PH 出口当日实测出现 business_connection_reset，
    # canary tier0 直接报"无可用出口"；而 9050 会话池的出口经 canary
    # tier0 全绿（egress loc=PH colo=MNL、sentinel ok、checkout/taxes/
    # confirm 匿名形状 401）且 tier1 真实建单成功（cs=oaics_* 内部单、
    # taxes due=98214 免税）。故本池先走会话池，取不到才回落 /gen。
    try:
        import proxyapi_session_pool
        if proxyapi_session_pool.enabled():
            item = proxyapi_session_pool.pick_verified(region=region)
            url = str(item.get("url") or "")
            if url:
                print("[proxy] proxyapi 静态会话池 session=%s %s"
                      % (item.get("session"), item.get("detail") or ""))
                return url
            print("[warn] proxyapi 静态会话池预检全灭，回退 /gen：%s"
                  % str(item.get("failed") or "")[:120])
    except Exception as exc:  # noqa: BLE001
        print("[warn] proxyapi 静态会话池不可用，回退 /gen: %s" % str(exc)[:120])
    api = _proxyapi_api_url(pp, region)
    if not api:
        return ""
    return _extract_ip_port_proxy(
        api,
        timeout=int(_proxyapi_cfg(pp).get("timeout") or 20),
        label="proxyapi",
    )


def _fresh_novproxy(pp: dict, region: str = "ph") -> str:
    """Consume one endpoint from a direct Novproxy batch extraction.

    Production asks for eight candidates to maintain three verified ready slots.
    A short in-process queue lets concurrent warmup probes inspect different
    endpoints from the same response.  This avoids a bad first line pinning the
    entire provider for its ten-minute sticky window.
    """
    api = _novproxy_api_url(pp, region)
    if not api:
        return ""
    extra = _novproxy_cfg(pp)
    batch_size = _env_int(
        "DPR_NOVPROXY_BATCH_SIZE", int(extra.get("batch_size") or 8), 1, 8
    )
    cache_seconds = _env_float(
        "DPR_NOVPROXY_BATCH_CACHE_SEC",
        float(extra.get("batch_cache_seconds") or 120),
        10.0,
        240.0,
    )
    source_id = hashlib.sha256(api.encode("utf-8")).hexdigest()
    with _NOVPROXY_BATCH_LOCK:
        now = time.time()
        items = _NOVPROXY_BATCH.get("items")
        try:
            loaded_at = float(_NOVPROXY_BATCH.get("loaded_at") or 0)
        except (TypeError, ValueError):
            loaded_at = 0.0
        if (
            _NOVPROXY_BATCH.get("source_id") != source_id
            or now - loaded_at > cache_seconds
            or not isinstance(items, list)
        ):
            items = []
        if not items:
            items = _extract_ip_port_proxies(
                _api_quantity(api, batch_size),
                timeout=int(extra.get("timeout") or 20),
                label="novproxy",
            )
            _NOVPROXY_BATCH.update({
                "source_id": source_id,
                "loaded_at": now,
                "items": items,
            })
        selected = str(items.pop(0))
        _NOVPROXY_BATCH["items"] = items
        return selected


def extract_named_pool(pool: str) -> str:
    """Pull one sticky IP from a single named pool (no cursor change).

    ``<provider>-eg`` / ``<provider>-cl`` selects the same provider with the
    matching provider ``region`` parameter (proxyhub template rewritten too).
    """
    # A pool disabled by the allowlist (e.g. proxyhub during the 2026-09-17 407
    # outage) must not be extracted even by direct callers such as the canary.
    if not _pool_enabled(pool):
        return ""
    cfg = _load_pay_cfg()
    pp = cfg.get("proxy_pool", {}) or {}
    provider = _pool_provider(pool)
    region = _pool_region(pool)
    if provider == "1024":
        return _fresh_1024(pp, cfg, region)
    if provider == "b2proxy":
        return _fresh_b2proxy(pp, region)
    if provider == "novproxy":
        return _fresh_novproxy(pp, region)
    if provider == "proxyapi":
        return _fresh_proxyapi(pp, region)
    return _fresh_proxyhub(pp, region)


def _prefetch_path() -> Path:
    return Path(os.environ.get("PROXY_PREFETCH_PATH") or PREFETCH_PATH)


def _empty_prefetch_state() -> dict:
    return {
        "version": PREFETCH_STATE_VERSION,
        "cursor": 0,
        "ready": {},
        "health": {},
        "quarantine": {},
        "endpoint_quarantine": {},
    }


def _read_prefetch_state(path: Path) -> dict:
    if not path.is_file():
        return _empty_prefetch_state()
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return _empty_prefetch_state()
    if not isinstance(value, dict):
        return _empty_prefetch_state()
    source_version = value.get("version")
    cursor = value.get("cursor")
    ready = value.get("ready")
    health = value.get("health")
    quarantine = value.get("quarantine")
    endpoint_quarantine = value.get("endpoint_quarantine")
    if not isinstance(cursor, int) or isinstance(cursor, bool) or cursor < 0:
        cursor = 0
    if not isinstance(ready, dict):
        ready = {}
    if not isinstance(health, dict):
        health = {}
    if not isinstance(quarantine, dict):
        quarantine = {}
    if not isinstance(endpoint_quarantine, dict):
        endpoint_quarantine = {}
    # Version 2 wrote every timeout/refusal as a 20-minute /24 quarantine.
    # Version 3 retains only authoritative non-PH subnet evidence; every
    # candidate still has to pass the strict probes before it can re-enter.
    migrated_quarantine: dict[str, dict] = {}
    for pool, entries in quarantine.items():
        if not isinstance(entries, dict):
            continue
        kept = {
            str(key): item
            for key, item in entries.items()
            if isinstance(item, dict)
            # 仅保留有权威国家证据的地址/网段；旧版把普通超时写成
            # /24 的记录，必须在迁移时丢弃。version=2 的历史状态保留
            # 已确认的国家网段阻断，version=3 起不再接受旧 gateway /24。
            and _authoritative_network_failure(str(item.get("reason") or ""))
            and _valid_quarantine_key(str(key))
            and (source_version == 2 or "/" not in str(key) or str(item.get("reason") or "").startswith("runtime_"))
        }
        if kept:
            migrated_quarantine[str(pool)] = kept
    quarantine = migrated_quarantine
    return {
        "version": PREFETCH_STATE_VERSION,
        "cursor": cursor,
        "ready": ready,
        "health": health,
        "quarantine": quarantine,
        "endpoint_quarantine": endpoint_quarantine,
    }


def _valid_quarantine_key(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except (TypeError, ValueError):
        return False


def _write_prefetch_state(path: Path, state: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    payload = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    finally:
        temporary.unlink(missing_ok=True)


def _with_prefetch_lock(func):
    path = _prefetch_path()
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _PREFETCH_THREAD_LOCK:
        handle = open(lock_path, "a+", encoding="utf-8")
        try:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            return func(path)
        finally:
            if fcntl is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            handle.close()


def _proxy_network(url: str) -> str:
    """Return a comparison key for quarantine; never print this raw value."""
    try:
        host = str(urllib.parse.urlsplit(url).hostname or "").strip().lower()
        address = ipaddress.ip_address(host)
        prefix = 24 if address.version == 4 else 48
        return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
    except (TypeError, ValueError):
        return ""


def _session_route_key(url: str) -> str:
    """Egress marker for gateway-style proxies that share one hostname.

    ProxyApi 的 9050 会话网关里所有会话共用 ``global.high.linkup.onl`` 一个地址，
    真正的出口 IP 由用户名里的 ``session-<name>`` 决定。若只哈希 host，整个池
    在日志、timing 与 health 事件里会退化成同一个 net（实测
    ``sha256("global.high.linkup.onl")[:10]`` 对所有会话恒为同一值），出问题时
    无法归因到具体出口。因此这里把会话名一并纳入标识。

    注意：本函数只影响**归因标识**；隔离判定仍走 ``_proxy_network()``，域名
    入口在那里返回空 -> 不做 /24 级隔离，避免一个坏出口连坐整个网关。
    """
    try:
        parsed = urllib.parse.urlsplit(url)
    except (TypeError, ValueError):
        return ""
    host = str(parsed.hostname or "").strip().lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host  # 普通 ip:port 出口：host 本身已经是出口标识
    except (TypeError, ValueError):
        pass
    match = re.search(r"session-([0-9A-Za-z]{4,32})", str(parsed.username or ""))
    return "%s|%s" % (host, match.group(1)) if match else host


def proxy_network_fingerprint(url: str) -> str:
    """Stable, non-reversible identifier safe for timing files and logs."""
    network = _proxy_network(url)
    if not network:
        network = _session_route_key(url)
    if not network:
        return "unknown"
    return hashlib.sha256(network.encode("utf-8")).hexdigest()[:10]


def _proxy_endpoint_fingerprint(url: str) -> str:
    """Hash a complete route so credentials and raw endpoints never enter health events."""
    value = str(url or "").strip()
    if not value:
        return "unknown"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]


def _safe_reason(reason: str) -> str:
    value = re.sub(r"[^a-z0-9_]+", "_", str(reason or "unknown").lower()).strip("_")
    return (value or "unknown")[:48]


def _breaker_open_in_state(state: dict, pool: str, now: float | None = None) -> bool:
    current = time.time() if now is None else now
    item = (state.get("health") or {}).get(pool)
    if not isinstance(item, dict):
        return False
    try:
        return float(item.get("open_until") or 0) > current
    except (TypeError, ValueError):
        return False


def pool_circuit_open(pool: str) -> bool:
    found = {"open": False}

    def _read(path: Path) -> None:
        found["open"] = _breaker_open_in_state(_read_prefetch_state(path), pool)

    _with_prefetch_lock(_read)
    return bool(found["open"])


def _quarantine_seconds() -> int:
    return _env_int("DPR_PROXY_QUARANTINE_SEC", 1200, 60, 3600)


def _breaker_seconds() -> int:
    return _env_int("DPR_PROXY_BREAKER_SEC", 300, 60, 1800)


def _endpoint_quarantine_seconds() -> int:
    # Transport failures are usually one bad exit/port, not an entire /24.
    # Thirty seconds is long enough to avoid an immediate reuse but short
    # enough that a transient provider blip cannot park a payment for minutes.
    return _env_int("DPR_PROXY_ENDPOINT_QUARANTINE_SEC", 30, 5, 300)


def _half_open_seconds() -> int:
    return _env_int("DPR_PROXY_HALF_OPEN_SEC", 10, 5, 60)


def _network_quarantined_in_state(
    state: dict, pool: str, url: str, now: float | None = None
) -> bool:
    network = _proxy_network(url)
    if not network:
        return False
    entries = (state.get("quarantine") or {}).get(pool)
    if not isinstance(entries, dict):
        return False
    item = entries.get(network)
    if not isinstance(item, dict):
        return False
    try:
        return float(item.get("until") or 0) > (
            time.time() if now is None else now
        )
    except (TypeError, ValueError):
        return False


def _egress_quarantined_in_state(
    state: dict, pool: str, egress_ip: str, now: float | None = None
) -> bool:
    """Block only the verified exit IP (``cdn-cgi/trace`` ``ip=``), never the
    shared provider gateway /24.  One non-PH exit must not park a whole pool."""
    value = str(egress_ip or "").strip()
    if not value or "/" in value:
        return False
    entries = (state.get("quarantine") or {}).get(pool)
    if not isinstance(entries, dict):
        return False
    item = entries.get(value)
    if not isinstance(item, dict):
        return False
    try:
        return float(item.get("until") or 0) > (
            time.time() if now is None else now
        )
    except (TypeError, ValueError):
        return False


def _endpoint_quarantined_in_state(
    state: dict, pool: str, url: str, now: float | None = None
) -> bool:
    endpoint = _proxy_endpoint_fingerprint(url)
    if endpoint == "unknown":
        return False
    entries = (state.get("endpoint_quarantine") or {}).get(pool)
    if not isinstance(entries, dict):
        return False
    item = entries.get(endpoint)
    if not isinstance(item, dict):
        return False
    try:
        return float(item.get("until") or 0) > (
            time.time() if now is None else now
        )
    except (TypeError, ValueError):
        return False


def _route_quarantined_in_state(
    state: dict, pool: str, url: str, now: float | None = None,
    egress_ip: str = "",
) -> bool:
    return _endpoint_quarantined_in_state(state, pool, url, now) or (
        _egress_quarantined_in_state(state, pool, egress_ip, now)
    )


def _active_quarantine_expiries(
    state: dict, pool: str, now: float | None = None
) -> list[float]:
    current = time.time() if now is None else now
    entries = (state.get("quarantine") or {}).get(pool)
    if not isinstance(entries, dict):
        return []
    expiries: list[float] = []
    for item in entries.values():
        if not isinstance(item, dict):
            continue
        try:
            until = float(item.get("until") or 0)
        except (TypeError, ValueError):
            continue
        if until > current:
            expiries.append(until)
    return expiries


def _active_endpoint_quarantine_expiries(
    state: dict, pool: str, now: float | None = None
) -> list[float]:
    current = time.time() if now is None else now
    entries = (state.get("endpoint_quarantine") or {}).get(pool)
    if not isinstance(entries, dict):
        return []
    expiries: list[float] = []
    for item in entries.values():
        if not isinstance(item, dict):
            continue
        try:
            until = float(item.get("until") or 0)
        except (TypeError, ValueError):
            continue
        if until > current:
            expiries.append(until)
    return expiries


def _is_quarantined(pool: str, url: str) -> bool:
    found = {"blocked": False}

    def _read(path: Path) -> None:
        state = _read_prefetch_state(path)
        found["blocked"] = _route_quarantined_in_state(state, pool, url)

    _with_prefetch_lock(_read)
    return bool(found["blocked"])


def _quarantine_kind(pool: str, url: str) -> str:
    found = {"kind": ""}

    def _read(path: Path) -> None:
        state = _read_prefetch_state(path)
        # The egress IP is only known after a trace probe, so a pre-extraction
        # candidate can normally only be matched against its endpoint
        # fingerprint. Legacy JSON consumers also retain the historical
        # authoritative subnet check; manager profiles deliberately do not use
        # old subnet records as a provider-wide block.
        if _endpoint_quarantined_in_state(state, pool, url):
            found["kind"] = "endpoint"
        elif _verified_capacity_hook is None and _network_quarantined_in_state(state, pool, url):
            found["kind"] = "subnet"

    _with_prefetch_lock(_read)
    return str(found["kind"])


def _authoritative_network_failure(reason: str) -> bool:
    """Only proven non-PH routes justify blocking every exit in a subnet."""
    value = _safe_reason(reason)
    return any(
        marker in value
        for marker in ("country_mismatch", "region_mismatch", "unsupported_country")
    )


def _claim_half_open_probe(pool: str) -> bool:
    """Allow one strict recovery probe at a time while a breaker is open."""
    claimed = {"value": False}

    def _update(path: Path) -> None:
        state = _read_prefetch_state(path)
        now = time.time()
        health = state["health"].get(pool)
        if not isinstance(health, dict):
            claimed["value"] = True
            return
        try:
            open_until = float(health.get("open_until") or 0)
        except (TypeError, ValueError):
            open_until = 0.0
        if open_until <= now:
            health["open_until"] = 0.0
            health["half_open_at"] = 0.0
            state["health"][pool] = health
            _write_prefetch_state(path, state)
            claimed["value"] = True
            return
        try:
            half_open_at = float(health.get("half_open_at") or 0)
        except (TypeError, ValueError):
            half_open_at = 0.0
        if half_open_at > now:
            return
        health["half_open_at"] = now + _half_open_seconds()
        state["health"][pool] = health
        _write_prefetch_state(path, state)
        claimed["value"] = True

    _with_prefetch_lock(_update)
    return bool(claimed["value"])


# Optional manager-only capacity hook. Legacy consumers keep the old JSON
# inventory behavior; a broker profile uses its real SQLite standby count.
_verified_capacity_hook = None


def _is_instant_extract_pool(pool: str) -> bool:
    """该池的出口是「调用时现抽」，容量不体现在 ready 预取队列里。

    ProxyApi 静态会话池（9050 网关 + session 名）就是这种：每次取号都从网关按
    session 名现抽一个新出口，可用 session 近万个，既不需要也不应该预热进
    ready 队列。基于队列的容量模型对它不适用，队列型熔断也不该把它拖死。
    """
    if _pool_provider(pool) != "proxyapi":
        return False
    try:
        import proxyapi_session_pool  # noqa: PLC0415

        return bool(proxyapi_session_pool.enabled())
    except Exception:  # noqa: BLE001
        return False


def _has_verified_capacity(state: dict, pool: str) -> bool:
    if _verified_capacity_hook is not None:
        return bool(_verified_capacity_hook(pool))
    if _available_ready_items(state, pool):
        return True
    # 即时抽取型池的容量不在队列里。若仍按 ready 判，这个闸门对它恒为
    # False，几次偶发传输抖动就能把整池熔断；而熔断后取号路径会被
    # pool_circuit_open 直接拒绝，等于自己堵死了换出口的路。
    return _is_instant_extract_pool(pool)


def _record_proxy_health(pool: str, url: str, ok: bool, reason: str,
                         egress_ip: str = "", event_id: str | None = None) -> dict:
    """Persist route health without turning one exit into a provider outage.

    Transport failures quarantine the endpoint (30s).  An authoritative
    non-region result quarantines the verified egress IP (or, when no trace IP
    was available, that single endpoint) for the long window — never the
    provider gateway /24 shared by every sticky session.
    """
    result = {"open": False, "open_for_sec": 0, "consecutive_failures": 0}
    network = _proxy_network(url)
    network_id = proxy_network_fingerprint(url)
    endpoint_id = _proxy_endpoint_fingerprint(url)
    safe_reason = _safe_reason(reason)

    def _update(path: Path) -> None:
        state = _read_prefetch_state(path)
        now = time.time()
        health = state["health"].get(pool)
        if not isinstance(health, dict):
            health = {}
        receipts = health.get("broker_feedback_receipts")
        receipts = receipts if isinstance(receipts, list) else []
        if event_id is not None:
            if not isinstance(event_id, str) or not re.fullmatch(r"[a-f0-9]{32}", event_id):
                raise ValueError("invalid_health_event_id")
            if event_id in receipts:
                result["replayed"] = True
                return
            health["broker_feedback_receipts"] = [*receipts[-255:], event_id]
        raw_events = health.get("events")
        if not isinstance(raw_events, list):
            raw_events = []
        window = _env_int("DPR_PROXY_BREAKER_WINDOW_SEC", 300, 60, 1800)
        events = []
        for event in raw_events:
            if not isinstance(event, dict):
                continue
            try:
                at = float(event.get("at") or 0)
            except (TypeError, ValueError):
                continue
            if now - at <= window:
                events.append({
                    "at": at,
                    "ok": bool(event.get("ok")),
                    "reason": _safe_reason(str(event.get("reason") or "unknown")),
                    "network_id": str(event.get("network_id") or "unknown")[:10],
                    "endpoint_id": str(event.get("endpoint_id") or "unknown")[:20],
                })
        current_event = {
            "at": now,
            "ok": bool(ok),
            "reason": safe_reason,
            "network_id": network_id,
            "endpoint_id": endpoint_id,
        }
        events.append(current_event)
        try:
            consecutive = int(health.get("consecutive_failures") or 0)
        except (TypeError, ValueError):
            consecutive = 0

        def _clean_active(entries: object, limit: int = 64) -> dict:
            if not isinstance(entries, dict):
                return {}
            cleaned = {}
            for key, item in entries.items():
                if not isinstance(item, dict):
                    continue
                try:
                    until = float(item.get("until") or 0)
                except (TypeError, ValueError):
                    continue
                if until > now:
                    cleaned[str(key)] = item
            return dict(
                sorted(
                    cleaned.items(),
                    key=lambda pair: float(pair[1]["until"]),
                    reverse=True,
                )[:limit]
            )

        if ok:
            consecutive = 0
            health["last_success_at"] = now
            # A successful strict business + PH probe is stronger evidence than
            # an older timeout. It immediately closes the breaker and releases
            # this route/network instead of waiting for a fixed cooldown.
            events = [current_event]
            if endpoint_id != "unknown":
                endpoint_entries = state["endpoint_quarantine"].get(pool)
                if isinstance(endpoint_entries, dict):
                    endpoint_entries.pop(endpoint_id, None)
                    state["endpoint_quarantine"][pool] = _clean_active(endpoint_entries)
            egress = str(egress_ip or "").strip()
            if egress and "/" not in egress:
                egress_entries = state["quarantine"].get(pool)
                if isinstance(egress_entries, dict):
                    egress_entries.pop(egress, None)
                    state["quarantine"][pool] = _clean_active(egress_entries)
        else:
            consecutive += 1
            health["last_failure_at"] = now
            # Timeouts, resets and refused ports are endpoint-local until proven
            # otherwise. This preserves the other preverified B2/Nov exits even
            # when a provider allocates all of them from one /24.
            if endpoint_id != "unknown" and not _authoritative_network_failure(safe_reason):
                endpoint_entries = state["endpoint_quarantine"].get(pool)
                if not isinstance(endpoint_entries, dict):
                    endpoint_entries = {}
                endpoint_entries[endpoint_id] = {
                    "until": now + _endpoint_quarantine_seconds(),
                    "reason": safe_reason,
                    "network_id": network_id,
                }
                state["endpoint_quarantine"][pool] = _clean_active(endpoint_entries)
            # An authoritative non-region result blocks the verified exit IP
            # only. Without a trace IP we quarantine that endpoint instead of
            # the whole gateway (the pre-2026-09-17 rule stopped entire pools
            # because every sticky session shares one gateway address).
            if _authoritative_network_failure(safe_reason):
                egress = str(egress_ip or "").strip()
                if egress and "/" not in egress:
                    pool_quarantine = state["quarantine"].get(pool)
                    if not isinstance(pool_quarantine, dict):
                        pool_quarantine = {}
                    pool_quarantine[egress] = {
                        "until": now + _quarantine_seconds(),
                        "reason": safe_reason,
                        "network_id": network_id,
                    }
                    state["quarantine"][pool] = _clean_active(pool_quarantine)
                elif (_verified_capacity_hook is None and network
                      and safe_reason.startswith("runtime_")):
                    # The legacy consumer's runtime country report predates
                    # trace egress capture; retain its established subnet
                    # block. Strict probe paths (including region-aware tests)
                    # write endpoint-only state when no trace IP is known.
                    pool_quarantine = state["quarantine"].get(pool)
                    if not isinstance(pool_quarantine, dict):
                        pool_quarantine = {}
                    pool_quarantine[network] = {
                        "until": now + _quarantine_seconds(),
                        "reason": safe_reason,
                        "network_id": network_id,
                    }
                    state["quarantine"][pool] = _clean_active(pool_quarantine)
                elif endpoint_id != "unknown":
                    endpoint_entries = state["endpoint_quarantine"].get(pool)
                    if not isinstance(endpoint_entries, dict):
                        endpoint_entries = {}
                    endpoint_entries[endpoint_id] = {
                        "until": now + _quarantine_seconds(),
                        "reason": safe_reason,
                        "network_id": network_id,
                    }
                    state["endpoint_quarantine"][pool] = _clean_active(endpoint_entries)

        events = events[-40:]
        health["events"] = events
        health["consecutive_failures"] = consecutive
        health["last_reason"] = safe_reason
        health["last_network_id"] = network_id
        try:
            open_until = float(health.get("open_until") or 0)
        except (TypeError, ValueError):
            open_until = 0.0
        recent_failures = sum(not event["ok"] for event in events)
        min_samples = _env_int("DPR_PROXY_BREAKER_MIN_SAMPLES", 5, 2, 20)
        threshold = _env_float("DPR_PROXY_BREAKER_THRESHOLD", 0.30, 0.10, 1.0)
        consecutive_limit = _env_int("DPR_PROXY_BREAKER_CONSECUTIVE", 3, 2, 10)
        failed_endpoints = {
            str(event.get("endpoint_id") or "")
            for event in events
            if not event["ok"] and str(event.get("endpoint_id") or "") not in {"", "unknown"}
        }
        extract_failures = sum(
            not event["ok"] and str(event.get("reason") or "").startswith("extract_")
            for event in events
        )
        failure_spread = len(failed_endpoints) >= _env_int(
            "DPR_PROXY_BREAKER_DISTINCT_ENDPOINTS", 2, 2, 8
        ) or extract_failures >= consecutive_limit
        should_open = (
            not ok
            and failure_spread
            # A refill/API problem must not disable already-verified exits.
            # The breaker becomes provider-wide only after usable capacity is
            # actually exhausted.
            and not _has_verified_capacity(state, pool)
            and (
                consecutive >= consecutive_limit
                or (len(events) >= min_samples and recent_failures / len(events) > threshold)
            )
        )
        if ok:
            open_until = 0.0
            health["half_open_at"] = 0.0
        elif should_open:
            open_until = max(open_until, now + _breaker_seconds())
            try:
                half_open_at = float(health.get("half_open_at") or 0)
            except (TypeError, ValueError):
                half_open_at = 0.0
            if half_open_at <= now:
                health["half_open_at"] = now + _half_open_seconds()
        elif open_until <= now:
            open_until = 0.0
            health["half_open_at"] = 0.0
        health["open_until"] = open_until
        state["health"][pool] = health
        _write_prefetch_state(path, state)
        result.update({
            "open": open_until > now,
            "open_for_sec": max(0, int(open_until - now)),
            "consecutive_failures": consecutive,
            "recent_samples": len(events),
            "recent_failures": recent_failures,
            "reason": safe_reason,
            "network_id": network_id,
            "endpoint_id": endpoint_id,
        })

    _with_prefetch_lock(_update)
    return result


def report_proxy_failure(pool: str, url: str, reason: str) -> dict:
    """Feed a real pre-charge transport/region failure back into pool health."""
    name = str(pool or "").strip().lower()
    if _pool_provider(name) not in _KNOWN_POOLS or not url:
        return {"open": False, "ignored": True}
    result = _record_proxy_health(name, url, False, "runtime_" + _safe_reason(reason))
    print(
        "[proxy-health] runtime fail pool=%s net=%s reason=%s breaker=%s"
        % (name, result.get("network_id"), result.get("reason"), "open" if result.get("open") else "closed")
    )
    return result


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        del req, fp, code, msg, headers, newurl
        return None


def _classify_probe_error(exc: BaseException) -> str:
    parts = []
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen and len(parts) < 5:
        seen.add(id(current))
        parts.append(str(current).lower())
        current = current.__cause__ or current.__context__
    detail = " ".join(parts)
    if "timed out" in detail or "timeout" in detail:
        return "timeout"
    if "tunnel connection failed" in detail or "proxyerror" in detail:
        return "proxy_rejected"
    if "connection refused" in detail:
        return "connection_refused"
    if "reset" in detail or "remote end closed" in detail:
        return "connection_reset"
    if "ssl" in detail or "certificate" in detail or "tls" in detail:
        return "tls_error"
    return "transport_error"


def _probe_once(proxy: str, target: str) -> dict:
    request = urllib.request.Request(
        target,
        headers={
            "User-Agent": "oaics-proxy-health/1",
            "Accept": "application/json,text/plain,*/*",
            "Connection": "close",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
        _NoRedirect(),
    )
    started = time.monotonic()
    try:
        with opener.open(request, timeout=_probe_timeout()) as response:
            status = int(getattr(response, "status", 200) or 200)
            body = response.read(16384).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            body = exc.read(16384).decode("utf-8", "replace")
        except Exception:
            body = ""
    except Exception as exc:
        return {
            "transport": False,
            "status": None,
            "body": "",
            "error": _classify_probe_error(exc),
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    return {
        # 401/403 are expected without account credentials and prove the route
        # reached the target. A 5xx is rejected so provider-generated 503s do
        # not enter the ready queue.
        "transport": 100 <= status < 500,
        "status": status,
        "body": body,
        "error": "" if status < 500 else "http_5xx",
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
    }


def _probe_proxy(pool: str, url: str) -> dict:
    """Unauthenticated L7 reachability plus authoritative region trace."""
    started = time.monotonic()
    business = _probe_once(url, PROXY_BUSINESS_PROBE_URL)
    if not business.get("transport"):
        return {
            "ok": False,
            "reason": "business_" + _safe_reason(str(business.get("error") or "unreachable")),
            "country": "",
            "egress_ip": "",
            "business_status": business.get("status"),
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    geo = _probe_once(url, PROXY_GEO_PROBE_URL)
    if not geo.get("transport") or int(geo.get("status") or 0) != 200:
        return {
            "ok": False,
            "reason": "geo_" + _safe_reason(str(geo.get("error") or "unreachable")),
            "country": "",
            "egress_ip": "",
            "business_status": business.get("status"),
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    geo_body = str(geo.get("body") or "")
    match = re.search(r"(?m)^loc=([A-Z]{2})\s*$", geo_body)
    country = match.group(1) if match else ""
    ip_match = re.search(r"(?m)^ip=([0-9A-Fa-f:.]+)\s*$", geo_body)
    egress_ip = ip_match.group(1) if ip_match else ""
    expected_country = _pool_region(pool).upper()
    if country != expected_country:
        return {
            "ok": False,
            "reason": "country_mismatch" if country else "country_missing",
            "country": country,
            "egress_ip": egress_ip,
            "business_status": business.get("status"),
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        }
    return {
        "ok": True,
        "reason": "verified",
        "country": country,
        "egress_ip": egress_ip,
        "business_status": business.get("status"),
        "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        "verified_at": time.time(),
        "pool": pool,
    }


class PrefetchSourceDeferred(Exception):
    """A manager supplier gate is waiting, not evidence of a bad proxy route."""
    def __init__(self, seconds):
        value = float(seconds)
        self.retry_after_seconds = max(0.05, min(86400.0, value)) if math.isfinite(value) else 30.0
        super().__init__("source_deferred")


def _extract_acceptable_proxy(
    pool: str,
    *,
    health_key: str | None = None,
    max_attempts: int | None = None,
) -> tuple[str, dict]:
    """Extract, validate and retry without ever exposing an unverified proxyhub IP."""
    health_pool = health_key or pool
    recovery_probe = False
    if pool_circuit_open(health_pool) and not _is_instant_extract_pool(health_pool):
        if not _claim_half_open_probe(health_pool):
            print("[proxy-health] skip pool=%s breaker=open" % health_pool)
            return "", {"ok": False, "reason": "circuit_open"}
        recovery_probe = True
    attempts = 1 if recovery_probe else _probe_attempts(pool)
    if max_attempts is not None:
        attempts = max(1, min(attempts, int(max_attempts)))
    last = {"ok": False, "reason": "extract_empty"}
    for _attempt in range(1, attempts + 1):
        if (not recovery_probe and pool_circuit_open(health_pool)
                and not _is_instant_extract_pool(health_pool)):
            last = {"ok": False, "reason": "circuit_open"}
            break
        try:
            url = extract_named_pool(pool)
        except PrefetchSourceDeferred as exc:
            return "", {"ok": False, "reason": "source_deferred",
                        "retry_after_seconds": exc.retry_after_seconds}
        except Exception as exc:
            last = {"ok": False, "reason": "extract_" + type(exc).__name__.lower()}
            state = _record_proxy_health(health_pool, "", False, str(last["reason"]))
            print(
                "[proxy-health] reject pool=%s net=unknown reason=%s breaker=%s"
                % (health_pool, last["reason"], "open" if state.get("open") else "closed")
            )
            continue
        if not url:
            last = {"ok": False, "reason": "extract_empty"}
            _record_proxy_health(health_pool, "", False, str(last["reason"]))
            continue
        network_id = proxy_network_fingerprint(url)
        quarantine_kind = _quarantine_kind(health_pool, url)
        # A half-open probe may retest one endpoint before its short quarantine
        # expires. It may never bypass an authoritative non-PH subnet block.
        if quarantine_kind and not (recovery_probe and quarantine_kind == "endpoint"):
            quarantine_reason = quarantine_kind + "_quarantined"
            last = {"ok": False, "reason": quarantine_reason, "network_id": network_id}
            # The original transport/region failure already contributed one
            # health sample when this subnet entered quarantine.  Providers
            # commonly return the same sticky subnet several times in a row;
            # counting each duplicate as a fresh outage can trip the circuit
            # breaker and discard unrelated, already-verified ready entries.
            # Reject the duplicate without extending quarantine or changing
            # provider health.  A genuinely new candidate is still probed and
            # recorded normally below.
            breaker_open = pool_circuit_open(health_pool)
            print(
                "[proxy-health] reject pool=%s net=%s reason=%s breaker=%s"
                % (health_pool, network_id, quarantine_reason, "open" if breaker_open else "closed")
            )
            if pool in _sticky_pools():
                # B2Proxy normally returns the same sticky route throughout a
                # short extraction burst.  Stop this acquisition immediately;
                # the caller can use the other pool or wait for the background
                # prefetch cycle instead of burning two identical API calls.
                break
            continue
        if not _probe_enabled(pool):
            return url, {"ok": True, "reason": "probe_disabled", "verified_at": 0}
        probe = _probe_proxy(pool, url)
        probe["network_id"] = network_id
        state = _record_proxy_health(
            health_pool, url, bool(probe.get("ok")),
            str(probe.get("reason") or "unknown"),
            egress_ip=str(probe.get("egress_ip") or ""),
        )
        if probe.get("ok") and not state.get("open"):
            print(
                "[proxy-health] verified pool=%s net=%s country=%s business=%s elapsed_ms=%s"
                % (
                    health_pool,
                    network_id,
                    probe.get("country") or "-",
                    probe.get("business_status") if probe.get("business_status") is not None else "-",
                    probe.get("elapsed_ms"),
                )
            )
            return url, probe
        last = probe
        print(
            "[proxy-health] reject pool=%s net=%s reason=%s breaker=%s"
            % (health_pool, network_id, probe.get("reason"), "open" if state.get("open") else "closed")
        )
    return "", last


def proxy_health_snapshot(pool: str = "proxyhub") -> dict:
    """Return only non-sensitive health facts for diagnostics and release smoke."""
    result: dict = {
        "pool": pool,
        "open": False,
        "ready": 0,
        "ready_networks": 0,
        "quarantined": 0,
        "endpoint_quarantined": 0,
        "network_quarantined": 0,
    }

    def _read(path: Path) -> None:
        state = _read_prefetch_state(path)
        now = time.time()
        item = (state.get("health") or {}).get(pool)
        if not isinstance(item, dict):
            item = {}
        try:
            open_until = float(item.get("open_until") or 0)
        except (TypeError, ValueError):
            open_until = 0.0
        network_quarantine = len(_active_quarantine_expiries(state, pool, now))
        endpoint_quarantine = len(
            _active_endpoint_quarantine_expiries(state, pool, now)
        )
        ready_items = _available_ready_items(state, pool)
        aging_items = _aging_ready_items(ready_items, pool, now)
        ready_networks = {
            str(entry.get("network_id") or "unknown") for entry in ready_items
        }
        result.update({
            "open": open_until > now,
            "open_for_sec": max(0, int(open_until - now)),
            "consecutive_failures": int(item.get("consecutive_failures") or 0),
            "recent_samples": len(item.get("events") or []) if isinstance(item.get("events"), list) else 0,
            "last_reason": _safe_reason(str(item.get("last_reason") or "")),
            "last_network_id": str(item.get("last_network_id") or "")[:10],
            "ready": len(ready_items),
            "fresh": max(0, len(ready_items) - len(aging_items)),
            "aging": len(aging_items),
            "high_water": _prefetch_depth(pool),
            "low_water": _prefetch_low_water(pool),
            "ready_networks": len(ready_networks),
            "quarantined": network_quarantine + endpoint_quarantine,
            "endpoint_quarantined": endpoint_quarantine,
            "network_quarantined": network_quarantine,
        })

    _with_prefetch_lock(_read)
    return result


def _ready_items(pool: str, item: object) -> list[dict]:
    values = item if isinstance(item, list) else ([item] if isinstance(item, dict) else [])
    valid: list[dict] = []
    seen: set[str] = set()
    for candidate in values:
        if not isinstance(candidate, dict):
            continue
        url = str(candidate.get("url") or "").strip()
        if not url.startswith(("http://", "https://")) or url in seen:
            continue
        try:
            age = time.time() - float(candidate.get("at"))
        except (TypeError, ValueError):
            continue
        if age < 0 or age > _pool_ttl(pool):
            continue
        if _probe_enabled(pool):
            try:
                verified_at = float(candidate.get("verified_at") or 0)
            except (TypeError, ValueError):
                verified_at = 0
            if candidate.get("verified") is not True or verified_at <= 0:
                continue
        valid.append(candidate)
        seen.add(url)
    return valid


def _available_ready_items(state: dict, pool: str) -> list[dict]:
    """Return verified, live entries that are not covered by route quarantine."""
    now = time.time()
    return [
        item
        for item in _ready_items(pool, (state.get("ready") or {}).get(pool))
        if not _route_quarantined_in_state(
            state, pool, str(item.get("url") or ""), now,
            egress_ip=str(item.get("egress_ip") or ""),
        )
    ]


def _aging_ready_items(items: list[dict], pool: str, now: float | None = None) -> list[dict]:
    """Return usable entries that should be replaced before hard expiry."""
    current = time.time() if now is None else now
    refresh_age = _pool_ttl(pool) - _refresh_ahead_seconds(pool)
    result: list[dict] = []
    for item in items:
        try:
            age = current - float(item.get("at") or 0)
        except (TypeError, ValueError):
            continue
        if age >= refresh_age:
            result.append(item)
    return result


def _pool_inventory_in_state(state: dict, pool: str, now: float | None = None) -> dict:
    """Credential-free inventory facts used by the reserve scheduler."""
    current = time.time() if now is None else now
    items = _available_ready_items(state, pool)
    aging = _aging_ready_items(items, pool, current)
    return {
        "ready": len(items),
        "fresh": max(0, len(items) - len(aging)),
        "aging": len(aging),
        "high": _prefetch_depth(pool),
        "low": _prefetch_low_water(pool),
        "breaker_open": _breaker_open_in_state(state, pool, current),
        "items": items,
    }


def proxy_availability_snapshot(region: str | None = None) -> dict:
    """Return a credential-free capacity and retry hint for the scheduler.

    A ready proxy can wake one waiting payment immediately.  If no proxy is
    ready, the hint follows the earliest circuit-breaker expiry.  Sticky pools
    also respect their active subnet quarantine; the background warmer can
    still wake tasks early if it finds a genuinely different route.
    """
    requested = str(
        region or os.environ.get("DPR_BILLING_REGION") or ""
    ).strip().lower()
    pools = _pool_options(
        (_load_pay_cfg().get("proxy_pool") or {}),
        region=requested or None,
    )
    result: dict = {
        "ready_count": 0,
        "ready_pools": 0,
        "cooling_pools": 0,
        "retry_after_seconds": _env_int("DPR_PROXY_RETRY_FLOOR_SEC", 10, 5, 300),
    }

    def _read(path: Path) -> None:
        state = _read_prefetch_state(path)
        now = time.time()
        floor = _env_int("DPR_PROXY_RETRY_FLOOR_SEC", 10, 5, 300)
        ceiling = _env_int("DPR_PROXY_RETRY_MAX_SEC", 60, 30, 3600)
        ready_count = 0
        ready_pools = 0
        cooling_pools = 0
        available_at: list[float] = []
        sticky = _sticky_pools()
        for pool in pools:
            items = (
                []
                if _breaker_open_in_state(state, pool, now)
                else _available_ready_items(state, pool)
            )
            if items:
                ready_count += len(items)
                ready_pools += 1
                available_at.append(now)
                continue
            health = (state.get("health") or {}).get(pool)
            if not isinstance(health, dict):
                health = {}
            try:
                open_until = float(health.get("open_until") or 0)
            except (TypeError, ValueError):
                open_until = 0.0
            if open_until > now:
                cooling_pools += 1
                try:
                    half_open_at = float(health.get("half_open_at") or 0)
                except (TypeError, ValueError):
                    half_open_at = 0.0
                available_at.append(
                    min(open_until, half_open_at if half_open_at > now else now + floor)
                )
                continue
            if pool in sticky:
                expiries = _active_quarantine_expiries(state, pool, now)
                expiries.extend(_active_endpoint_quarantine_expiries(state, pool, now))
                if expiries:
                    cooling_pools += 1
                    available_at.append(min(expiries))
                    continue
            # No known cooldown: let the next background warmup cycle decide.
            available_at.append(now + floor)
        wait = floor
        if ready_count:
            wait = 5
        elif available_at:
            wait = max(floor, math.ceil(min(available_at) - now))
        result.update({
            "ready_count": ready_count,
            "ready_pools": ready_pools,
            "cooling_pools": cooling_pools,
            "retry_after_seconds": max(5, min(ceiling, int(wait))),
        })

    _with_prefetch_lock(_read)
    return result


def _ready_valid(pool: str, item: object) -> str:
    items = _ready_items(pool, item)
    return str(items[0].get("url") or "") if items else ""


def _store_ready(
    pool: str,
    url: str,
    probe: dict | None = None,
    *,
    replace_aging: bool = False,
) -> bool:
    """Atomically add a verified route, optionally swapping the oldest aging one.

    Refresh-ahead never removes the old route before its replacement passes
    both strict probes.  The state transaction removes one aging entry and adds
    the new route together, so consumers cannot observe a refresh-created gap.
    """
    if not url:
        return False
    if _probe_enabled(pool) and not (isinstance(probe, dict) and probe.get("ok")):
        return False
    stored = {"value": False}

    def _write(path: Path) -> None:
        state = _read_prefetch_state(path)
        if (
            _breaker_open_in_state(state, pool)
            or _route_quarantined_in_state(
                state, pool, url, egress_ip=str((probe or {}).get("egress_ip") or "")
            )
        ):
            return
        items = _available_ready_items(state, pool)
        now = time.time()
        high = _prefetch_depth(pool)
        verified_at = 0.0
        if isinstance(probe, dict):
            try:
                verified_at = float(probe.get("verified_at") or 0)
            except (TypeError, ValueError):
                verified_at = 0.0
        replacement = {
            "url": url,
            "at": now,
            "verified": bool(
                isinstance(probe, dict) and probe.get("ok") and _probe_enabled(pool)
            ),
            "verified_at": verified_at,
            "country": str((probe or {}).get("country") or "")[:2],
            "egress_ip": str((probe or {}).get("egress_ip") or "")[:45],
            "network_id": proxy_network_fingerprint(url),
            "business_status": (probe or {}).get("business_status"),
        }
        duplicate = next(
            (item for item in items if str(item.get("url") or "") == url), None
        )
        if duplicate is not None:
            if not replace_aging or duplicate not in _aging_ready_items(items, pool, now):
                return
            # Sticky providers may renew the same route. A fresh strict probe is
            # sufficient to extend its local lease; replace the aging record in
            # the same state transaction instead of letting it cross hard TTL.
            items[items.index(duplicate)] = replacement
            state["ready"][pool] = items
            _write_prefetch_state(path, state)
            stored["value"] = True
            return
        if len(items) >= high:
            aging = _aging_ready_items(items, pool, now) if replace_aging else []
            if not aging:
                return
            oldest = min(
                aging,
                key=lambda item: float(item.get("at") or 0),
            )
            items.remove(oldest)
        items.append(replacement)
        # A concurrent process can only enter through the same state lock, but
        # keep the high-water invariant explicit for corrupted/legacy input.
        if len(items) > high:
            items = sorted(
                items, key=lambda item: float(item.get("at") or 0), reverse=True
            )[:high]
        state["ready"][pool] = items
        _write_prefetch_state(path, state)
        stored["value"] = True

    _with_prefetch_lock(_write)
    return bool(stored["value"])


def _pop_ready_from_state(state: dict, pool: str) -> dict:
    items = _available_ready_items(state, pool)
    if not items:
        state["ready"].pop(pool, None)
        return {}
    selected = items.pop(0)
    if items:
        state["ready"][pool] = items
    else:
        state["ready"].pop(pool, None)
    return selected


def _reserve_inventory_plan(only_pool: str | None = None) -> dict[str, dict]:
    """Return one safe scheduling decision per pool without performing I/O."""
    configured = _pool_options((_load_pay_cfg().get("proxy_pool") or {}))
    if only_pool:
        configured = [pool for pool in configured if pool == only_pool]
    plans: dict[str, dict] = {}

    def _read(path: Path) -> None:
        state = _read_prefetch_state(path)
        now = time.time()
        all_pools = _pool_options((_load_pay_cfg().get("proxy_pool") or {}))
        all_facts = {
            pool: _pool_inventory_in_state(state, pool, now) for pool in all_pools
        }
        total_ready = sum(int(facts["ready"]) for facts in all_facts.values())
        ready_pools = sum(int(facts["ready"]) > 0 for facts in all_facts.values())
        critical = total_ready < 4 or ready_pools < min(2, len(all_pools))
        for pool in configured:
            facts = all_facts.get(pool) or _pool_inventory_in_state(state, pool, now)
            ready = int(facts["ready"])
            high = int(facts["high"])
            low = int(facts["low"])
            aging = int(facts["aging"])
            if ready >= high and not aging:
                continue
            priority = 0 if critical and ready <= low else (
                1 if ready <= low else (2 if ready < high else 3)
            )
            not_before = now
            if facts.get("breaker_open"):
                health = (state.get("health") or {}).get(pool)
                if not isinstance(health, dict):
                    health = {}
                try:
                    half_open_at = float(health.get("half_open_at") or 0)
                except (TypeError, ValueError):
                    half_open_at = 0.0
                if half_open_at > now:
                    try:
                        open_until = float(health.get("open_until") or 0)
                    except (TypeError, ValueError):
                        open_until = 0.0
                    not_before = min(
                        value for value in (half_open_at, open_until) if value > now
                    )
                # Missing/elapsed half_open_at means one producer may try now;
                # _claim_half_open_probe() remains the cross-process arbiter.
            plans[pool] = {
                "priority": priority,
                "not_before": not_before,
                "ready": ready,
                "fresh": int(facts["fresh"]),
                "aging": aging,
                "high": high,
                "low": low,
            }

    _with_prefetch_lock(_read)
    return plans


def reserve_workers_running() -> bool:
    with _RESERVE_CONDITION:
        return bool(
            not _RESERVE_STOP
            and _RESERVE_THREADS
            and any(thread.is_alive() for thread in _RESERVE_THREADS)
        )


def _reserve_workers_present() -> bool:
    """Include a stopped generation still completing bounded provider I/O."""
    with _RESERVE_CONDITION:
        return any(thread.is_alive() for thread in _RESERVE_THREADS)


def _reserve_backoff_seconds(failures: int) -> int:
    return min(60, 5 * (2 ** max(0, min(4, failures - 1))))


def request_refill(pool: str | None = None, *, priority: int | None = None) -> bool:
    """Merge a refill signal into the two-worker queue.

    There is never more than one queued or in-flight job per provider.  A job
    that succeeds re-plans its own remaining shortfall, so four simultaneous
    consumers cannot lose three refill requests behind a boolean single-flight
    flag, while they also cannot cause four duplicate API calls.
    """
    name = str(pool or "").strip().lower()
    if name and _pool_provider(name) not in _KNOWN_POOLS:
        return False
    if not reserve_workers_running():
        return False
    plans = _reserve_inventory_plan(name or None)
    if not plans:
        return False
    preferred = _scheduler_order(list(plans), 0)
    rank = {name: index for index, name in enumerate(preferred)}
    ordered_names = sorted(
        plans,
        key=lambda item: (int(plans[item]["priority"]), rank.get(item, len(rank))),
    )
    submitted = False
    global _RESERVE_SEQUENCE
    with _RESERVE_CONDITION:
        if _RESERVE_STOP:
            return False
        now = time.time()
        for candidate in ordered_names:
            plan = plans[candidate]
            requested_priority = int(plan["priority"])
            if priority is not None:
                requested_priority = min(requested_priority, max(0, int(priority)))
            existing = _RESERVE_PENDING.get(candidate)
            if existing is not None:
                if requested_priority < int(existing.get("priority") or 0):
                    existing["priority"] = requested_priority
                continue
            if candidate in _RESERVE_INFLIGHT:
                continue
            _RESERVE_SEQUENCE += 1
            _RESERVE_PENDING[candidate] = {
                "priority": requested_priority,
                "sequence": _RESERVE_SEQUENCE,
                "not_before": max(
                    float(plan.get("not_before") or now),
                    float(_RESERVE_NEXT_AT.get(candidate) or 0),
                ),
            }
            _RESERVE_STATS["submitted"] = int(_RESERVE_STATS["submitted"]) + 1
            submitted = True
        if submitted:
            _RESERVE_CONDITION.notify_all()
    return submitted


def _reserve_take_job(generation: int) -> str:
    with _RESERVE_CONDITION:
        while True:
            if _RESERVE_STOP or generation != _RESERVE_GENERATION:
                return ""
            now = time.time()
            eligible = [
                (int(job.get("priority") or 0), int(job.get("sequence") or 0), pool)
                for pool, job in _RESERVE_PENDING.items()
                if pool not in _RESERVE_INFLIGHT
                and float(job.get("not_before") or 0) <= now
            ]
            if eligible:
                _priority, _sequence, pool = min(eligible)
                _RESERVE_PENDING.pop(pool, None)
                _RESERVE_INFLIGHT.add(pool)
                _RESERVE_STATS["started"] = int(_RESERVE_STATS["started"]) + 1
                busy = int(_RESERVE_STATS["busy"]) + 1
                _RESERVE_STATS["busy"] = busy
                _RESERVE_STATS["max_busy"] = max(
                    int(_RESERVE_STATS["max_busy"]), busy
                )
                return pool
            future = [
                max(0.05, float(job.get("not_before") or now) - now)
                for pool, job in _RESERVE_PENDING.items()
                if pool not in _RESERVE_INFLIGHT
            ]
            _RESERVE_CONDITION.wait(timeout=min(future) if future else 10.0)


def _reserve_worker_loop(generation: int) -> None:
    while True:
        pool = _reserve_take_job(generation)
        if not pool:
            return
        attempted = False
        stored = False
        duplicate = False
        try:
            # The job may have gone stale while waiting behind another pool or
            # a second process. Recheck under the state lock before any network
            # request. A reserve job deliberately gets one candidate only; a
            # bad provider returns to the fair queue instead of monopolising a
            # worker for three sequential 20+6+6 second attempts.
            current_plan = _reserve_inventory_plan(pool).get(pool)
            if (
                current_plan
                and float(current_plan.get("not_before") or 0) <= time.time()
            ):
                attempted = True
                url, probe = _extract_acceptable_proxy(pool, max_attempts=1)
                if url and probe.get("ok"):
                    # A bounded stop can return while provider I/O is still in
                    # progress. Never let that retired generation write after a
                    # new generation starts. This transaction performs no
                    # network I/O, so holding the scheduler lock is safe.
                    with _RESERVE_CONDITION:
                        if not _RESERVE_STOP and generation == _RESERVE_GENERATION:
                            stored = _store_ready(
                                pool, url, probe, replace_aging=True
                            )
                    duplicate = not stored
        except Exception as exc:
            attempted = True
            print("[prefetch] reserve %s fail %s" % (pool, type(exc).__name__))
        callback = None
        with _RESERVE_CONDITION:
            current_generation = generation == _RESERVE_GENERATION
            if current_generation:
                _RESERVE_INFLIGHT.discard(pool)
                _RESERVE_STATS["busy"] = max(
                    0, int(_RESERVE_STATS["busy"]) - 1
                )
            active = not _RESERVE_STOP and current_generation
            if active and stored:
                _RESERVE_FAILURES[pool] = 0
                _RESERVE_NEXT_AT[pool] = 0.0
                _RESERVE_STATS["stored"] = int(_RESERVE_STATS["stored"]) + 1
                callback = _RESERVE_ON_READY
            elif active and attempted:
                if duplicate:
                    # A healthy sticky provider returning the same route is not
                    # an outage. Throttle for one short interval, but do not let
                    # duplicate responses accumulate into a 60-second failure
                    # backoff just as the final cached entry is consumed.
                    _RESERVE_FAILURES[pool] = 0
                    _RESERVE_NEXT_AT[pool] = time.time() + 5
                    key = "duplicate"
                else:
                    failures = int(_RESERVE_FAILURES.get(pool) or 0) + 1
                    _RESERVE_FAILURES[pool] = failures
                    _RESERVE_NEXT_AT[pool] = (
                        time.time() + _reserve_backoff_seconds(failures)
                    )
                    key = "failed"
                _RESERVE_STATS[key] = int(_RESERVE_STATS[key]) + 1
            _RESERVE_CONDITION.notify_all()
        if callable(callback):
            try:
                callback()
            except Exception as exc:
                print("[prefetch] ready callback %s" % type(exc).__name__)
        if not _RESERVE_STOP and generation == _RESERVE_GENERATION:
            request_refill(pool)


def start_reserve_workers(workers: int | None = None, *, on_ready=None) -> dict:
    """Start an idempotent, fixed-size proxy producer pool (two by default)."""
    requested = workers
    if requested is None:
        requested = _env_int("DPR_PROXY_RESERVE_THREADS", 2, 0, 8)
    # 2026-09-17: cap raised 4 -> 8 (PH+EG six pools must fill independently).
    requested = max(0, min(8, int(requested)))
    if requested <= 0:
        return reserve_runtime_snapshot()
    global _RESERVE_GENERATION, _RESERVE_STOP, _RESERVE_ON_READY
    with _RESERVE_CONDITION:
        alive = [thread for thread in _RESERVE_THREADS if thread.is_alive()]
        _RESERVE_THREADS[:] = alive
        if _RESERVE_STOP and alive:
            # stop_reserve_workers() is intentionally bounded: a producer may
            # still be finishing one network request when its join times out.
            # Do not overlap that retired generation with a fresh set of two
            # producers. The coordinator will retry start after they exit.
            return reserve_runtime_snapshot(include_inventory=False)
        if not _RESERVE_STOP and alive:
            if on_ready is not None:
                _RESERVE_ON_READY = on_ready
            missing = max(0, requested - len(alive))
            if missing:
                used = {thread.name for thread in alive}
                indexes = [
                    index
                    for index in range(requested + len(alive) + 4)
                    if f"proxy-preparer-{index}" not in used
                ][:missing]
                replacements = [
                    threading.Thread(
                        target=_reserve_worker_loop,
                        args=(_RESERVE_GENERATION,),
                        name=f"proxy-preparer-{index}",
                        daemon=True,
                    )
                    for index in indexes
                ]
                _RESERVE_THREADS.extend(replacements)
                for thread in replacements:
                    thread.start()
            return reserve_runtime_snapshot(include_inventory=False)
        _RESERVE_GENERATION += 1
        generation = _RESERVE_GENERATION
        _RESERVE_STOP = False
        _RESERVE_ON_READY = on_ready
        _RESERVE_PENDING.clear()
        _RESERVE_INFLIGHT.clear()
        _RESERVE_FAILURES.clear()
        _RESERVE_NEXT_AT.clear()
        _RESERVE_STATS.update({
            "submitted": 0,
            "started": 0,
            "stored": 0,
            "failed": 0,
            "duplicate": 0,
            "busy": 0,
            "max_busy": 0,
        })
        threads = [
            threading.Thread(
                target=_reserve_worker_loop,
                args=(generation,),
                name=f"proxy-preparer-{index}",
                daemon=True,
            )
            for index in range(requested)
        ]
        _RESERVE_THREADS.extend(threads)
        for thread in threads:
            thread.start()
    request_refill()
    return reserve_runtime_snapshot()


def stop_reserve_workers(timeout: float = 2.0) -> dict:
    """Wake idle producers and stop accepting new work; network I/O stays bounded."""
    global _RESERVE_GENERATION, _RESERVE_STOP, _RESERVE_ON_READY
    with _RESERVE_CONDITION:
        _RESERVE_STOP = True
        _RESERVE_GENERATION += 1
        _RESERVE_PENDING.clear()
        _RESERVE_INFLIGHT.clear()
        _RESERVE_STATS["busy"] = 0
        _RESERVE_ON_READY = None
        threads = list(_RESERVE_THREADS)
        _RESERVE_CONDITION.notify_all()
    deadline = time.monotonic() + max(0.0, float(timeout))
    for thread in threads:
        remaining = max(0.0, deadline - time.monotonic())
        thread.join(remaining)
    with _RESERVE_CONDITION:
        _RESERVE_THREADS[:] = [thread for thread in threads if thread.is_alive()]
    return reserve_runtime_snapshot()


def reserve_runtime_snapshot(*, include_inventory: bool = True) -> dict:
    """Return credential-free producer and water-level telemetry."""
    pools: dict[str, dict] = {}
    if include_inventory:
        configured = _pool_options((_load_pay_cfg().get("proxy_pool") or {}))

        def _read(path: Path) -> None:
            state = _read_prefetch_state(path)
            now = time.time()
            for pool in configured:
                facts = _pool_inventory_in_state(state, pool, now)
                pools[pool] = {
                    key: int(facts[key])
                    for key in ("ready", "fresh", "aging", "high", "low")
                }

        _with_prefetch_lock(_read)
    with _RESERVE_CONDITION:
        alive = sum(thread.is_alive() for thread in _RESERVE_THREADS)
        now = time.time()
        for pool, facts in pools.items():
            facts.update({
                "pending": pool in _RESERVE_PENDING,
                "inflight": pool in _RESERVE_INFLIGHT,
                "failures": int(_RESERVE_FAILURES.get(pool) or 0),
                "retry_in_seconds": max(
                    0, int(math.ceil(float(_RESERVE_NEXT_AT.get(pool) or 0) - now))
                ),
            })
        return {
            "enabled": bool(not _RESERVE_STOP and alive),
            "workers": alive,
            "busy": int(_RESERVE_STATS["busy"]),
            "max_busy": int(_RESERVE_STATS["max_busy"]),
            "pending": sorted(_RESERVE_PENDING),
            "inflight": sorted(_RESERVE_INFLIGHT),
            "submitted": int(_RESERVE_STATS["submitted"]),
            "started": int(_RESERVE_STATS["started"]),
            "stored": int(_RESERVE_STATS["stored"]),
            "failed": int(_RESERVE_STATS["failed"]),
            "duplicate": int(_RESERVE_STATS["duplicate"]),
            "pools": pools,
        }


def _legacy_refill_async(pool: str) -> None:
    with _REFILL_THREAD_LOCK:
        if pool in _REFILLING:
            return
        _REFILLING.add(pool)

    def run() -> None:
        try:
            url, probe = _extract_acceptable_proxy(pool)
            if url and _store_ready(pool, url, probe):
                print("[prefetch] ready 池=%s" % pool)
        except Exception as exc:
            print("[prefetch] refill %s fail %s" % (pool, type(exc).__name__))
        finally:
            with _REFILL_THREAD_LOCK:
                _REFILLING.discard(pool)

    threading.Thread(target=run, name=f"prefetch-{pool}", daemon=True).start()


def _refill_async(pool: str) -> None:
    if os.environ.get("DPR_PROXY_CONSUMER_ONLY") == "1":
        return  # A dedicated consumer must never create a second producer.
    if request_refill(pool):
        return
    if reserve_workers_running():
        # A running manager may already own this pool or have reached its high
        # watermark. Never fall through and create an untracked third producer.
        return
    if _reserve_workers_present():
        return
    if _reserve_owned_by_other_process():
        return
    _legacy_refill_async(pool)


def warmup_prefetch() -> None:
    """Keep verified queues filled; queue-only when reserve workers are active."""
    if reserve_workers_running():
        request_refill()
        return
    if _reserve_workers_present():
        return
    if _reserve_owned_by_other_process():
        return
    pools = _pool_options((_load_pay_cfg().get("proxy_pool") or {}))
    missing: list[str] = []

    def _inspect(path: Path) -> None:
        state = _read_prefetch_state(path)
        changed = False
        for pool in pools:
            if _breaker_open_in_state(state, pool):
                # Do not sleep until the full breaker deadline. The extractor
                # claims at most one half-open PH/business probe every 10s and
                # a success immediately closes the breaker.
                missing.append(pool)
                continue
            items = _available_ready_items(state, pool)
            if items:
                if state["ready"].get(pool) != items:
                    state["ready"][pool] = items
                    changed = True
            elif pool in state["ready"]:
                state["ready"].pop(pool, None)
                changed = True
            shortfall = max(0, _prefetch_depth(pool) - len(items))
            if (
                shortfall
                and _pool_is_sticky(pool)
                and (
                    _active_quarantine_expiries(state, pool)
                    or _active_endpoint_quarantine_expiries(state, pool)
                )
            ):
                # Probe a sticky provider once per warmup cycle while one of
                # its routes is quarantined. Four parallel extractions would
                # normally return the same route and create log/API churn.
                shortfall = 1
            missing.extend([pool] * shortfall)
        if changed:
            _write_prefetch_state(path, state)

    _with_prefetch_lock(_inspect)
    if not missing:
        return

    def _one(pool: str) -> None:
        try:
            url, probe = _extract_acceptable_proxy(pool)
            if url and _store_ready(pool, url, probe):
                print("[prefetch] warmup 池=%s" % pool)
        except Exception as exc:
            print("[prefetch] warmup %s fail %s" % (pool, type(exc).__name__))

    workers = min(4, len(missing))
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="prefetch-warm") as pool:
        list(pool.map(_one, missing))


def take_ready(
    *, allow_sync: bool = True, region: str | None = None
) -> tuple[str, str]:
    """Consume a prefetched IP by configured preference; refill in the background.

    Without ``DPR_PROXY_PREFERRED_POOLS`` the durable cursor preserves the
    historical round-robin policy. Production can prefer B2/Nov while retaining
    every other configured provider as immediate failover. ``region`` selects
    the PH (default) or EG inventory; unset falls back to ``DPR_BILLING_REGION``.
    """
    if _reserve_owned_by_other_process():
        allow_sync = False
    cfg = _load_pay_cfg()
    selected_region = str(
        region or os.environ.get("DPR_BILLING_REGION") or "ph"
    ).strip().lower()
    if selected_region not in _POOL_REGIONS:
        selected_region = "ph"
    pools = _pool_options(
        cfg.get("proxy_pool") or {}, region=selected_region
    )
    if not pools:
        return "", ""
    chosen = {"pool": pools[0], "url": ""}

    def _consume(path: Path) -> None:
        state = _read_prefetch_state(path)
        start = state["cursor"] % len(pools)
        ordered = _scheduler_order(pools, start)
        pool = ordered[0]
        # Prefer any already-verified candidate before performing synchronous
        # provider extraction.  Previously the cursor-selected empty pool could
        # force a fresh API call while another pool's ready queue sat unused.
        for candidate in ordered:
            if (_breaker_open_in_state(state, candidate)
                    and not _is_instant_extract_pool(candidate)):
                continue
            item = _pop_ready_from_state(state, candidate)
            if item:
                pool = candidate
                chosen["url"] = str(item.get("url") or "")
                break
        if not chosen["url"]:
            for candidate in ordered:
                if (_is_instant_extract_pool(candidate)
                        or not _breaker_open_in_state(state, candidate)):
                    pool = candidate
                    break
        # If no ready item was found, ``pool`` remains the first non-open pool
        # and will be used for one synchronous extraction below.
        # A scheduler capacity check is not a provider turn. Advance only when
        # a route is consumed now, or a synchronous extraction will follow.
        if chosen["url"] or allow_sync:
            state["cursor"] = state["cursor"] + 1
        _write_prefetch_state(path, state)
        chosen["pool"] = pool

    _with_prefetch_lock(_consume)
    pool = chosen["pool"]
    url = chosen["url"]
    if url:
        print("[proxy] prefetch 池=%s net=%s" % (pool, proxy_network_fingerprint(url)))
        _refill_async(pool)
        return url, pool
    if not allow_sync:
        # Payment workers must never spend minutes synchronously exhausting
        # provider APIs/probes. Background refills run independently per pool;
        # the worker returns a safe NO_CHARGE wait and is event-woken on success.
        for candidate in _scheduler_order(pools, 0):
            _refill_async(candidate)
        return "", pool
    url, _probe = _extract_acceptable_proxy(pool)
    if url:
        print("[proxy] fresh 池=%s net=%s" % (pool, proxy_network_fingerprint(url)))
        _refill_async(pool)
        return url, pool
    for other in _scheduler_order(pools, 0):
        if other == pool:
            continue
        url, _probe = _extract_acceptable_proxy(other)
        if url:
            print("[proxy] fresh 池=%s net=%s" % (other, proxy_network_fingerprint(url)))
            _refill_async(other)
            return url, other
    _refill_async(pool)
    return "", pool


def acquire_named_proxy(pool: str) -> str:
    """Consume one verified proxy from exactly ``pool`` without cross-pool fallback.

    This remains for callers that explicitly require one provider. Codex Credits
    uses ``take_ready`` with an isolated state file so qualified PH providers can
    be preheated without consuming Plus/Pro ready entries.
    """
    if _reserve_owned_by_other_process():
        return ""
    name = str(pool or "").strip().lower()
    if name not in _KNOWN_POOLS or not _pool_enabled(name):
        return ""
    proxy_cfg = _load_pay_cfg().get("proxy_pool") or {}
    if name == "b2proxy" and not _b2proxy_api_url(proxy_cfg):
        return ""
    if name == "novproxy" and not _novproxy_api_url(proxy_cfg):
        return ""
    # Exact-provider callers get a fresh IP and never consume a shared ready
    # queue. Cross-provider scheduling belongs in take_ready/failover_proxy.
    health_key = "codex_" + name
    # Only the provider pacing lock is shared with subscription checkout.
    # Health/quarantine state is namespaced so an exact-provider workload cannot
    # trip the regular breaker or discard a ready entry used by other callers.
    url, _probe = _extract_acceptable_proxy(name, health_key=health_key)
    if url:
        print("[proxy] exact fresh 池=%s net=%s" % (name, proxy_network_fingerprint(url)))
    return url


def fresh_proxy(region: str | None = None) -> str:
    """生成全新代理（每次调用 = 新 IP）。所有启用池持久调度。"""
    url, _pool = take_ready(region=region)
    return url


def failover_proxy(failed_pool: str) -> tuple[str, str]:
    """Consume a fresh proxy from a *different* pool in the same region.

    This is reserved for an authoritative, pre-charge region mismatch.  It
    deliberately leaves the customer round-robin cursor unchanged: the
    failed order gets one immediate alternate route without silently stealing
    the next customer's scheduled turn. Health feedback removes only the
    rejected endpoint or authoritative non-region subnet, preserving other
    exits. Cross-region failover is never attempted: an EG order can only use
    EG exits (and vice versa) because checkout validates exit vs billing.
    """
    managed_child = _reserve_owned_by_other_process()
    cfg = _load_pay_cfg()
    failed = str(failed_pool or "").strip().lower()
    pools = _pool_options(
        cfg.get("proxy_pool") or {}, region=_pool_region(failed)
    )
    alternatives = _scheduler_order(
        [pool for pool in pools if pool != failed], 0
    )
    if failed not in pools or not alternatives:
        return "", ""
    chosen = {"pool": alternatives[0], "url": ""}

    def _consume(path: Path) -> None:
        state = _read_prefetch_state(path)
        # Health feedback quarantines only the rejected route/network. Keep
        # unrelated verified exits from that provider available to later tasks.
        for pool in alternatives:
            if _breaker_open_in_state(state, pool):
                continue
            item = _pop_ready_from_state(state, pool)
            url = str(item.get("url") or "")
            if not url:
                continue
            chosen["pool"] = pool
            chosen["url"] = url
            break
        _write_prefetch_state(path, state)

    _with_prefetch_lock(_consume)
    pool = chosen["pool"]
    url = chosen["url"]
    if url:
        print("[proxy] failover prefetch 池=%s net=%s" % (pool, proxy_network_fingerprint(url)))
        _refill_async(pool)
        return url, pool
    if managed_child:
        return "", ""
    for pool in alternatives:
        url, _probe = _extract_acceptable_proxy(pool)
        if url:
            print("[proxy] failover fresh 池=%s net=%s" % (pool, proxy_network_fingerprint(url)))
            _refill_async(pool)
            return url, pool
    return "", ""


def replacement_proxy(prefer_pool: str = "", region: str | None = None) -> str:
    """New sticky IP for a radar retry. Does not consume the customer round-robin cursor."""
    prefer = str(prefer_pool or os.environ.get("DPR_PREFETCH_POOL") or "").lower()
    selected_region = str(
        region
        or (_pool_region(prefer) if prefer else "")
        or os.environ.get("DPR_BILLING_REGION")
        or "ph"
    ).strip().lower()
    if selected_region not in _POOL_REGIONS:
        selected_region = "ph"
    cfg = _load_pay_cfg()
    pools = _pool_options(
        cfg.get("proxy_pool") or {}, region=selected_region
    )
    order = []
    if prefer in pools:
        order.append(prefer)
    order.extend(name for name in _scheduler_order(pools, 0) if name not in order)
    if _reserve_owned_by_other_process():
        chosen = {"pool": "", "url": ""}

        def _consume(path: Path) -> None:
            state = _read_prefetch_state(path)
            for pool in order:
                if _breaker_open_in_state(state, pool):
                    continue
                item = _pop_ready_from_state(state, pool)
                url = str(item.get("url") or "")
                if not url:
                    continue
                chosen["pool"] = pool
                chosen["url"] = url
                break
            _write_prefetch_state(path, state)

        _with_prefetch_lock(_consume)
        if chosen["url"]:
            os.environ["DPR_PREFETCH_POOL"] = chosen["pool"]
            print(
                "[proxy] replacement prefetch 池=%s net=%s"
                % (chosen["pool"], proxy_network_fingerprint(chosen["url"]))
            )
        return chosen["url"]
    for pool in order:
        url, _probe = _extract_acceptable_proxy(pool)
        if url:
            os.environ["DPR_PREFETCH_POOL"] = pool
            print("[proxy] replacement 池=%s net=%s" % (pool, proxy_network_fingerprint(url)))
            _refill_async(pool)
            return url
    return ""


# A manager-mode processor cannot read legacy inventory or extract suppliers.
# Import failures intentionally stop the processor instead of falling back.
if os.environ.get("PROXY_MANAGER_ENABLED") == "1":
    from proxy_manager.consumer import install as _install_manager_consumer
    _install_manager_consumer(globals())
