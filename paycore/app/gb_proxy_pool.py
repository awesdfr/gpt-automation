"""GB 静态代理池。

背景：服务器原先依赖 proxyapi 的 /gen 接口取出口，但实测无论传
region=GB/US/PH 都返回同一个 IP 203.0.113.10（US 洛杉矶），
地区参数在服务端被忽略。因此改用静态代理列表。

列表格式（一行一条）：
    host:port:user:password

用法：
    from app.gb_proxy_pool import pick
    px = pick()                      # 轮询取一条，返回 http://user:pass@host:port
    px = pick(country="GB")          # 目前只有 GB
    ok, info = probe(px)             # 探活并返回出口信息
"""
from __future__ import annotations

import io
import os
import random
import threading
import time
from typing import Any

POOL_FILE = "/opt/paycore/data/proxies_gb.txt"

_lock = threading.Lock()
_cursor = 0


def _load() -> list[str]:
    """读取代理列表，返回 http://user:pass@host:port 形式。"""
    try:
        with io.open(POOL_FILE, encoding="utf-8-sig") as f:
            raw = [ln.strip() for ln in f if ln.strip()]
    except FileNotFoundError:
        return []
    out = []
    for ln in raw:
        parts = ln.split(":", 3)
        if len(parts) != 4:
            continue
        host, port, user, pw = parts
        out.append("http://{0}:{1}@{2}:{3}".format(user, pw, host, port))
    return out


def count() -> int:
    return len(_load())


def pick(country: str = "GB", rotate: bool = True) -> str:
    """按轮询方式取一条代理。取不到返回空串。"""
    global _cursor
    items = _load()
    if not items:
        return ""
    with _lock:
        if rotate:
            idx = _cursor % len(items)
            _cursor += 1
        else:
            idx = random.randrange(len(items))
    return items[idx]


def pick_many(n: int, country: str = "GB") -> list[str]:
    """取 n 条互不相同的代理，用于批量任务分摊出口。"""
    items = _load()
    if not items:
        return []
    n = min(n, len(items))
    with _lock:
        global _cursor
        start = _cursor % len(items)
        _cursor += n
    return [items[(start + i) % len(items)] for i in range(n)]


def probe(proxy: str, timeout: int = 25) -> tuple[bool, dict[str, Any]]:
    """探活并返回出口信息。代理不可用时返回 (False, {...})。"""
    if not proxy:
        return False, {"error": "empty proxy"}
    try:
        import requests  # noqa: PLC0415

        r = requests.get("https://ipinfo.io/json",
                         proxies={"http": proxy, "https": proxy},
                         timeout=timeout)
        d = r.json()
        return True, {
            "ip": d.get("ip"), "country": d.get("country"),
            "city": d.get("city"), "org": d.get("org"),
        }
    except Exception as exc:  # noqa: BLE001
        return False, {"error": "{0}: {1}".format(type(exc).__name__, str(exc)[:80])}


def healthy(proxy: str) -> bool:
    ok, _ = probe(proxy, timeout=15)
    return ok


if __name__ == "__main__":
    import sys

    total = count()
    print("池内代理数:", total)
    if total == 0:
        sys.exit(1)
    for px in pick_many(3):
        ok, info = probe(px)
        sess = px.split("_session-")[-1][:9] if "_session-" in px else "?"
        if ok:
            print(f"  {sess:10} OK  {info['ip']:16} {info['country']}/{info['city']}  {str(info['org'])[:28]}")
        else:
            print(f"  {sess:10} FAIL {info['error'][:60]}")
