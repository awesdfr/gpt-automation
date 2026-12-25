#!/usr/bin/env python3
"""ProxyApi 静态粘性会话池：固定网关 + 用户名里的 session 名指定 PH 住宅出口。

与 ``_fresh_proxyapi``（/gen 白名单提取）的区别
------------------------------------------------
``/gen`` 每次现取 ``ip:port``，端口即会话；本池固定走
``global.high.linkup.onl:9050``，出口由用户名里的 ``session-<name>`` 决定。

2026-10-16 实测事实（决定本模块的形态）：

* **session 名可任意指定** —— ``11111111`` / ``12345678`` 这类清单外的值
  同样落到 PH 住宅出口，``87654321`` 那次失败属于偶发。
* **同一 session 名重复取样落到同一出口 IP** —— ``77777777`` 两次都是
  ``136.158.232.107``；``29331335`` 在 ``sessTime-10`` 与 ``sessTime-180``
  下都是 ``112.198.99.114``（说明 session→IP 映射与 sessTime 无关，
  sessTime 只决定粘性窗口长度）。
* 因此清单是「种子」而不是上限：种子用完后本模块直接生成新的随机
  session 名，池永不枯竭。

设计取舍：**不做持久化**
------------------------
出口 IP 是动态的（粘性窗口结束后网关侧自行更换），所以「已用集合」没有
落盘价值。本模块只在**进程内**用一个小环形表避开最近刚抽过的 session
（防止同一轮支付连续踩同一个坏出口），不写任何状态文件。

抽取语义（按需求）
------------------
随机抽一个 session → 立刻做出口预检 → 通过就用；不通过就换下一个没抽过的，
直到超出尝试预算。

环境变量
--------
``DPR_PROXYAPI_SESSION_POOL``  池配置文件路径（默认 ``modules/config/proxyapi_session_pool.json``）
``DPR_PROXYAPI_STATIC_POOL``   置 ``0`` 关闭本池
"""
from __future__ import annotations

import json
import os
import random
import re
import subprocess
import threading
import time
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_POOL_PATH = HERE.parent / "config" / "proxyapi_session_pool.json"

DEFAULT_HOST = "global.high.linkup.onl"
DEFAULT_PORT = 9050
DEFAULT_SCHEME = "http"
DEFAULT_SESS_TIME = 180
DEFAULT_ZONE = "custom"
DEFAULT_PATTERN = (
    "USER738114-zone-{zone}-region-{region}-session-{session}"
    "-sessTime-{sess_time}-sessAuto-1"
)

SESSION_RE = re.compile(r"^[0-9]{6,12}$")
SESSION_IN_LINE_RE = re.compile(r"session-(\d{6,12})")
REGION_RE = re.compile(r"region-[A-Za-z]{2}")

# 进程内「最近抽过」环形表：只防连续重复，不做任何持久化。
_RECENT_MAX = 512
_RECENT: OrderedDict[str, float] = OrderedDict()
_LOCK = threading.Lock()
_CACHE: dict = {}


def enabled() -> bool:
    return str(os.environ.get("DPR_PROXYAPI_STATIC_POOL", "1")).strip().lower() not in (
        "0", "false", "no",
    )


def pool_path() -> Path:
    return Path(os.environ.get("DPR_PROXYAPI_SESSION_POOL") or DEFAULT_POOL_PATH)


def _load() -> dict:
    """读池配置（进程内缓存；配置文件变更时按 mtime 失效）。"""
    path = pool_path()
    try:
        stamp = path.stat().st_mtime_ns
    except OSError:
        stamp = 0
    cached = _CACHE.get("cfg")
    if cached and _CACHE.get("stamp") == stamp:
        return cached
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    for key, default in (
        ("host", DEFAULT_HOST), ("port", DEFAULT_PORT), ("scheme", DEFAULT_SCHEME),
        ("zone", DEFAULT_ZONE), ("username_pattern", DEFAULT_PATTERN),
        ("sess_time", DEFAULT_SESS_TIME), ("seeds_path", "proxyapi_sessions.txt"),
    ):
        data.setdefault(key, default)
    data["seeds"] = _read_seeds(data)
    _CACHE["cfg"] = data
    _CACHE["stamp"] = stamp
    return data


def _read_seeds(data: dict) -> list[str]:
    """从 seeds 文件读会话名。同时接受纯会话名与 ProxyApi 生成的整行。"""
    out: list[str] = []
    seeds_path = str(data.get("seeds_path") or "").strip()
    if seeds_path:
        path = Path(seeds_path)
        if not path.is_absolute():
            path = pool_path().parent / path
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            text = ""
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = SESSION_IN_LINE_RE.search(line)
            value = match.group(1) if match else line
            if SESSION_RE.match(value):
                out.append(value)
    for value in (data.get("seeds") or []):
        if isinstance(value, str) and SESSION_RE.match(value.strip()):
            out.append(value.strip())
    return list(dict.fromkeys(out))


def build_username(data: dict, session: str, region: str = "",
                   sess_time: int | None = None) -> str:
    # region 允许由环境变量控制：注册与支付可能需要不同地区的出口，
    # 而调用方（pick_verified）历史上不传 region，写死 "ph" 会让换区失效。
    region = (region or os.environ.get("PROXYAPI_REGION") or "ph").strip().lower()
    pattern = str(data.get("username_pattern") or DEFAULT_PATTERN)
    username = (
        pattern.replace("{session}", str(session))
        .replace("{zone}", str(data.get("zone") or DEFAULT_ZONE))
        .replace("{region}", str(region or "ph").upper())
        .replace("{sess_time}", str(sess_time or data.get("sess_time") or DEFAULT_SESS_TIME))
    )
    # 清单模板里写死的 region 统一改写，避免换区时出口没跟着换。
    return REGION_RE.sub("region-%s" % str(region or "ph").upper(), username)


def build_proxy(session: str, *, region: str = "", sess_time: int | None = None,
                data: dict | None = None) -> str:
    data = data or _load()
    username = build_username(data, session, region, sess_time)
    password = str(data.get("password") or "")
    host = str(data.get("host") or DEFAULT_HOST)
    port = int(data.get("port") or DEFAULT_PORT)
    if not (username and password and host and port):
        return ""
    return "%s://%s:%s@%s:%s" % (
        str(data.get("scheme") or DEFAULT_SCHEME), username, password, host, port,
    )


def _remember(session: str) -> None:
    with _LOCK:
        _RECENT[session] = 0.0
        _RECENT.move_to_end(session)
        while len(_RECENT) > _RECENT_MAX:
            _RECENT.popitem(last=False)


def _is_fresh(session: str) -> bool:
    with _LOCK:
        return session not in _RECENT


def _new_session(rng: random.Random) -> str:
    return "%08d" % rng.randint(10_000_000, 99_999_999)


def pick(*, region: str = "", sess_time: int | None = None,
         data: dict | None = None, rng: random.Random | None = None) -> dict:
    """随机抽一个出口。返回 ``{session, url, region, seeded}``。

    优先从清单里挑没在本进程出现过的会话名；清单太小时退化为随机生成
    （会话名任意即可，实测已验证）。不做任何落盘。
    """
    if not enabled():
        return {}
    data = data or _load()
    rng = rng or random
    seeds = [s for s in (data.get("seeds") or []) if _is_fresh(s)]
    if seeds:
        session = rng.choice(seeds)
        seeded = True
    else:
        session = _new_session(rng)
        seeded = False
    _remember(session)
    url = build_proxy(session, region=region, sess_time=sess_time, data=data)
    if not url:
        return {}
    return {
        "session": session,
        "url": url,
        "region": str(region or "ph").lower(),
        "seeded": seeded,
        "seed_total": len(data.get("seeds") or []),
    }


def precheck(url: str, *, timeout: int = 6, tries: int = 3) -> tuple[bool, str, str]:
    """出口预检：``(通过与否, 说明, 出口 IP)``。两条判据都是瞬时的。

    1. 能经该出口取到公网 IP —— 排除 DEAD / 连接被重置的会话；
    2. ``chatgpt.com/cdn-cgi/trace`` 的 ``loc=`` 与期望区域一致 —— 排除
       落地跑偏（换区建单会被 OpenAI 判 billing country 不匹配）。

    **不要**拿匿名 ``/backend-api/payments/checkout`` 的状态码当判据：匿名 +
    无 sentinel token 时正常出口同样返回 403（Cloudflare 挑战），只有带上
    合成 sentinel token 才是 401。canary 的 ``auth_shape`` 用的就是带 token
    的那条路径。2026-10-16 实测这批 9050 出口带 token 后
    checkout/taxes/confirm 全部返回 401 = 端点健康。
    """
    if not url:
        return False, "空代理地址", ""
    # 单出口内短间隔重试：这批出口的失败是间歇性的（见模块 docstring 的
    # soak 证据），直接把一次失败当成「坏出口」会误杀约三成可用出口。
    ip = ""
    for attempt in range(max(1, tries)):
        proc = subprocess.run(
            ["curl", "-s", "--max-time", str(timeout), "-x", url, "https://api.ipify.org"],
            capture_output=True, text=True,
        )
        value = (proc.stdout or "").strip()
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", value):
            ip = value
            break
        if attempt + 1 < tries:
            time.sleep(1.0)
    if not ip:
        return False, "出口不可达（%d 次尝试）" % tries, ""

    # 粘性确认 —— 支付链是七步跨分钟的连续请求，出口中途换 IP 会让前面几步
    # 的粘性上下文失效。2026-10-16 普查 12 个 session：11 个三次取样 IP 完全
    # 一致，1 个每次都换（跨不同段）；也有 session 在刚建立的头 2~3 分钟内
    # 逐请求轮换、之后才收敛。这类出口必须挡在链路之外。
    #
    # 判据必须宽容：这批出口约四分之一的请求瞬时失败，但恢复后 IP 不变
    # （DEAD -> 同一 IP），所以拿不到第二次 IP 视为「不确定」放行；只有
    # **明确拿到不同 IP** 才判轮换 —— 否则会把大量可用出口误杀。
    time.sleep(1.2)
    second = ""
    for attempt in range(2):
        proc = subprocess.run(
            ["curl", "-s", "--max-time", str(timeout), "-x", url, "https://api.ipify.org"],
            capture_output=True, text=True,
        )
        value = (proc.stdout or "").strip()
        if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", value):
            second = value
            break
        if attempt == 0:
            time.sleep(1.0)
    if second and second != ip:
        return False, "出口轮换（%s -> %s）" % (ip, second), ip

    # trace 也一样抖（soak 里出现过 ipify 失败而 trace 成功、以及反向）。
    # 两次都拿不到才判失败；区域必须确认，因为换区建单要求出口同区。
    loc = ""
    for attempt in range(2):
        proc = subprocess.run(
            ["curl", "-s", "--max-time", str(timeout), "-x", url,
             "-H", "User-Agent: Mozilla/5.0", "https://chatgpt.com/cdn-cgi/trace"],
            capture_output=True, text=True,
        )
        for line in (proc.stdout or "").splitlines():
            if line.startswith("loc="):
                loc = line[4:].strip().upper()
                break
        if loc:
            break
        if attempt == 0:
            time.sleep(1.0)
    if not loc:
        return False, "trace 无 loc（IP=%s）" % ip, ip
    return True, "loc=%s" % loc, ip


def pick_verified(*, region: str = "", attempts: int = 3,
                  sess_time: int | None = None, budget: float = 45.0) -> dict:
    """抽到**预检通过**的出口为止；不过的直接丢掉换下一个没抽过的。

    这就是「检测成功才使用，不成功就换下一条」的落地实现。

    ``budget`` 是硬性总预算（秒）：本函数挂在 ``_build_env`` / 换出口这类
    同步路径上，没有上限时最坏会阻塞 attempts × 2 × timeout 秒，把任务启动
    拖到分钟级。超预算即返回 ``{}``，交给调用方走回退分支。
    """
    wanted = str(region or "ph").upper()
    tried: list[str] = []
    data = _load()
    started = time.monotonic()
    for _ in range(max(1, attempts)):
        if time.monotonic() - started >= budget:
            break
        item = pick(region=region, sess_time=sess_time, data=data)
        if not item:
            return {}
        tried.append(item["session"])
        ok, detail, ip = precheck(item["url"])
        if ok and detail.upper() == "LOC=%s" % wanted:
            item["detail"] = detail
            item["ip"] = ip
            item["tried"] = len(tried)
            return item
    return {
        "failed": tried,
        "attempts": len(tried),
        "elapsed": round(time.monotonic() - started, 1),
        "reason": "budget_exceeded" if len(tried) < max(1, attempts) else "all_failed",
    }


def stats() -> dict:
    data = _load()
    seeds = data.get("seeds") or []
    with _LOCK:
        recent = len(_RECENT)
    return {
        "enabled": enabled(),
        "path": str(pool_path()),
        "host": data.get("host"),
        "port": data.get("port"),
        "seeds": len(seeds),
        "recent_in_process": recent,
        "sess_time": data.get("sess_time"),
        "pattern": data.get("username_pattern"),
    }


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="ProxyApi 静态会话池（无状态）")
    ap.add_argument("cmd", choices=["stats", "pick", "verify"])
    ap.add_argument("--region", default="ph")
    ap.add_argument("--attempts", type=int, default=6)
    a = ap.parse_args()
    if a.cmd == "stats":
        print(json.dumps(stats(), ensure_ascii=False, indent=2))
    elif a.cmd == "pick":
        print(json.dumps(pick(region=a.region), ensure_ascii=False, indent=2))
    else:
        print(json.dumps(pick_verified(region=a.region, attempts=a.attempts),
                         ensure_ascii=False, indent=2))
