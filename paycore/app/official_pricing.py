"""官方定价探针（不建单 / 不登录 / 不扣费）。

原理：chatgpt.com 的 `/backend-anon/checkout_pricing_config/configs/<CC>` 按国家
返回完整价格表，其中：
    amount       —— 对用户展示的金额（tax 指出是含税还是税外）
    psp_override —— Stripe 实际扣款金额（税外口径）

关键结论：国家是 URL 路径段，因此**一个能过 Cloudflare 的出口就能读所有市场**，
不需要每个国家各配一条专线。裸 HTTP 会被 Cloudflare 403，所以由子进程用
headless Chromium 打开定价页并在页面上下文里 fetch 各国家的配置。

对上层只暴露扁平化 rows，缓存 30 分钟。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

# 一个能过 Cloudflare 的出口即可；CA 静态专线经本地网关暴露为无认证 HTTP
DEFAULT_PROXY = os.environ.get("OFFICIAL_PRICE_PROXY", "http://127.0.0.1:18082")

# 常见国家 -> 币种（官方配置里不含币种字段，按国家推导）
CURRENCY = {
    "JP": "JPY", "CA": "CAD", "US": "USD", "GB": "GBP", "PH": "PHP",
    "CL": "CLP", "EG": "EGP", "DE": "EUR", "FR": "EUR", "AU": "AUD",
    "SG": "SGD", "IN": "INR", "BR": "BRL", "MX": "MXN", "KR": "KRW",
    "TW": "TWD", "HK": "HKD", "MY": "MYR", "ID": "IDR", "TH": "THB",
    "VN": "VND", "TR": "TRY", "AE": "AED", "SA": "SAR", "ZA": "ZAR",
}
CURRENCY_TO_CC = {v: k for k, v in CURRENCY.items()}

CACHE_TTL = 1800.0
PROBE_TIMEOUT = 220

_ROOT = Path(__file__).resolve().parent.parent
_PROBE_SCRIPT = _ROOT / "tools" / "official_price_probe.py"

_lock = threading.Lock()
_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def _run_probe(countries: list[str], proxy: str = "") -> dict[str, Any]:
    cmd = [sys.executable, str(_PROBE_SCRIPT),
           "--countries", ",".join(countries), "--proxy", proxy or DEFAULT_PROXY]
    proc = subprocess.run(cmd, cwd=str(_ROOT), capture_output=True, text=True,
                          timeout=PROBE_TIMEOUT)
    out = (proc.stdout or "").strip()
    if not out:
        raise RuntimeError((proc.stderr or "probe produced no output").strip()[-400:])
    try:
        return json.loads(out.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"探价输出无法解析: {out[:200]}") from exc


def normalize(cc: str, config: dict[str, Any]) -> dict[str, Any]:
    """把单国 currency_config 摊平成 [{plan, cycle, amount, tax, psp_amount}]。"""
    rows: list[dict[str, Any]] = []
    for plan, cycles in (config.get("currency_config") or {}).items():
        if not isinstance(cycles, dict):
            continue
        for cycle, info in cycles.items():
            if not isinstance(info, dict):
                continue
            row: dict[str, Any] = {"plan": plan, "cycle": cycle,
                                   "amount": info.get("amount"),
                                   "tax": info.get("tax")}
            psp = info.get("psp_override")
            if isinstance(psp, dict):
                row["psp_amount"] = psp.get("amount")
                row["psp_tax"] = psp.get("tax")
            rows.append(row)
    code = str(config.get("country_code") or cc).upper()
    return {"country_code": code, "currency": CURRENCY.get(code, ""),
            "rows": rows}


def get_many(countries: list[str], *, refresh: bool = False) -> dict[str, Any]:
    """批量探价：命中缓存的直接返回，其余一次浏览器会话内读完。"""
    wanted = [c.strip().upper() for c in countries if c and c.strip()]
    if not wanted:
        raise ValueError("国家列表为空")

    out: dict[str, Any] = {}
    todo: list[str] = []
    now = time.time()
    for cc in wanted:
        hit = _cache.get(cc)
        if not refresh and hit and now - hit[0] < CACHE_TTL:
            data = dict(hit[1])
            data.update(cached=True, age_sec=round(now - hit[0], 1))
            out[cc] = data
        else:
            todo.append(cc)

    if not todo:
        return out

    with _lock:  # 串行化：同一时刻只跑一个 Chromium
        recheck: list[str] = []
        for cc in todo:
            hit = _cache.get(cc)
            if not refresh and hit and time.time() - hit[0] < CACHE_TTL:
                data = dict(hit[1])
                data.update(cached=True, age_sec=round(time.time() - hit[0], 1))
                out[cc] = data
            else:
                recheck.append(cc)

        if recheck:
            payload = _run_probe(recheck)
            exit_info = payload.get("exit") or {}
            for cc in recheck:
                res = (payload.get("results") or {}).get(cc) or {}
                if not res.get("ok"):
                    out[cc] = {"ok": False, "country_code": cc,
                               "error": res.get("error") or "探测失败",
                               "currency": CURRENCY.get(cc, ""),
                               "rows": [], "cached": False}
                    continue
                norm = normalize(cc, res["config"])
                norm["ok"] = True
                norm["exit"] = exit_info
                _cache[cc] = (time.time(), norm)
                data = dict(norm)
                data.update(cached=False, age_sec=0.0)
                out[cc] = data

    return out


def get(country: str, *, refresh: bool = False) -> dict[str, Any]:
    cc = (country or "").strip().upper()
    if not cc:
        raise ValueError("缺少国家代码")
    res = get_many([cc], refresh=refresh).get(cc) or {}
    if not res.get("ok"):
        raise RuntimeError(res.get("error") or "探价失败")
    return res


def pick(rows: list[dict[str, Any]], plan: str, cycle: str = "") -> list[dict[str, Any]]:
    want = (plan or "").lower()
    hits = [r for r in rows if str(r.get("plan", "")).lower() == want] if want else list(rows)
    if cycle:
        c = cycle.lower()
        hits = [r for r in hits if str(r.get("cycle", "")).lower() == c]
    return hits


def clear_cache() -> None:
    with _lock:
        _cache.clear()
