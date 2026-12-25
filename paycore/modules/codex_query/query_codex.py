#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Codex 额度查询工具
==================
通过 ChatGPT 账号 JSON（/api/auth/session 格式）查询 Codex 使用额度，
对应网页端「个性化 -> 使用情况」页面展示的数据。

数据来源（2026-09 抓包确认）:
    GET https://chatgpt.com/backend-api/codex/usage
    请求头: Authorization: Bearer <accessToken> + Cookie: __cf_bm=...
    （__cf_bm 由无头浏览器过 Cloudflare 获取，与出口 IP 绑定，缓存 6 小时）

用法:
    python query_codex.py 账号.json                 # 单个账号
    python query_codex.py "目录路径"                 # 批量扫描目录下所有账号 json
    python query_codex.py "目录1" "目录2" 文件3.json  # 混合
    python query_codex.py --raw '{"accessToken":...}' # 直接粘贴完整 JSON
    python query_codex.py --file accounts.txt        # 每行一个 json 路径

可选:
    --proxy http://127.0.0.1:7895  指定出口代理（默认自动探测 7895->7897->config）
    --refresh-cf                   强制重新过 CF 拿 cookie
    --timeout 30                   单请求超时（秒）
"""
import argparse
import glob
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36")
CF_COOKIE_FILE = os.path.join(_HERE, ".cf_cookies.json")
CF_COOKIE_NAMES = ("cf_clearance", "__cf_bm", "__cflb", "_cfuvid")
ENDPOINT = "https://chatgpt.com/backend-api/codex/usage"

# 出口代理候选（链式代理 7895 为 PH 住宅出口，最稳；7897 为 clash 前置兜底）
PROXY_CANDIDATES = ["http://127.0.0.1:7895", "http://127.0.0.1:7897"]

# 窗口时长人类可读换算
def human_duration(seconds):
    if seconds is None:
        return "-"
    s = int(seconds)
    if s >= 86400 and s % 86400 == 0:
        return f"{s // 86400} 天"
    if s % 3600 == 0:
        return f"{s // 3600} 小时"
    return f"{s // 60} 分钟"


class QueryError(RuntimeError):
    pass


def _load_account(path):
    """从任意路径加载账号 json，返回 dict；自动兼容 WARNING_BANNER 完整格式。"""
    with open(path, encoding="utf-8", errors="replace") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise QueryError(f"{path}: JSON 不是对象")
    if not data.get("accessToken"):
        raise QueryError(f"{path}: 缺少 accessToken（可能不是 /api/auth/session 格式）")
    return data


def _pick_proxy(forced):
    if forced:
        return [forced]
    cands = list(PROXY_CANDIDATES)
    try:
        import config as cfgmod
        ph = cfgmod.get("proxy", "ph")
        if ph and ph not in cands:
            cands.insert(0, ph)
    except Exception:
        pass
    return cands


def _set_env_proxy(proxy):
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
              "ALL_PROXY", "all_proxy"):
        os.environ[k] = proxy


def _clear_env_proxy():
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
              "ALL_PROXY", "all_proxy"):
        os.environ.pop(k, None)


def _http_json(url, token, cookies, timeout):
    headers = {
        "User-Agent": UA,
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            return r.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        if "<html" in body[:300].lower():
            return e.code, {"_cf_blocked": True}
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, {"_raw": body[:300]}
    except Exception as e:
        raise QueryError(f"网络错误: {type(e).__name__}: {e}")


def _load_cf_cookies(proxy):
    """读取本代理对应的 CF cookie 缓存。"""
    if not os.path.exists(CF_COOKIE_FILE):
        return None
    try:
        with open(CF_COOKIE_FILE, encoding="utf-8") as f:
            cache = json.load(f)
    except Exception:
        return None
    if cache.get("proxy") != proxy or cache.get("cookies") is None:
        return None
    if time.time() - cache.get("ts", 0) > 21600:  # 6 小时
        return None
    return cache["cookies"]


def _save_cf_cookies(proxy, cookies):
    with open(CF_COOKIE_FILE, "w", encoding="utf-8") as f:
        json.dump({"ts": time.time(), "proxy": proxy, "cookies": cookies}, f)


def _browser_fetch_cf(proxy, timeout):
    """无头浏览器访问 chatgpt.com 过 CF，抓 __cf_bm 等 cookie。"""
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            os.path.join(_HERE, ".cf_profile"),
            headless=True,
            proxy={"server": proxy} if proxy else None,
            args=["--disable-blink-features=AutomationControlled"])
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        try:
            page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=60000)
        except Exception:
            pass
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if ("__cf_chl_rt_tk" not in page.url
                        and "challenges.cloudflare" not in page.url
                        and page.url.startswith("https://chatgpt.com")):
                    break
            except Exception:
                pass
            page.wait_for_timeout(1500)
        page.wait_for_timeout(2000)
        cf = {c["name"]: c["value"] for c in ctx.cookies("https://chatgpt.com")
              if c["name"] in CF_COOKIE_NAMES}
        ctx.close()
    if not cf:
        raise QueryError("CF 握手失败：未拿到 clearance cookie（出口 IP 可能被风控）")
    return cf


def _query(token, cookies, timeout):
    return _http_json(ENDPOINT, token, cookies, timeout)


def query_account(data, proxy=None, refresh_cf=False, timeout=30):
    """查询单个账号。返回 (ok, result_dict)。"""
    token = data.get("accessToken")
    email = ((data.get("user") or {}).get("email")
             or (data.get("account") or {}).get("id") or "?")
    plan = (data.get("account") or {}).get("planType") or "?"

    last_err = None
    for proxy_url in _pick_proxy(proxy):
        _set_env_proxy(proxy_url)
        cookies = None if refresh_cf else _load_cf_cookies(proxy_url)
        try:
            # 第一轮：缓存 cookie 直连
            status, body = _query(token, cookies, timeout)
            if status == 200 and not body.get("_cf_blocked"):
                return True, {"email": email, "plan": plan, "usage": body,
                              "proxy": proxy_url, "cookies": "cache"}
            # 403 CF 拦截 / 无缓存 → 浏览器过 CF 一次
            if cookies is None or body.get("_cf_blocked") or status == 403:
                cookies = _browser_fetch_cf(proxy_url, timeout)
                _save_cf_cookies(proxy_url, cookies)
                status, body = _query(token, cookies, timeout)
                if status == 200 and not body.get("_cf_blocked"):
                    return True, {"email": email, "plan": plan, "usage": body,
                                  "proxy": proxy_url, "cookies": "fresh"}
                last_err = f"HTTP {status}: {json.dumps(body, ensure_ascii=False)[:200]}"
                if status == 401:
                    return False, {"email": email, "plan": plan, "error": "token 无效/已过期 (401)"}
                # 403 且新 cookie 仍被拦 → 换下一个代理
        except QueryError as e:
            last_err = str(e)
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
        # 该代理不可用，清掉它的 cookie 缓存（IP 绑定）
        if os.path.exists(CF_COOKIE_FILE):
            try:
                with open(CF_COOKIE_FILE, encoding="utf-8") as f:
                    c = json.load(f)
                if c.get("proxy") == proxy_url:
                    os.remove(CF_COOKIE_FILE)
            except Exception:
                pass
    _clear_env_proxy()
    return False, {"email": email, "plan": plan, "error": last_err or "所有代理均失败"}


def render(result):
    """把查询结果渲染成多行文本。"""
    if result.get("error"):
        return (f"✗ {result['email']}  [{result['plan']}]  查询失败: {result['error']}")
    u = result["usage"]
    lines = [f"✓ {result['email']}  [plan_type={u.get('plan_type') or result['plan']}]  (via {result['proxy']}, cf={result['cookies']})"]

    rl = u.get("rate_limit") or {}
    allowed = rl.get("allowed", True)
    reached = rl.get("limit_reached", False)
    state = "可用" if allowed and not reached else ("已达上限!" if reached else "受限")
    lines.append(f"  状态: {state}  allowed={allowed} limit_reached={reached}")

    for name, w in (("主窗口", rl.get("primary_window")), ("次窗口", rl.get("secondary_window"))):
        if not w:
            continue
        dur = human_duration(w.get("limit_window_seconds"))
        used = w.get("used_percent")
        reset = w.get("reset_after_seconds")
        reset_txt = human_duration(reset) if isinstance(reset, (int, float)) else "-"
        lines.append(f"  {name}: 窗口={dur}  已用 {used}%  剩余 {100 - used if isinstance(used, (int, float)) else '-'}%  重置≈{reset_txt}后")

    mu = u.get("model_usage") or {}
    if mu:
        names = ", ".join(f"{m}({'可用' if v.get('available') else '不可用'})"
                          for m, v in sorted(mu.items()))
        lines.append(f"  模型: {names}")

    cr = u.get("credits") or {}
    if cr.get("balance") is not None:
        bal = cr.get("balance")
        bal_txt = "无限" if cr.get("unlimited") else f"${bal}"
        msg = cr.get("approx_cloud_messages") or [0, 0]
        lines.append(f"  Credits: balance={bal_txt}  approx_messages={msg[0]}-{msg[1]}")

    sp = u.get("spend_control") or {}
    if sp:
        lines.append(f"  spend_control: reached={sp.get('reached')} limit={sp.get('individual_limit')}")

    extra = [k for k in ("code_review_rate_limit", "additional_rate_limits", "promo",
                         "rate_limit_reached_type", "rate_limit_reset_credits")
             if u.get(k)]
    if extra:
        lines.append(f"  其他: {', '.join(extra)}")
    return "\n".join(lines)


def collect_paths(args):
    """把命令行参数展开为 json 文件列表。"""
    files = []
    for a in args.paths:
        if os.path.isdir(a):
            files += sorted(glob.glob(os.path.join(a, "*.json")))
        elif os.path.isfile(a):
            files.append(a)
        else:
            print(f"[!] 路径不存在: {a}", file=sys.stderr)
    if args.file:
        with open(args.file, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    files.append(line)
    if args.raw:
        files.append("<raw>")
    # 去重保序
    seen, out = set(), []
    for f in files:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


def main():
    ap = argparse.ArgumentParser(description="查询 ChatGPT 账号的 Codex 额度")
    ap.add_argument("paths", nargs="*", help="账号 json 文件或目录")
    ap.add_argument("--file", default="", help="账号列表文件（每行一个 json 路径）")
    ap.add_argument("--raw", default="", help="直接粘贴完整账号 JSON")
    ap.add_argument("--proxy", default="", help="指定出口代理，如 http://127.0.0.1:7895")
    ap.add_argument("--refresh-cf", action="store_true", help="强制重新过 CF 拿 cookie")
    ap.add_argument("--timeout", type=float, default=30.0, help="单请求超时秒数")
    args = ap.parse_args()

    if not (args.paths or args.file or args.raw):
        ap.print_help()
        sys.exit(1)

    files = collect_paths(args)
    print(f"[*] 共 {len(files)} 个账号待查询\n")

    ok = 0
    for i, f in enumerate(files, 1):
        try:
            if f == "<raw>":
                data = json.loads(args.raw)
                if not data.get("accessToken"):
                    raise QueryError("raw JSON 缺少 accessToken")
                src = "raw"
            else:
                data = _load_account(f)
                src = os.path.basename(f)
            print(f"--- [{i}/{len(files)}] {src} ---", flush=True)
            good, result = query_account(data, proxy=args.proxy or None,
                                         refresh_cf=args.refresh_cf,
                                         timeout=args.timeout)
            if good:
                ok += 1
            print(render(result), flush=True)
        except QueryError as e:
            print(f"✗ {f}: {e}", flush=True)
        except Exception as e:
            print(f"✗ {f}: 未预期异常 {type(e).__name__}: {e}", flush=True)
        print(flush=True)

    print(f"[*] 完成：成功 {ok}/{len(files)}")


if __name__ == "__main__":
    main()
