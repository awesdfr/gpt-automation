#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""抓取登录态 ChatGPT 前端（首页 / business / pricing）与 CDN JS，搜索：
  - team_plan_data / chatgptteamplan 构造方式（seat_type、seat_quantity）
  - 席位类型（default / premium / business / advanced）
  - checkout provider 选择（oaics / open_ai / stripe）

输出：results/business-shell-<ts>/ 下 html + hits.txt，另存 chunk 列表。
用法（VPS）：
  cd /opt/dpr/business && DPR_FRONT='' /opt/dpr/venv/bin/python scripts/business_shell.py \
      --session sessions/promax_research.json --region ph
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)

sys.path.insert(0, BASE)
sys.path.insert(0, "/opt/dpr/菲区充值")
os.environ.setdefault("DPR_FRONT", "")

import pure_pay        # noqa: E402
import oaics_canary    # noqa: E402

RESULTS = os.path.join(BASE, "results")
PAGES = (
    "https://chatgpt.com/",
    "https://chatgpt.com/business",
    "https://chatgpt.com/pricing",
)
PATTERNS = {
    "team_plan_data": re.compile(r"team_plan_data"),
    "chatgptteamplan": re.compile(r"chatgptteamplan"),
    "seat_type": re.compile(r"seat_type|seatType"),
    "seat_quantity": re.compile(r"seat_quantity|seatQuantity"),
    "premium": re.compile(r"[Pp]remium"),
    "oaics": re.compile(r"oaics"),
    "checkout_provider": re.compile(r"checkout_provider|checkoutProvider"),
    "workspace_name": re.compile(r"workspace_name|workspaceName"),
}
JS_RE = re.compile(r'"(https://cdn\.oaistatic\.com/[^"]+?\.js[^"]*)"')


def log(msg: str) -> None:
    print(msg, flush=True)


def get(url: str, headers: dict, timeout=45):
    req = urllib.request.Request(url, headers=headers)
    try:
        with pure_pay.open_request(req, pure_pay._active_proxy(), timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return -1, f"{type(exc).__name__}: {exc}"


def clips(text: str, pat: re.Pattern, width: int = 220, limit: int = 4):
    out = []
    for m in list(pat.finditer(text))[:limit]:
        out.append(text[max(0, m.start() - width):m.end() + width].replace("\n", " "))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--session", required=True)
    ap.add_argument("--region", default="ph")
    ap.add_argument("--max-js", type=int, default=80)
    args = ap.parse_args()

    proxy, pool = oaics_canary._canary_proxy(region=args.region)
    if not proxy:
        log("[x] 无可用出口")
        return 4
    pure_pay._bind_payment_proxy(proxy)
    acct = json.load(open(args.session, encoding="utf-8"))
    diag: dict = {}
    acct = pure_pay.refresh_session(acct, diagnostics=diag)
    hdrs, cookie = pure_pay.build_account_env(acct)
    h = dict(hdrs)
    h.update({
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none", "Upgrade-Insecure-Requests": "1",
        "Cookie": cookie,
    })

    outdir = os.path.join(RESULTS, "business-shell-%s" % time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(outdir, exist_ok=True)
    js_urls: set = set()
    summary: dict = {"pool": pool, "pages": [], "hits": {}}

    for page in PAGES:
        st, html = get(page, h)
        log("[page] %s HTTP %s len=%d" % (page, st, len(html)))
        summary["pages"].append({"url": page, "status": st, "len": len(html)})
        if st != 200:
            continue
        name = "page-" + re.sub(r"[^a-z0-9]+", "-", page.split("//", 1)[-1]).strip("-") + ".html"
        open(os.path.join(outdir, name), "w", encoding="utf-8").write(html)
        found = set(JS_RE.findall(html))
        found |= {"https://chatgpt.com" + u for u in re.findall(r'"(/cdn/assets/[^"]+\.js)"', html)}
        found |= {"https://chatgpt.com" + u for u in re.findall(r"'/cdn/assets/[^']+\.js'", html)}
        found |= {"https://chatgpt.com" + u for u in re.findall(r'import[\(\s]+"(/cdn/assets/[^"]+\.js)"', html)}
        if not found:
            found = set(re.findall(r"https://cdn\.oaistatic\.com/[^\"\\ ]+?\.js", html))
        log("[page] js found: %d" % len(found))
        js_urls |= found

    hits_file = open(os.path.join(outdir, "hits.txt"), "w", encoding="utf-8")
    for i, js in enumerate(sorted(js_urls)[:args.max_js]):
        jest, body = get(js, {"User-Agent": h["User-Agent"]})
        counts = {k: len(p.findall(body)) for k, p in PATTERNS.items()}
        if not any(counts.values()):
            log("[js %2d] HTTP %s len=%d no-hit %s" % (i, jest, len(body), js.split("/")[-1][:40]))
            continue
        log("[js %2d] HTTP %s len=%d hits=%s" % (i, jest, len(body),
            {k: v for k, v in counts.items() if v}))
        fname = "chunk-%02d-%s.js" % (i, js.split("/")[-1][-40:])
        open(os.path.join(outdir, fname), "w", encoding="utf-8").write(body)
        summary["hits"][js] = counts
        for k, p in PATTERNS.items():
            for clip in clips(body, p):
                hits_file.write("== %s | %s ==\n%s\n\n" % (k, js, clip))
    hits_file.close()
    json.dump(summary, open(os.path.join(outdir, "summary.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    log("[done] outdir=%s chunks_with_hits=%d" % (outdir, len(summary["hits"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
