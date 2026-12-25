#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""订阅升级 3DS 认证（Stripe.js handleNextAction + Chrome）——升级链的最后一环。

说明：升级 `subscriptions/update` 返回 `requires_action` 时，用其
`payment_intent.client_secret` 调 Stripe.js，在浏览器内完成 3DS2 指纹/认证：
  - 无挑战 → PI succeeded（扣款完成）；
  - 银行挑战（OTP）→ 截图并保持/超时（可用 --keep-open 人工接管）；
  - 被拒 → 回报 Stripe 错误码（如 card_velocity_exceeded=到达发卡行）。

用法（研究 VPS）：
  xvfb-run -a /opt/dpr/venv/bin/python upgrade_3ds.py \
      --client-secret pi_xxx_secret_yyy --out results/3ds.json
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import tempfile
import urllib.parse

HTML = """<!doctype html><html><head><meta charset="utf-8"><title>3DS</title></head>
<body style="font-family:sans-serif">
<div id="log" style="padding:8px;font-size:13px"></div>
<script src="https://js.stripe.com/v3/"></script>
<script>
window.__done = false; window.__result = null;
const logEl = document.getElementById('log');
function log(m){ const line = document.createElement('div'); line.textContent = String(m); logEl.appendChild(line); }
(async () => {
  try {
    const stripe = Stripe("%PK%");
    log('handleNextAction start');
    const r = await stripe.handleNextAction({clientSecret: "%CS%"});
    window.__result = {ok: !r.error,
      status: r.paymentIntent && r.paymentIntent.status,
      error: r.error ? {code: r.error.code, decline_code: r.error.decline_code, message: r.error.message} : null};
    log('result: ' + JSON.stringify(window.__result));
  } catch (e) {
    window.__result = {ok:false, exception: String(e)};
    log('exception: ' + String(e));
  }
  window.__done = true;
})();
</script></body></html>"""


def split_proxy(purl: str) -> dict:
    u = urllib.parse.urlparse(purl)
    return {"server": f"{u.scheme}://{u.hostname}:{u.port}",
            "username": urllib.parse.unquote(u.username or ""),
            "password": urllib.parse.unquote(u.password or "")}


def resolve_proxy(explicit: str, module_dir: str) -> str:
    if explicit:
        return explicit
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    try:
        import upgrade_lib as ul
        tooling = ul.load_tooling(module_dir or None)
        return ul.resolve_proxy(tooling, "") if tooling else ""
    except Exception:  # noqa: BLE001
        return ""


def chrome_path() -> str:
    for p in ("/opt/google/chrome/chrome", "/usr/bin/google-chrome", "/usr/bin/chromium",
              "/usr/bin/chromium-browser"):
        if os.path.isfile(p):
            return p
    return ""  # 交给 Playwright 自带浏览器


async def run(args) -> int:
    from playwright.async_api import async_playwright
    proxy_url = resolve_proxy(args.proxy, args.module_dir)
    proxy = split_proxy(proxy_url) if proxy_url else None

    page_html = HTML.replace("%PK%", args.pk).replace("%CS%", args.client_secret)
    fd, html_path = tempfile.mkstemp(prefix="3ds-", suffix=".html",
                                     dir=os.path.dirname(os.path.abspath(args.out)) or ".")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(page_html)
    os.chmod(html_path, 0o600)

    out_png = os.path.abspath(args.out).replace(".json", "") + "_final.png"
    try:
        async with async_playwright() as pw:
            launch_kwargs = {"headless": args.headless,
                             "args": ["--no-sandbox", "--disable-dev-shm-usage",
                                      "--window-size=460,760"]}
            exe = chrome_path()
            if exe:
                launch_kwargs["executable_path"] = exe
            if proxy:
                launch_kwargs["proxy"] = proxy
            browser = await pw.chromium.launch(**launch_kwargs)
            ctx = await browser.new_context(viewport={"width": 460, "height": 760},
                                            locale="en-US", timezone_id="Asia/Shanghai")
            page = await ctx.new_page()
            page.on("framenavigated", lambda fr: print(f"  [frame] {fr.url[:140]}"))
            await page.goto("file://" + html_path, wait_until="domcontentloaded")
            done = False
            for i in range(args.timeout):
                await asyncio.sleep(1)
                try:
                    done = await page.evaluate("window.__done")
                except Exception:  # noqa: BLE001
                    done = False
                if done:
                    break
                if i and i % 15 == 0:
                    await page.screenshot(path=os.path.abspath(args.out).replace(".json", "") + f"_t{i}.png")
                    print(f"  [{i}s] 等待中…（可能是银行挑战页）")
            result = await page.evaluate("window.__result")
            await page.screenshot(path=out_png, full_page=True)
            for fr in page.frames:
                u = fr.url
                if any(k in u for k in ("hcaptcha", "acs", "3ds", "bank", "methodurl", "online-metrix")):
                    print(f"  [3ds frame] {u[:180]}")
            if not done and args.keep_open:
                print("[3ds] 未完成且 --keep-open：保持浏览器 20 分钟供人工操作…")
                await asyncio.sleep(1200)
            await browser.close()
    finally:
        try:
            os.remove(html_path)
        except OSError:
            pass

    os.makedirs(os.path.dirname(os.path.abspath(args.out)) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"done": done, "result": result, "screenshot": out_png}, f,
                  ensure_ascii=False, indent=1)
    os.chmod(args.out, 0o600)
    print(f"[3ds] done={done} result={json.dumps(result, ensure_ascii=False)}")
    print(f"[3ds] 截图: {out_png}")
    return 0 if (result or {}).get("ok") else 2


def main() -> int:
    ap = argparse.ArgumentParser(description="升级 3DS 认证（Stripe.js + Chrome）")
    ap.add_argument("--client-secret", required=True, help="升级 PI 的 client_secret")
    ap.add_argument("--pk", default=os.environ.get("STRIPE_PUBLISHABLE_KEY", "").strip())
    ap.add_argument("--timeout", type=int, default=90)
    ap.add_argument("--headless", action="store_true", default=False)
    ap.add_argument("--no-headless", dest="headless", action="store_false",
                    help="默认有头（配 xvfb-run）；3DS 指纹更真实")
    ap.add_argument("--keep-open", action="store_true", help="未完成时保持浏览器供人工操作")
    ap.add_argument("--proxy", default="", help="代理 URL（缺省复用 pure_pay 轮换）")
    ap.add_argument("--module-dir", default="")
    ap.add_argument("--out", default="results/3ds.json")
    args = ap.parse_args()
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
