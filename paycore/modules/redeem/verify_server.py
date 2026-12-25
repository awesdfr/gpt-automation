#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""兑换协议支付验证页（生产同款 Stripe.js handleNextAction，人工完成）。

读取 --verify-dir 下最新的 <plan>-<region>-*.json（redeem_pay.py requires_action 时落盘），
在浏览器内完成 hCaptcha / 3DS 挑战；本服务不做任何自动打码或自动挑战。

    python verify_server.py --verify-dir ./verify --port 8099
    # 打开 http://127.0.0.1:8099/<token>.html （token 启动时打印）

远程机器可经 SSH 隧道/HTTPS 隧道访问；Stripe.js 要求 HTTPS 或 localhost。
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import dpr_lib

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

LOCK = threading.Lock()
CTX: dict = {}
LOG_FILE = ""


def log(msg: str) -> None:
    line = "%s %s" % (time.strftime("%F %T"), msg)
    print(line, flush=True)
    if LOG_FILE:
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass


def load_latest() -> bool:
    files = sorted(glob.glob(os.path.join(CTX["dir"], "*.json")), key=os.path.getmtime)
    files = [f for f in files if not f.endswith("response.json")]
    if not files:
        return False
    path = files[-1]
    value = json.load(open(path, encoding="utf-8"))
    with LOCK:
        if CTX.get("file") == path:
            return True
        CTX.update({
            "file": path, "pi": value.get("pi_id", ""),
            "cs": value.get("checkout_session_id", ""),
            "pk": value.get("publishable_key", ""),
            "secret": value.get("client_secret", ""),
            "action": value.get("action_type", ""),
            "region": value.get("region", "ph"),
            "plan": value.get("plan_name", ""),
            "amount": value.get("amount"),
            "currency": value.get("currency", "php"),
        })
    log("[ctx] loaded %s pi=%s action=%s" % (path, CTX["pi"], CTX["action"]))
    return True


def pi_status() -> dict:
    with LOCK:
        cs, pk = CTX.get("cs"), CTX.get("pk")
    if not (cs and pk):
        return {"error": "no context"}
    try:
        snapshot = dpr_lib.payment_page_snapshot(cs, pk)
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)[:200]}
    intent = snapshot.get("payment_intent") or {}
    next_action = intent.get("next_action") or {}
    last_error = intent.get("last_payment_error") or {}
    out = {"status": intent.get("status", ""), "pi": intent.get("id", ""),
           "next_action": next_action.get("type", ""),
           "decline": last_error.get("decline_code", ""),
           "code": last_error.get("code", ""),
           "message": str(last_error.get("message", ""))[:160],
           "http_error": snapshot.get("_http_error")}
    if str(snapshot.get("_http_error")) == "400" and "checkout_not_active_session" in str(snapshot.get("_body", "")):
        out["status"] = "session_inactive"
        out["note"] = "支付会话已失效（已完成/已作废/被后续建单替换）"
    redirect = (next_action.get("redirect_to_url") or {}).get("url") or ""
    if redirect:
        out["next_action_url"] = redirect
    return out


PAGE = """<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pay Verification</title></head>
<body style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:600px;margin:28px auto;padding:0 16px;color:#111">
<h3 style="margin:0 0 6px">Stripe 支付验证 · __REGION__ / __PLAN__ / __AMOUNT__</h3>
<p style="font-size:13px;color:#555;margin:0 0 14px">点击下方按钮，在官方验证窗口完成人机验证（如银行再要求 OTP/App 验证，会继续提示）。完成后保持页面打开。</p>
<button id="go" style="padding:10px 18px;font-size:15px">开始安全验证</button>
<div id="stage" style="margin:16px 0"></div>
<div id="log" style="font-size:13px;color:#444;white-space:pre-wrap;border-top:1px solid #eee;padding-top:10px"></div>
<script src="https://js.stripe.com/v3/"></script>
<script>
var PK='__PK__', SECRET='__SECRET__';
var LOG=function(m){var d=document.createElement('div');d.textContent=new Date().toTimeString().slice(0,8)+' '+String(m);document.getElementById('log').appendChild(d);};
window.__done=false;window.__result=null;var busy=false;
function polling(n){
  if(n>24)return;
  fetch('/status').then(function(r){return r.json();}).then(function(j){
    LOG('pi status: '+JSON.stringify(j));
    if(j.status==='succeeded'){LOG('=== SUCCEEDED ===');window.__result=j;window.__done=true;return;}
    if(j.status==='requires_action'&&j.next_action_url){LOG('bank challenge redirect');location.href=j.next_action_url;return;}
    if(j.status==='requires_payment_method'||j.status==='canceled'){LOG('=== 终态 '+j.status+' ===');window.__done=true;return;}
    setTimeout(function(){polling(n+1);},5000);
  }).catch(function(e){LOG('status err '+e);setTimeout(function(){polling(n+1);},5000);});
}
async function start(){
  if(busy)return; busy=true;
  LOG('Stripe.handleNextAction start');
  try{
    var stripe=Stripe(PK);
    var r=await stripe.handleNextAction({clientSecret:SECRET});
    busy=false;
    LOG('handleNextAction => status='+(r.paymentIntent&&r.paymentIntent.status)+' error='+JSON.stringify(r.error?{code:r.error.code,message:r.error.message}:null));
    polling(0);
  }catch(e){busy=false;LOG('handleNextAction exc '+e);polling(0);}
}
document.getElementById('go').addEventListener('click',start);
</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    token = ""

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/reload":
            return self._send(200, json.dumps({"reloaded": load_latest(), "pi": CTX.get("pi")}),
                              "application/json; charset=utf-8")
        if path == "/%s.html" % Handler.token:
            load_latest()
            with LOCK:
                pk, secret = CTX.get("pk", ""), CTX.get("secret", "")
                amount, currency = CTX.get("amount"), CTX.get("currency", "php")
                region, plan = CTX.get("region", ""), CTX.get("plan", "")
            shown = ("%.2f" % (amount / 100.0)) if amount else ""
            if (currency or "").lower() in ("clp", "jpy"):
                shown = ("%d" % amount) if amount else ""
            html = (PAGE.replace("__PK__", pk).replace("__SECRET__", secret)
                        .replace("__AMOUNT__", f"{shown} {str(currency).upper()}")
                        .replace("__REGION__", str(region).upper())
                        .replace("__PLAN__", plan))
            return self._send(200, html)
        if path == "/status":
            load_latest()
            return self._send(200, json.dumps(pi_status(), ensure_ascii=False),
                              "application/json; charset=utf-8")
        return self._send(404, "not found", "text/plain")

    def log_message(self, fmt, *args):
        log("[http] " + (fmt % args))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-dir", default="./verify")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--token", default="")
    args = parser.parse_args()

    global LOG_FILE
    os.makedirs(args.verify_dir, exist_ok=True)
    LOG_FILE = os.path.join(args.verify_dir, "verify-events.log")
    Handler.token = args.token or secrets.token_urlsafe(18)
    CTX["dir"] = args.verify_dir
    load_latest()
    log("[boot] http://%s:%d/%s.html" % (args.host, args.port, Handler.token))
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
