#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenAI Help Center ChatKit 协议退款 + AI 自动应答 agent（登录态版）。

登录：help 站是独立 OAuth（client_id app_8qkmlnjFJgg65BQxr57E5RwE），ChatKit 需要
Authorization: Bearer <help 站 oai-access-token>。help_login.py 负责全自动登录：
auth.openai.com 邮箱 OTP(+TOTP) -> oauth/authorize -> choose-an-account -> session/select
-> help callback -> 取 oai-access-token cookie 与页面的 sessionId/sessionIdToken。

ChatKit 协议（help.openai.com.har）：
    POST https://support.api.openai.com/api/v1/chatkit
    body: {"type":"threads.create", ...} / {"type":"threads.add_user_message", ...}
    响应: text/event-stream，逐行 "data: {json}"；assistant 文本在
    {"type":"thread.item.done","item":{"type":"assistant_message","content":[{"type":"output_text","text":"..."}]}}

用法:
    python refund_agent.py --email user@example.com --max-turns 8
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import string
import sys
import time
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
URL = "https://support.api.openai.com/api/v1/chatkit"
ME_URL = "https://support.api.openai.com/api/v1/me"
AI_URL = os.environ.get("AI_BASE_URL", "https://api.example.com/ai") + "/chat/completions"
HELP_CACHE = os.path.join(HERE, "help_cookies.json")
COOKIE_DIR = os.path.join(HERE, "cookies")

DEFAULT_REASON = (
    "Dear OpenAI Support Team,\n\n"
    "I am writing to request a refund for a ChatGPT subscription charge that I incurred by mistake. "
    "I accidentally activated the subscription while using the service, and the purchase was not intentional. "
    "I have barely used the service since the subscription began.\n\n"
    "As soon as I noticed the incorrect charge, I cancelled the subscription and confirmed that auto-renewal is no longer active.\n\n"
    "I respectfully ask that you refund the charge to my original payment method. Thank you for your understanding and assistance. "
    "I look forward to your reply.\n\nSincerely,"
)

# 退款理由池在 refund_reasons.py（124 条）：每次运行随机抽一个，
# AI 的回复必须始终围绕抽中的理由，不混用其它理由。
from refund_reasons import REASONS  # noqa: E402


def pick_reason(force_tag: str = "") -> tuple[str, str]:
    """随机抽一个退款理由；force_tag 非空时按 tag 指定（测试用）。"""
    if force_tag:
        for tag, text in REASONS:
            if tag == force_tag:
                return tag, text
        raise SystemExit("unknown reason tag: %s (available: %s)" % (force_tag, ", ".join(t for t, _ in REASONS)))
    return random.choice(REASONS)


class ChatKitError(RuntimeError):
    pass


def _jwt_claims(tok: str) -> dict:
    try:
        p = tok.split(".")[1]
        p += "=" * ((4 - len(p) % 4) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


def _cookie_value(cookies: list[dict], name: str, domain_part: str = "help") -> str:
    for c in cookies:
        if c.get("name") == name and domain_part in str(c.get("domain") or ""):
            return str(c.get("value") or "")
    for c in cookies:
        if c.get("name") == name:
            return str(c.get("value") or "")
    return ""


def _cache_path(email: str) -> str:
    safe = re.sub(r"[^a-z0-9._@+-]", "_", email.strip().lower())
    return os.path.join(COOKIE_DIR, safe + ".json")


def _load_cache(email: str) -> dict | None:
    """按账号分文件缓存（多账号并发互不覆盖）；兼容旧的单文件 help_cookies.json。"""
    cands = [_cache_path(email), HELP_CACHE]
    for path in cands:
        if not os.path.exists(path):
            continue
        try:
            obj = json.load(open(path, encoding="utf-8"))
        except Exception:
            continue
        if obj.get("email") == email and obj.get("cookies"):
            return obj
    return None


def _save_cache(email: str, session_id: str, session_token: str, cookies: list[dict]) -> None:
    try:
        os.makedirs(COOKIE_DIR, mode=0o700, exist_ok=True)
        path = _cache_path(email)
        tmp = path + ".tmp"
        open(tmp, "w", encoding="utf-8").write(json.dumps({
            "email": email, "session_id": session_id, "session_token": session_token,
            "cookies": cookies, "ts": time.time()}, ensure_ascii=False))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception as exc:  # noqa: BLE001
        print("[help] cache write warning: %s" % str(exc)[:100])


def _jar_cookies(session) -> list[dict]:
    out = []
    for c in session.cookies.jar:
        out.append({"name": c.name, "value": c.value, "domain": c.domain, "path": c.path})
    return out


def get_help_session(email: str, proxy: str = "auto", force_login: bool = False, log=print) -> dict:
    """返回 {session, access_token, session_id, session_token}；优先复用该账号的 cookies/<email>.json。"""
    from curl_cffi import requests as creq
    import help_login as hl

    def build_session(cookies):
        s = creq.Session(impersonate="chrome")
        px = hl.make_proxy(proxy)
        if px:
            s.proxies = {"http": px, "https": px}
        for c in cookies:
            try:
                s.cookies.set(c["name"], c["value"], domain=c["domain"], path=c.get("path") or "/")
            except Exception:
                pass
        return s

    cache = None if force_login else _load_cache(email)
    if cache and cache.get("email") == email and cache.get("cookies"):
        att = _cookie_value(cache["cookies"], "oai-access-token")
        claims = _jwt_claims(att)
        exp = claims.get("exp") or 0
        if att and exp > time.time() + 120:
            s = build_session(cache["cookies"])
            try:
                r = s.get(ME_URL, headers={"Origin": "https://help.openai.com", "Referer": "https://help.openai.com/",
                                           "x-openai-client": "support-automation", "Accept": "application/json",
                                           "Authorization": "Bearer " + att}, timeout=60)
                if r.status_code == 200 and email.lower() in r.text.lower():
                    log("[help] reusing cached login: %s plan=%s" % (email, (r.json() or {}).get("plan_type")))
                    return {"session": s, "access_token": att, "session_id": cache["session_id"],
                            "session_token": cache["session_token"]}
                log("[help] cached login invalid (%s), relogin ..." % r.status_code)
            except Exception as exc:  # noqa: BLE001
                log("[help] cached login check failed (%s), relogin ..." % str(exc)[:80])
    log("[help] logging in via help OAuth (email OTP + TOTP) ...")
    out = hl.help_login(email, proxy=proxy, log=log)
    if not out.get("ok"):
        raise ChatKitError("help login failed: %s" % out.get("error"))
    s = out["session"]
    cookies = _jar_cookies(s)
    att = _cookie_value(cookies, "oai-access-token")
    if not att:
        raise ChatKitError("help login ok but no oai-access-token")
    _save_cache(email, out["session_id"], out["session_token"], cookies)
    log("[help] login ok: session_id=%s token=%s..." % (out["session_id"], out["session_token"][:24]))
    return {"session": s, "access_token": att, "session_id": out["session_id"], "session_token": out["session_token"]}


class ChatKit:
    def __init__(self, timeout: int = 150, email: str = "", proxy: str = "auto", force_login: bool = False, log=print):
        self.timeout = timeout
        hs = get_help_session(email, proxy=proxy, force_login=force_login, log=log)
        self.session = hs["session"]
        self.access_token = hs["access_token"]
        self.headers = {
            "Accept": "text/event-stream",
            "Content-Type": "application/json",
            "Origin": "https://help.openai.com",
            "Referer": "https://help.openai.com/",
            "Authorization": "Bearer " + self.access_token,
            "chatkit-frame-instance-id": str(uuid.uuid4()),
            "x-chatkit-locale": "en-US",
            "x-chatkit-version": "rc2",
            "x-current-page": "https://help.openai.com/en",
            "x-customer-agents-chat-create-id": str(uuid.uuid4()),
            "x-help-center-session-id": hs["session_id"],
            "x-session-id": hs["session_token"],
            "x-support-chat-login-nudge-variant": "treatment",
        }

    def _post(self, payload: dict) -> list[dict]:
        r = self.session.post(URL, data=json.dumps(payload), headers=self.headers, timeout=self.timeout)
        if r.status_code != 200:
            raise ChatKitError("HTTP %s: %s" % (r.status_code, (r.text or "")[:300]))
        raw = r.text or ""
        events = []
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("data:"):
                continue
            try:
                events.append(json.loads(line[5:].strip()))
            except Exception:
                continue
        return events

    @staticmethod
    def _extract(events: list[dict]) -> tuple[str, list[str]]:
        """return (thread_id, assistant_messages_in_order)"""
        tid = ""
        msgs = []
        for ev in events:
            if not isinstance(ev, dict):
                continue
            item = ev.get("item")
            if ev.get("type") == "thread.created":
                tid = ((ev.get("thread") or {}).get("id")) or tid
            if isinstance(item, dict):
                tid = item.get("thread_id") or tid
                if item.get("type") == "assistant_message":
                    parts = []
                    for c in item.get("content") or []:
                        if isinstance(c, dict) and c.get("type") == "output_text":
                            parts.append(str(c.get("text") or ""))
                    txt = "".join(parts).strip()
                    if txt:
                        msgs.append(txt)
        return tid, msgs

    @staticmethod
    def _widget_keys(events: list[dict]) -> list[str]:
        out = []
        for ev in events:
            if isinstance(ev, dict) and isinstance(ev.get("item"), dict) and ev["item"].get("type") == "widget":
                out.append(str((ev["item"].get("widget") or {}).get("key") or ""))
        return out

    def create_thread(self, text: str) -> tuple[str, list[str], list[dict]]:
        ev = self._post({"type": "threads.create", "params": {"input": {
            "content": [{"type": "input_text", "text": text}], "quoted_text": "",
            "attachments": [], "inference_options": {}}}})
        tid, msgs = self._extract(ev)
        return tid, msgs, ev

    def send(self, thread_id: str, text: str) -> tuple[list[str], list[dict]]:
        ev = self._post({"type": "threads.add_user_message", "params": {"thread_id": thread_id, "input": {
            "content": [{"type": "input_text", "text": text}], "quoted_text": "",
            "attachments": [], "inference_options": {}}}})
        _tid, msgs = self._extract(ev)
        return msgs, ev


def ai_chat(api_key: str, system: str, user: str, model: str = "ai-model", timeout: int = 60) -> str:
    body = {"model": model, "temperature": 0.2,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    req = urllib.request.Request(AI_URL, data=json.dumps(body).encode("utf-8"), headers={
        "Content-Type": "application/json", "Authorization": "Bearer " + api_key}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        j = json.loads(r.read().decode("utf-8"))
    return (((j.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()


SYS_PROMPT = (
    "You are acting as a polite ChatGPT Plus/Pro customer chatting with OpenAI Help Center support to request a refund "
    "for an unintended subscription charge. Reply with ONE short support-chat message (plain text, no markdown). "
    "Each conversation has ONE refund reason given in the user message under 'Refund reason for this case'. "
    "If support asks for the reason, explain it using ONLY that reason, in your own first-person words, and never mix in "
    "other reasons from memory or mention that a reason was assigned. "
    "If support asks you to approve/confirm a refund amount, reply explicitly that you approve the full refund to the original "
    "payment method and want the subscription cancelled immediately. If support asks for the account email, provide it. "
    "If support has already confirmed the refund is granted, reply: 'Thank you.' Keep replies under 80 words."
)

DONE_HINTS = ("has been granted", "have been granted", "refund has been processed", "refund will show up",
              "refund issued", "we've issued", "we have issued", "has been approved and processed")


def generate_reply(api_key: str, email: str, transcript: list[tuple[str, str]], last_bot: str,
                   reason: str = DEFAULT_REASON) -> str:
    low = last_bot.lower()
    if api_key:
        log = "\n".join("%s: %s" % (who, txt) for who, txt in transcript[-8:])
        prompt = ("Account email: %s\n\nRefund reason for this case (use ONLY this reason, stay consistent with it):\n%s\n\n"
                  "Transcript so far:\n%s\n\nSupport just said:\n%s\n\nWrite the customer's next reply."
                  % (email, reason, log, last_bot))
        try:
            out = ai_chat(api_key, SYS_PROMPT, prompt)
            if out:
                return out
        except Exception as exc:  # noqa: BLE001
            print("[ai] fallback: %s" % str(exc)[:100])
    # heuristic fallback
    if "reason" in low and "refund" in low:
        return reason
    if "approve" in low or "confirm" in low or "?" in low and "$" in low:
        return ("Yes, I approve the full refund for the subscription charge on account %s, and I want the subscription cancelled immediately. "
                "Please process the refund to the original payment method." % email)
    if "email" in low and "@" not in last_bot:
        return "The account email is %s." % email
    if any(h in low for h in ("granted", "processed", "issued")):
        return "Thank you."
    return ("%s The subscription is on the account %s. Thank you." % (reason, email))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--email", default="", help="受影响/登录的账号邮箱")
    ap.add_argument("--reason-file", default="", help="首条退款说明（不用默认英文模板）")
    ap.add_argument("--api-key", default=os.environ.get("AI_API_KEY", ""))
    ap.add_argument("--model", default="ai-model")
    ap.add_argument("--max-turns", type=int, default=8)
    ap.add_argument("--opening", default="Request a refund")
    ap.add_argument("--proxy", default="auto", help="auto | none | <proxy url>")
    ap.add_argument("--relogin", action="store_true", help="忽略缓存强制重新登录 help")
    ap.add_argument("--dry-run", action="store_true", help="只看第一条客服回复，不自动发送")
    ap.add_argument("--reason-tag", default="", help="测试用：指定退款理由 tag，默认随机")
    ap.add_argument("--list-reasons", action="store_true", help="列出所有退款理由 tag 后退出")
    args = ap.parse_args()

    if args.list_reasons:
        for _tag, _text in REASONS:
            print("%-30s %s" % (_tag, _text[:90]))
        return 0
    reason_tag, reason_text = pick_reason(args.reason_tag)

    api_key = args.api_key
    if not api_key:
        envp = os.path.join(HERE, ".env")
        if os.path.exists(envp):
            for line in open(envp, encoding="utf-8"):
                if line.startswith("AI_API_KEY="):
                    api_key = line.split("=", 1)[1].strip()
    print("ai key:", ("yes len %d" % len(api_key)) if api_key else "MISSING (heuristic fallback)")

    t0 = time.time()
    ck = ChatKit(email=args.email, proxy=args.proxy, force_login=args.relogin)
    print("[help] session ready in %.1fs" % (time.time() - t0))
    buf = open(os.environ.get("REFUND_LOG", "/tmp/refund_chat.log"), "a", encoding="utf-8")

    def emit(who, txt):
        print("\n[%s] %s" % (who, txt))
        buf.write("[%s] %s\n" % (who, txt)); buf.flush()

    opening = args.opening
    if args.reason_file and os.path.exists(args.reason_file):
        opening = open(args.reason_file, encoding="utf-8").read().strip() or args.opening
        reason_text = opening
        reason_tag = "from_file"
    print("[reason] this run: %s" % reason_tag)

    t1 = time.time()
    tid, msgs, ev = ck.create_thread(opening)
    emit("me", opening)
    if not tid:
        print("no thread id in response:", json.dumps(ev)[:300])
        return 2
    print("thread:", tid, "| first response in %.1fs" % (time.time() - t1), "| widgets:", ck._widget_keys(ev))
    transcript = [("me", opening)]
    last = msgs[-1] if msgs else ""
    if last:
        emit("support", last); transcript.append(("support", last))
    if args.dry_run:
        print("dry-run: stop after first reply")
        return 0

    for turn in range(1, args.max_turns + 1):
        if not last:
            print("empty assistant reply; abort (widgets=%s)" % ck._widget_keys(ev))
            break
        low = last.lower()
        if any(h in low for h in DONE_HINTS):
            print("\n=== RESULT: refund granted/cancelled per support ===")
            break
        reply = generate_reply(api_key, args.email, transcript, last, reason=reason_text).strip()
        emit("me", reply); transcript.append(("me", reply))
        t2 = time.time()
        msgs2, ev = ck.send(tid, reply)
        last = msgs2[-1] if msgs2 else ""
        if last:
            print("   (reply in %.1fs)" % (time.time() - t2))
            emit("support", last); transcript.append(("support", last))
        else:
            print("   (no assistant msg; widgets=%s)" % ck._widget_keys(ev))
    else:
        print("\n=== max turns reached ===")
    buf.write("---- thread %s done ----\n" % tid); buf.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
