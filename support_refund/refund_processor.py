#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""paycore 退款域处理器（modules/refund/refund_processor.py）。

由 app/scheduler.py 以子进程方式启动：
  stdin  : 一行任务 JSON {task_id, email, reason_tag, max_turns, force_login, proxy, opening}
  stdout : 进度日志行 + 最后一行 ProcessorResult JSON
  result : {"status":"completed|failed|manual_review","error_code":"...","outcome_step":"...","outcome_detail":{...}}

实际登录/对话逻辑在 /opt/support_refund：
  refund_agent.ChatKit        help OAuth 会话（oai-access-token Bearer）+ ChatKit 协议
  refund_agent.generate_reply AI 生成顾客回复（失败时规则兜底）
  refund_agent.pick_reason    124 条理由池随机/指定
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import traceback

SUPPORT_DIR = "/opt/support_refund"
if SUPPORT_DIR not in sys.path:
    sys.path.insert(0, SUPPORT_DIR)

DONE_HINTS = (
    "has been granted", "have been granted", "refund has been processed", "refund will show up",
    "refund issued", "we've issued", "we have issued", "has been approved and processed",
    "has been issued", "refund has been approved", "refund was approved", "successfully refunded",
    "refund has been sent", "you will receive a full refund", "full refund of $",
)
DECLINE_HINTS = (
    "cannot offer a refund", "can't offer a refund", "unable to offer a refund",
    "not eligible for a refund", "not eligible for refund", "cannot process a refund",
    "can't process a refund", "unable to process a refund", "cannot approve a refund",
    "can't approve a refund", "unable to approve a refund", "refund request has been denied",
    "refund request was denied", "cannot refund", "can't refund", "unable to refund",
)


def log(msg: str) -> None:
    print("[refund] %s" % msg, flush=True)


def finish(task_id: str, status: str, error_code: str, step: str, detail: dict) -> None:
    payload = {
        "status": status,
        "task_id": task_id,
        "error_code": error_code,
        "outcome_step": step,
        "outcome_detail": detail,
    }
    # 必须单行，且以 { 开头；scheduler._try_result 会识别为 ProcessorResult
    print(json.dumps(payload, ensure_ascii=False), flush=True)


def _read_task() -> dict:
    raw = sys.stdin.readline()
    if not raw.strip():
        return {}
    return json.loads(raw)


def _read_api_key(ra) -> str:
    key = os.environ.get("AI_API_KEY", "").strip()
    envp = os.path.join(ra.HERE, ".env")
    if not key and os.path.exists(envp):
        try:
            for line in open(envp, encoding="utf-8"):
                if line.strip().startswith("AI_API_KEY="):
                    key = line.split("=", 1)[1].strip()
        except OSError:
            pass
    return key


def _amount_from(text: str) -> str:
    m = re.search(r"\$\s?([0-9][0-9,]*(?:\.[0-9]{1,2})?)", text or "")
    if not m:
        return ""
    value = m.group(1).replace(",", "")
    try:
        return "$%.2f" % float(value)
    except ValueError:
        return "$" + m.group(1)


def _verify_me(ck) -> dict:
    """退款后用 support /api/v1/me 复核账号套餐（失败不影响任务结论）。"""
    try:
        r = ck.session.get("https://support.api.openai.com/api/v1/me", headers={
            "Origin": "https://help.openai.com", "Referer": "https://help.openai.com/",
            "x-openai-client": "support-automation", "Accept": "application/json",
            "Authorization": "Bearer " + ck.access_token,
        }, timeout=60)
        if r.status_code == 200:
            j = r.json() or {}
            return {"ok": True, "plan_type": j.get("plan_type"),
                    "subscription_plan_name": j.get("subscription_plan_name"),
                    "email": j.get("email")}
        return {"ok": False, "http_status": r.status_code}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[:150]}


def main() -> int:
    task = _read_task()
    task_id = str(task.get("task_id") or "")
    email = str(task.get("email") or "").strip().lower()
    tag = str(task.get("reason_tag") or "").strip()
    try:
        max_turns = max(1, min(20, int(task.get("max_turns") or 8)))
    except (TypeError, ValueError):
        max_turns = 8
    force_login = bool(task.get("force_login"))
    proxy = str(task.get("proxy") or "auto")
    opening = str(task.get("opening") or "Request a refund").strip() or "Request a refund"
    dry_run = bool(task.get("dry_run"))

    log("task=%s email=%s reason_tag=%s max_turns=%d force_login=%s proxy=%s"
        % (task_id, email, tag or "(random)", max_turns, force_login, proxy[:40]))
    if not email:
        finish(task_id, "failed", "REFUND_BAD_REQUEST", "validate", {"error": "missing email"})
        return 0
    try:
        import refund_agent as ra
    except Exception as exc:  # noqa: BLE001
        log("import refund_agent failed: %s" % traceback.format_exc()[-1200:])
        finish(task_id, "failed", "REFUND_IMPORT_FAILED", "import", {"error": str(exc)[:300]})
        return 0

    try:
        reason_tag, reason_text = ra.pick_reason(tag)
    except SystemExit as exc:
        finish(task_id, "failed", "REFUND_BAD_REASON", "validate", {"error": str(exc)[:200]})
        return 0
    log("reason selected: %s" % reason_tag)
    log("reason text: %s" % reason_text)

    api_key = _read_api_key(ra)
    log("ai: %s" % ("on (len %d)" % len(api_key) if api_key else "off (heuristic fallback)"))

    t0 = time.time()
    try:
        ck = ra.ChatKit(email=email, proxy=proxy, force_login=force_login,
                        log=lambda *a: log(" ".join(str(x) for x in a)))
    except Exception as exc:  # noqa: BLE001
        log("help login failed: %r" % (exc,))
        finish(task_id, "failed", "REFUND_HELP_LOGIN_FAILED", "help_login",
               {"error": str(exc)[:400], "email": email, "reason_tag": reason_tag})
        return 0
    log("help session ready in %.1fs" % (time.time() - t0))

    transcript: list[dict] = []
    tid = ""
    try:
        t1 = time.time()
        tid, msgs, ev = ck.create_thread(opening)
        widgets = ck._widget_keys(ev)
        log("threads.create -> thread=%s first_reply=%.1fs widgets=%s"
            % (tid or "?", time.time() - t1, widgets or "[]"))
        transcript.append({"role": "me", "text": opening})
        if not tid:
            finish(task_id, "failed", "REFUND_NO_THREAD", "threads.create",
                   {"error": "no thread id", "events_preview": json.dumps(ev)[:500]})
            return 0
        last = msgs[-1] if msgs else ""
        if last:
            log("[support] %s" % last.replace("\n", " "))
            transcript.append({"role": "support", "text": last})
        else:
            finish(task_id, "failed", "REFUND_CHATKIT_LOCKED", "threads.create",
                   {"error": "empty assistant reply", "widgets": widgets, "thread_id": tid,
                    "hint": "help 登录态未被 ChatKit 接受（可能 Bearer 过期），可设 force_login=1 重登"})
            return 0
        if dry_run:
            log("=== dry_run: stop after first support reply ===")
            finish(task_id, "completed", "", "dry_run", {
                "thread_id": tid, "email": email, "reason_tag": reason_tag,
                "first_reply": last, "transcript": transcript, "note": "演练模式：未自动回复，未申请退款",
                "elapsed_seconds": round(time.time() - t0, 1),
            })
            return 0

        for turn in range(1, max_turns + 1):
            low = last.lower()
            if any(h in low for h in DONE_HINTS):
                amount = _amount_from(last)
                if not amount:
                    for m in reversed(msgs):
                        amount = _amount_from(m)
                        if amount:
                            break
                me = _verify_me(ck)
                log("=== RESULT: refund granted/cancelled by support | amount=%s | plan_after=%s ==="
                    % (amount or "?", me.get("plan_type")))
                finish(task_id, "completed", "", "refund_granted", {
                    "thread_id": tid, "email": email, "reason_tag": reason_tag, "reason": reason_text,
                    "refund_amount": amount, "turns": turn, "support_final": last,
                    "plan_after": me, "elapsed_seconds": round(time.time() - t0, 1),
                    "transcript": transcript,
                })
                return 0
            if any(h in low for h in DECLINE_HINTS):
                log("=== RESULT: refund declined by support ===")
                finish(task_id, "failed", "REFUND_DECLINED", "refund_declined", {
                    "thread_id": tid, "email": email, "reason_tag": reason_tag,
                    "turns": turn, "support_final": last, "transcript": transcript,
                    "elapsed_seconds": round(time.time() - t0, 1),
                })
                return 0

            reply = ra.generate_reply(api_key, email, transcript, last, reason=reason_text).strip()
            if not reply:
                reply = "Thank you. Could you please help me with the refund for this subscription?"
            log("[me] %s" % reply.replace("\n", " "))
            transcript.append({"role": "me", "text": reply})
            t2 = time.time()
            msgs2, ev = ck.send(tid, reply)
            last = msgs2[-1] if msgs2 else ""
            if last:
                log("(reply in %.1fs) [support] %s" % (time.time() - t2, last.replace("\n", " ")))
                transcript.append({"role": "support", "text": last})
            else:
                log("(no assistant message; widgets=%s)" % ck._widget_keys(ev))
        # 轮数用尽仍未拿到明确批准
        finish(task_id, "manual_review", "", "max_turns_reached", {
            "thread_id": tid, "email": email, "reason_tag": reason_tag, "turns": max_turns,
            "support_final": last, "transcript": transcript,
            "elapsed_seconds": round(time.time() - t0, 1),
        })
        return 0
    except Exception as exc:  # noqa: BLE001
        log("exception: %s" % traceback.format_exc()[-1500:])
        finish(task_id, "failed", "REFUND_EXCEPTION", "chat", {
            "error": "%s: %s" % (type(exc).__name__, str(exc)[:300]),
            "email": email, "reason_tag": reason_tag,
            "thread_id": tid,
            "transcript": transcript, "elapsed_seconds": round(time.time() - t0, 1),
        })
        return 0


if __name__ == "__main__":
    sys.exit(main())
