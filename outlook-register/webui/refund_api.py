# -*- coding: utf-8 -*-
"""OpenAI Help Center 自动退款 —— Outlook 面板后端路由。

挂载方式（webui/app.py）：
    from .refund_api import router as refund_router
    app.include_router(refund_router)

实现：
  * 账号列表来自 /opt/register-engine-main/runtime/accounts.sqlite3（退款登录需要其中的
    Outlook 邮箱凭证 + TOTP）；
  * 真实执行交给 /opt/support_refund/refund_processor.py（help OAuth + ChatKit + AI）；
  * 本模块负责排队、单并发顺序执行、日志落盘、状态持久化（refund_jobs.json）。
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

ROOT = os.path.dirname(os.path.abspath(__file__))
SUPPORT_DIR = "/opt/support_refund"
PROCESSOR = os.path.join(SUPPORT_DIR, "refund_processor.py")
PYTHON = "/opt/paycore/venv/bin/python"
GRT_DB = "/opt/register-engine-main/runtime/accounts.sqlite3"
JOBS_PATH = os.path.join(ROOT, "refund_jobs.json")
LOG_DIR = os.path.join(ROOT, "logs", "refunds")

if SUPPORT_DIR not in sys.path:
    sys.path.insert(0, SUPPORT_DIR)

router = APIRouter(prefix="/api/refund", tags=["refund"])

_LOCK = threading.RLock()
_CV = threading.Condition(_LOCK)
_JOBS: dict[str, dict[str, Any]] = {}
_QUEUE: list[str] = []
_PROCS: dict[str, subprocess.Popen] = {}
_CANCEL: set[str] = set()
_WORKER: threading.Thread | None = None
_LOADED = False

STATUS_LABEL = {
    "queued": "排队中",
    "running": "执行中",
    "completed": "已完成",
    "failed": "失败",
    "manual_review": "待人工验证",
    "canceled": "已取消",
}


# ------------------------------------------------------------------ state
def _load_state() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    try:
        obj = json.load(open(JOBS_PATH, encoding="utf-8"))
        if isinstance(obj, dict):
            _JOBS.update(obj)
    except Exception:
        pass
    # 上次进程退出时未完成的任务：标记为失败（不自动重跑，避免重复向客服建单）
    dirty = False
    for job in _JOBS.values():
        if job.get("status") in ("queued", "running"):
            job["status"] = "failed"
            job["error_code"] = "PANEL_RESTARTED"
            job["outcome_step"] = "interrupted"
            job["finished_at"] = time.time()
            job["support_final"] = "面板重启，任务中断（未自动重试）"
            dirty = True
    if dirty:
        _save_state()


def _save_state() -> None:
    try:
        os.makedirs(ROOT, exist_ok=True)
        tmp = JOBS_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(_JOBS, fh, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, JOBS_PATH)
    except Exception as exc:  # noqa: BLE001
        print("[refund-panel] save state failed: %r" % (exc,), flush=True)


def _update_job(job_id: str, **fields: Any) -> None:
    with _LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return
        job.update(fields)
        _save_state()


# ------------------------------------------------------------------ helpers
def _reasons() -> list[dict[str, str]]:
    try:
        import refund_reasons as rr
        return [{"tag": t, "text": x} for t, x in rr.REASONS]
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"退款理由池加载失败: {exc}")


def _grt_accounts() -> list[dict[str, Any]]:
    try:
        con = sqlite3.connect("file:%s?mode=ro" % GRT_DB, uri=True)
        con.row_factory = sqlite3.Row
        rows = [dict(r) for r in con.execute(
            "select id,email,plan_type,status,registration_state,created_at,updated_at,"
            "length(totp_secret) as totp_len,length(refresh_token) as rt_len from accounts order by id desc")]
        con.close()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"读取 register-engine 账号库失败: {exc}")
    return rows


def _latest_by_email() -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    with _LOCK:
        for job in sorted(_JOBS.values(), key=lambda j: j.get("created_at") or 0, reverse=True):
            e = str(job.get("email") or "").lower()
            if e and e not in latest:
                latest[e] = job
    return latest


def _public_job(job: dict[str, Any], full: bool = False) -> dict[str, Any]:
    status = job.get("status") or ""
    out = {
        "id": job.get("id"), "email": job.get("email"),
        "reason_tag": job.get("reason_tag") or "", "max_turns": job.get("max_turns"),
        "force_login": bool(job.get("force_login")), "proxy": job.get("proxy") or "auto",
        "status": status, "status_label": STATUS_LABEL.get(status, status),
        "error_code": job.get("error_code") or "", "outcome_step": job.get("outcome_step") or "",
        "thread_id": job.get("thread_id") or "", "refund_amount": job.get("refund_amount") or "",
        "plan_after": job.get("plan_after") or {},
        "support_final": job.get("support_final") or "",
        "created_at": job.get("created_at"), "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"), "elapsed_seconds": job.get("elapsed_seconds"),
        "log_path": job.get("log_path") or "",
        "can_cancel": status in ("queued", "running"),
        "dry_run": bool(job.get("dry_run")),
    }
    if full:
        out["transcript"] = (job.get("result_detail") or {}).get("transcript") or []
        out["result_detail"] = job.get("result_detail") or {}
    return out


def _ensure_worker() -> None:
    global _WORKER
    _load_state()
    with _LOCK:
        if _WORKER is None or not _WORKER.is_alive():
            _WORKER = threading.Thread(target=_worker_loop, name="refund-worker", daemon=True)
            _WORKER.start()


def _worker_loop() -> None:
    while True:
        with _CV:
            while not _QUEUE:
                _CV.wait(timeout=1.0)
            job_id = _QUEUE.pop(0)
            job = _JOBS.get(job_id)
            canceled = job_id in _CANCEL
        if not job:
            continue
        if canceled:
            _CANCEL.discard(job_id)
            _update_job(job_id, status="canceled", finished_at=time.time(), error_code="", outcome_step="canceled",
                        support_final="用户取消（尚未开始）")
            continue
        try:
            _run_job(job_id)
        except Exception as exc:  # noqa: BLE001
            _update_job(job_id, status="failed", error_code="PANEL_WORKER_ERROR", outcome_step="worker",
                        support_final=f"worker 异常: {type(exc).__name__}: {exc}", finished_at=time.time())
        finally:
            _CANCEL.discard(job_id)
            with _LOCK:
                _PROCS.pop(job_id, None)


def _run_job(job_id: str) -> None:
    job = _JOBS.get(job_id) or {}
    email = str(job.get("email") or "")
    os.makedirs(LOG_DIR, exist_ok=True)
    log_path = os.path.join(LOG_DIR, f"{job_id}.log")
    task = {
        "task_id": job_id, "email": email,
        "reason_tag": job.get("reason_tag") or "", "max_turns": int(job.get("max_turns") or 8),
        "force_login": bool(job.get("force_login")), "proxy": job.get("proxy") or "auto",
        "opening": "Request a refund", "dry_run": bool(job.get("dry_run")),
    }
    started = time.time()
    _update_job(job_id, status="running", started_at=started, log_path=log_path)
    env = dict(os.environ)
    env.update({"PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8", "PAYCORE_HOME": "/opt/paycore"})
    result: dict[str, Any] = {}
    exit_code: int | None = None
    lines: list[str] = []
    with open(log_path, "a", encoding="utf-8") as log_fh:
        log_fh.write(f"===== {time.strftime('%Y-%m-%d %H:%M:%S')} {job_id} email={email} =====\n")
        log_fh.flush()
        proc = subprocess.Popen(
            [PYTHON, "-u", PROCESSOR], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", bufsize=1,
            env=env, cwd=SUPPORT_DIR,
        )
        with _LOCK:
            _PROCS[job_id] = proc
        try:
            if proc.stdin is not None:
                proc.stdin.write(json.dumps(task, ensure_ascii=False) + "\n")
                proc.stdin.flush()
                proc.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip("\r\n")
            log_fh.write(line + "\n")
            log_fh.flush()
            lines.append(line)
            text = line.strip()
            if text.startswith("{") and text.endswith("}"):
                try:
                    cand = json.loads(text)
                    if isinstance(cand, dict) and "status" in cand:
                        result = cand
                except ValueError:
                    pass
        try:
            exit_code = proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            exit_code = proc.wait(timeout=10)

    elapsed = round(time.time() - started, 1)
    canceled = job_id in _CANCEL
    if canceled:
        _update_job(job_id, status="canceled", error_code="", outcome_step="canceled", exit_code=exit_code,
                    finished_at=time.time(), elapsed_seconds=elapsed, support_final="用户取消")
        return
    if not result:
        tail = "\n".join(lines[-8:])
        _update_job(job_id, status="failed", error_code="PANEL_NO_RESULT", outcome_step="",
                    exit_code=exit_code, finished_at=time.time(), elapsed_seconds=elapsed,
                    support_final=("处理器未输出结果 JSON: " + tail[-500:]))
        return
    status = str(result.get("status") or "failed")
    detail = result.get("outcome_detail") if isinstance(result.get("outcome_detail"), dict) else {}
    _update_job(
        job_id, status=status, error_code=str(result.get("error_code") or ""),
        outcome_step=str(result.get("outcome_step") or ""), exit_code=exit_code,
        finished_at=time.time(), elapsed_seconds=elapsed,
        thread_id=str(detail.get("thread_id") or ""),
        refund_amount=str(detail.get("refund_amount") or ""),
        plan_after=detail.get("plan_after") or {},
        support_final=str(detail.get("support_final") or detail.get("first_reply") or detail.get("error") or ""),
        result_detail=detail,
    )


# ------------------------------------------------------------------ models
class StartReq(BaseModel):
    emails: list[str] = []
    email: str = ""
    reason_tag: str = ""
    max_turns: int = 8
    force_login: bool = False
    proxy: str = "auto"
    allow_again: bool = False
    dry_run: bool = False


# ------------------------------------------------------------------ endpoints
@router.get("/accounts")
def api_refund_accounts() -> dict:
    _load_state()
    rows = _grt_accounts()
    latest = _latest_by_email()
    out = []
    for r in rows:
        email = str(r.get("email") or "").lower()
        last = latest.get(email)
        out.append({
            "id": r.get("id"), "email": email, "plan_type": r.get("plan_type") or "",
            "status": r.get("status") or "", "registration_state": r.get("registration_state") or "",
            "created_at": r.get("created_at"), "updated_at": r.get("updated_at"),
            "has_totp": bool(r.get("totp_len")), "has_mailbox": bool(r.get("rt_len")),
            "last_refund": _public_job(last) if last else None,
        })
    return {"ok": True, "accounts": out, "total": len(out)}


@router.get("/reasons")
def api_refund_reasons() -> dict:
    reasons = _reasons()
    return {"ok": True, "reasons": reasons, "total": len(reasons)}


@router.get("/jobs")
def api_refund_jobs(limit: int = 100) -> dict:
    _load_state()
    with _LOCK:
        jobs = sorted(_JOBS.values(), key=lambda j: j.get("created_at") or 0, reverse=True)[:max(1, min(500, int(limit or 100)))]
        return {"ok": True, "jobs": [_public_job(j) for j in jobs], "total": len(_JOBS)}


@router.get("/jobs/{job_id}")
def api_refund_job(job_id: str) -> dict:
    _load_state()
    with _LOCK:
        job = _JOBS.get(job_id)
        if not job:
            raise HTTPException(404, "退款任务不存在")
        return {"ok": True, "job": _public_job(job, full=True)}


@router.get("/jobs/{job_id}/log")
def api_refund_job_log(job_id: str, offset: int = 0) -> dict:
    _load_state()
    with _LOCK:
        job = _JOBS.get(job_id)
        if not job:
            raise HTTPException(404, "退款任务不存在")
        path = job.get("log_path") or ""
        status = job.get("status") or ""
    text = ""
    if path and os.path.exists(path):
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            text = ""
    offset = max(0, int(offset or 0))
    chunk = text[offset:] if offset <= len(text) else ""
    return {"ok": True, "job_id": job_id, "status": status, "status_label": STATUS_LABEL.get(status, status),
            "text": chunk, "next_offset": len(text), "finished": status not in ("queued", "running")}


@router.post("/start")
def api_refund_start(req: StartReq) -> dict:
    _ensure_worker()
    emails = [str(e).strip().lower() for e in (req.emails or []) if str(e).strip()]
    if req.email and req.email.strip().lower() not in emails:
        emails.append(req.email.strip().lower())
    emails = list(dict.fromkeys(emails))
    if not emails:
        raise HTTPException(400, "请选择要退款的账号")
    valid = {str(r.get("email") or "").lower() for r in _grt_accounts()}
    bad = [e for e in emails if e not in valid]
    if bad:
        raise HTTPException(400, "账号不在 register-engine 账号库中: " + ", ".join(bad))
    reasons = _reasons()
    tag = str(req.reason_tag or "").strip()
    if tag in ("__random__", "random"):
        tag = ""
    if tag and tag not in {r["tag"] for r in reasons}:
        raise HTTPException(400, f"未知退款理由 tag: {tag}")
    max_turns = int(req.max_turns or 8)
    if max_turns < 1 or max_turns > 20:
        raise HTTPException(400, "最大对话轮数须在 1–20")
    proxy = str(req.proxy or "auto").strip() or "auto"
    _load_state()
    created: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    with _LOCK:
        active = {str(j.get("email") or "").lower() for j in _JOBS.values() if j.get("status") in ("queued", "running")}
        latest = _latest_by_email()
        for email in emails:
            if email in active:
                skipped.append({"email": email, "reason": "已有排队/执行中的退款任务"})
                continue
            last = latest.get(email)
            if last and last.get("status") == "completed" and last.get("outcome_step") == "refund_granted" and not req.allow_again:
                skipped.append({"email": email, "reason": f"上次已退款成功（{last.get('refund_amount') or '金额见记录'}，任务 {last.get('id')}）；如确需再次提交请勾选 allow_again"})
                continue
            now = time.time()
            job_id = "RF-%s-%s" % (time.strftime("%Y%m%d-%H%M%S"), secrets.token_hex(3).upper())
            job = {
                "id": job_id, "email": email, "reason_tag": tag, "max_turns": max_turns,
                "force_login": bool(req.force_login), "proxy": proxy, "status": "queued",
                "created_at": now, "started_at": None, "finished_at": None, "elapsed_seconds": None,
                "error_code": "", "outcome_step": "", "thread_id": "", "refund_amount": "",
                "plan_after": {}, "support_final": "", "result_detail": {}, "log_path": "", "exit_code": None,
                "dry_run": bool(req.dry_run),
            }
            _JOBS[job_id] = job
            _QUEUE.append(job_id)
            created.append(_public_job(job))
        _save_state()
        _CV.notify_all()
    if not created:
        raise HTTPException(400, "；".join(f"{x['email']}: {x['reason']}" for x in skipped) or "没有任务被创建")
    return {"ok": True, "jobs": created, "skipped": skipped}


@router.post("/jobs/{job_id}/cancel")
def api_refund_cancel(job_id: str) -> dict:
    _load_state()
    with _LOCK:
        job = _JOBS.get(job_id)
        if not job:
            raise HTTPException(404, "退款任务不存在")
        status = job.get("status")
        if status not in ("queued", "running"):
            return {"ok": True, "status": status, "note": "任务已结束"}
        _CANCEL.add(job_id)
        if job_id in _QUEUE:
            try:
                _QUEUE.remove(job_id)
            except ValueError:
                pass
            job["status"] = "canceled"
            job["finished_at"] = time.time()
            job["support_final"] = "用户取消（尚未开始）"
            _save_state()
            return {"ok": True, "status": "canceled"}
        proc = _PROCS.get(job_id)
    if proc is not None:
        try:
            proc.terminate()
        except OSError:
            pass
    return {"ok": True, "status": "canceling"}


@router.delete("/jobs/{job_id}")
def api_refund_delete(job_id: str) -> dict:
    _load_state()
    with _LOCK:
        job = _JOBS.get(job_id)
        if not job:
            raise HTTPException(404, "退款任务不存在")
        if job.get("status") in ("queued", "running"):
            raise HTTPException(400, "任务仍在排队/执行中，请先取消")
        path = job.get("log_path") or ""
        _JOBS.pop(job_id, None)
        _save_state()
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except OSError:
        pass
    return {"ok": True, "deleted": job_id}
