# -*- coding: utf-8 -*-
"""register-engine 注册引擎桥接（Outlook 面板 /opt/outlook-register 用）。

作用：把 Outlook 面板「单次注册 / 全自动批量」的注册执行后端，从本地
dango auth_flow 切换为 /opt/register-engine-main 的 sms_tool v2026.12.24 协议。

调用方式：
  registrar.start_registration(account, options, ...) 检测到账号 kind 属于
  {"icloud_relay", "outlook"} 时，转交给本模块 start_registration()。
  两者返回同样的 run_id，日志继续写入面板 runs 表 / SSE 队列，成功后把
  凭证回写到面板 registered 表，并更新面板邮箱池状态。

邮箱行格式（register-engine 原生支持）：
  icloud_relay : email----https://.../show/<token>/<email>   （mailbox_icloud_url, provider=icloud_url）
  outlook      : email----password----client_id----refresh_token （Microsoft Graph/chatai）
"""
from __future__ import annotations

import json
import os
import queue
import sqlite3
import subprocess
import threading
import time
import uuid
from pathlib import Path

from . import db

GRT_ROOT = "/opt/register-engine-main"
GRT_PYTHON = "/opt/grt-venv/bin/python"
GRT_DB = GRT_ROOT + "/runtime/accounts.sqlite3"
_HERE = Path(__file__).resolve().parent
LOG_DIR = _HERE / "logs"
TMP_DIR = _HERE / "grt_runs"
SUPPORTED_KINDS = {"icloud_relay", "outlook"}
_ACTIVE: dict[str, subprocess.Popen] = {}
_ACTIVE_LOCK = threading.Lock()


def should_handle(account: dict, options: dict | None = None) -> bool:
    kind = str((account or {}).get("kind") or (options or {}).get("mail_source") or "").strip().lower()
    return kind in SUPPORTED_KINDS


def _mailbox_line(account: dict) -> str:
    kind = str(account.get("kind") or "").strip().lower()
    email = str(account.get("email") or "").strip()
    if not email:
        return ""
    if kind == "icloud_relay":
        url = str(account.get("relay_url") or "").strip()
        if not url.lower().startswith(("http://", "https://")):
            return ""
        return f"{email}----{url}"
    if kind == "outlook":
        password = str(account.get("password") or "").strip()
        client_id = str(account.get("client_id") or "").strip()
        refresh_token = str(account.get("refresh_token") or "").strip()
        if not refresh_token:
            return ""
        return f"{email}----{password}----{client_id}----{refresh_token}"
    return ""


def _log(log_fh, run_id: str, line: str) -> None:
    try:
        log_fh.write(line + "\n")
        log_fh.flush()
    except Exception:
        pass
    try:
        from . import registrar
        q = registrar._run_queues.get(run_id)
        if q is not None:
            q.put(line)
    except Exception:
        pass


def _emit(run_id: str, kind: str, payload: dict) -> None:
    try:
        from . import registrar
        registrar._emit_status(run_id, kind, payload)
    except Exception:
        pass


def _fetch_grt_account(email: str, since: float) -> dict | None:
    try:
        con = sqlite3.connect("file:%s?mode=ro" % GRT_DB, uri=True)
        con.row_factory = sqlite3.Row
        row = con.execute(
            "select * from accounts where lower(email)=? order by id desc limit 1", (email.lower(),)
        ).fetchone()
        con.close()
        if not row:
            return None
        d = dict(row)
        # 仅接受本轮新写入且带有效 token 的记录
        created = d.get("created_at") or 0
        updated = d.get("updated_at") or 0
        try:
            fresh = max(float(created or 0), float(updated or 0)) >= since - 15
        except Exception:
            fresh = True
        if not fresh:
            return None
        return d
    except Exception:
        return None


def _import_success(email: str, row: dict) -> dict:
    """把 register-engine 账号行映射成面板 save_registered 需要的 dict。"""
    raw = {}
    try:
        raw = json.loads(row.get("raw_json") or "{}")
    except Exception:
        raw = {}
    password = str(row.get("password") or "")
    access_token = str(row.get("access_token") or "")
    session_token = str(row.get("session_token") or "")
    refresh_token = str(row.get("refresh_token") or row.get("oauth_refresh_token") or "")
    totp_secret = str(row.get("totp_secret") or "")
    totp_factor_id = str(row.get("totp_factor_id") or raw.get("totp_factor_id") or "")
    d = {
        "email": email.lower(),
        "password": password,
        "access_token": access_token,
        "session_token": session_token,
        "refresh_token": refresh_token,
        "totp_secret": totp_secret,
        "totp_factor_id": totp_factor_id,
        "device_id": str(row.get("device_id") or raw.get("device_id") or ""),
        "cookie_header": str(row.get("cookie_header") or raw.get("cookie_header") or ""),
        "registration_engine": "gpt-register-tool",
        "gpt_account_id": row.get("id"),
        "gpt_status": row.get("status"),
        "gpt_registration_state": row.get("registration_state"),
        "gpt_plan_type": row.get("plan_type"),
        "gpt_created_at": row.get("created_at"),
        "gpt_updated_at": row.get("updated_at"),
    }
    db.save_registered(d)
    return d


def start_registration(
    account: dict,
    options: dict,
    *,
    required_registered_emails: list[str] | None = None,
    claim_account_email: str = "",
    on_finished=None,
) -> str:
    """由 registrar.start_registration 调用；返回 run_id。"""
    from . import registrar

    run_id = uuid.uuid4().hex[:12]
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOG_DIR / f"{run_id}.log"
    claimed_account = db.create_run(
        run_id, account["email"], str(log_file), run_kind="registration",
        required_registered_emails=required_registered_emails,
        claim_account_email=claim_account_email,
    )
    if claimed_account is not None:
        account = claimed_account
    q: queue.Queue = queue.Queue()
    with registrar._lock:
        registrar._run_queues[run_id] = q
        if on_finished is not None:
            if not callable(on_finished):
                registrar._run_queues.pop(run_id, None)
                raise TypeError("on_finished 必须是可调用对象")
            registrar._run_finalizers[run_id] = on_finished
    account_workspace = db.current_account()

    def _worker() -> None:
        db.activate_database(account_workspace)
        try:
            _run(run_id, account, options, log_file)
        except Exception as exc:  # noqa: BLE001
            try:
                from safe_diagnostics import safe_public_error
                msg = safe_public_error(exc, "grt engine")
            except Exception:
                msg = "%s: %s" % (type(exc).__name__, str(exc)[:200])
            try:
                db.mark_failed(account["email"], "[unknown] " + msg)
                db.finish_run(run_id, "failed", msg, "unknown")
                _emit(run_id, "error", {"message": msg, "category": "unknown"})
            except Exception:
                pass
        finally:
            try:
                registrar._run_registration_finalizer(run_id)
            except Exception:
                pass

    th = threading.Thread(target=_worker, daemon=True, name=f"grt-register-{run_id}")
    try:
        th.start()
    except BaseException:
        with registrar._lock:
            registrar._run_queues.pop(run_id, None)
        try:
            registrar._run_registration_finalizer(run_id)
        except Exception:
            pass
        raise
    return run_id


def _run(run_id: str, account: dict, options: dict, log_file: Path) -> None:
    from . import registrar

    email = str(account.get("email") or "").strip().lower()
    kind = str(account.get("kind") or "").strip().lower()
    line = _mailbox_line(account)
    started = time.time()
    with open(log_file, "a", encoding="utf-8") as log_fh:
        _log(log_fh, run_id, f"===== register-engine engine run={run_id} email={email} kind={kind} =====")
        if not line:
            msg = f"无法为 {kind} 邮箱 {email} 生成 register-engine 可识别的 mailbox 行"
            _log(log_fh, run_id, "[error] " + msg)
            db.mark_failed(email, "[account] " + msg)
            db.finish_run(run_id, "failed", msg, "account")
            _emit(run_id, "error", {"message": msg, "category": "account"})
            return
        mb_file = TMP_DIR / f"{run_id}.txt"
        try:
            os.chmod(TMP_DIR, 0o700)
        except OSError:
            pass
        mb_file.write_text(line + "\n", encoding="utf-8")
        try:
            os.chmod(mb_file, 0o600)
        except OSError:
            pass
        _log(log_fh, run_id, f"[grt] mailbox file ready ({kind}); launching sms_tool v2026.12.24 protocol=passwordless ...")
        _emit(run_id, "phase", {"phase": "starting", "email": email, "engine": "gpt-register-tool"})

        proxy = str(options.get("proxy") or "").strip()
        cmd = [
            GRT_PYTHON, "-u", "-m", "sms_tool",
            "--count", "1", "--workers", "1",
            "--registration-driver", "protocol",
            "--registration-mode", "passwordless",
            "--mailbox-file", str(mb_file),
            "--output-dir", "runtime",
        ]
        if proxy:
            cmd += ["--proxy", proxy]
        env = dict(os.environ)
        env.update({"PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"})
        try:
            proc = subprocess.Popen(
                cmd, cwd=GRT_ROOT, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                encoding="utf-8", errors="replace", bufsize=1,
            )
        except Exception as exc:  # noqa: BLE001
            msg = f"启动 register-engine 失败: {type(exc).__name__}: {exc}"
            _log(log_fh, run_id, "[error] " + msg)
            db.mark_failed(email, "[unknown] " + msg)
            db.finish_run(run_id, "failed", msg, "unknown")
            _emit(run_id, "error", {"message": msg, "category": "unknown"})
            return
        with _ACTIVE_LOCK:
            _ACTIVE[run_id] = proc
        tail: list[str] = []
        try:
            assert proc.stdout is not None
            for raw in proc.stdout:
                text = raw.rstrip("\r\n")
                tail.append(text)
                if len(tail) > 80:
                    del tail[:20]
                _log(log_fh, run_id, text)
            exit_code = proc.wait()
        finally:
            with _ACTIVE_LOCK:
                _ACTIVE.pop(run_id, None)

        row = _fetch_grt_account(email, started)
        ok = bool(row and str(row.get("access_token") or "").strip() and str(row.get("session_token") or "").strip())
        if ok:
            try:
                imported = _import_success(email, row)
                db.mark_done(email)
                summary = {
                    "email": email,
                    "credential_summary": {
                        "primary_present": True,
                        "authenticator_present": bool(imported.get("totp_secret")),
                        "access_length": len(imported.get("access_token") or ""),
                        "session_length": len(imported.get("session_token") or ""),
                        "refresh_length": len(imported.get("refresh_token") or ""),
                    },
                    "partial": False,
                    "engine": "gpt-register-tool",
                    "elapsed_seconds": round(time.time() - started, 1),
                }
                _log(log_fh, run_id, f"[grt] 注册成功 email={email} access_len={len(imported.get('access_token') or '')} "
                                   f"session_len={len(imported.get('session_token') or '')} refresh_len={len(imported.get('refresh_token') or '')} "
                                   f"totp={'yes' if imported.get('totp_secret') else 'no'} elapsed={summary['elapsed_seconds']}s")
                _emit(run_id, "done", summary)
                db.finish_run(run_id, "done")
                return
            except Exception as exc:  # noqa: BLE001
                msg = f"register-engine 注册成功但回写面板失败: {type(exc).__name__}: {exc}"
                _log(log_fh, run_id, "[error] " + msg)
                db.finish_run(run_id, "failed", msg, "unknown")
                _emit(run_id, "error", {"message": msg, "category": "unknown"})
                return

        # 失败：从日志尾部找可读原因
        reason = ""
        for t in reversed(tail):
            s = t.strip()
            if any(k in s.lower() for k in ("error", "failed", "失败", "异常", "超时", "timeout", "no available", "registered")):
                reason = s[-300:]
                break
        if not reason:
            reason = (tail[-1][-300:] if tail else f"exit_code={exit_code}")
        msg = f"register-engine 注册失败（exit={exit_code}）: {reason}"
        category = "network"
        try:
            category = registrar.classify_error(reason, "icloud_relay" if kind == "icloud_relay" else "outlook")
        except Exception:
            pass
        _log(log_fh, run_id, "[error] " + msg)
        try:
            db.mark_failed(email, f"[{category}] {msg}"[:500])
        except Exception:
            pass
        db.finish_run(run_id, "failed", msg, category)
        _emit(run_id, "error", {"message": msg, "category": category})
