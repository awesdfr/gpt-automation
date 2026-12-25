"""任务调度：把任务 JSON 交给真实处理器，回收单行结果。

处理器契约（来自 `dev/E2E_REPORT.md` 与各域 README，均为实测）：

* stdin：一行任务 JSON；
* stdout：恰好一个 `ProcessorResult` JSON 对象，可能夹在普通日志行之间；
* 需要出口代理：`business` / `upgrade` 直接读 `DPR_PREFETCH_PROXY`（另有
  `DPR_READ_PROXY` 兜底），`codex` 走 `proxy_prefetch.take_ready()`；
* 断点与埋点走 `DPR_PROCESSOR_JOURNAL_DIR` / `DPR_TIMING_DIR` / `DPR_SESSION_HANDOFF_DIR`。

本模块不做业务判断，只负责环境装配、进程生命周期、日志与状态映射。
"""
from __future__ import annotations

import json
import os
import re
import signal
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import config, domains, proxy_config, static_ip
from .db import Store
from .security import Cipher
from .proxygateway import ProxyEndpoint, ProxyGatewayClient, client_from_settings

# 可以在扣款之前自动重跑的错误码。判据：这些失败都是**瞬时**的
# （出口抖动、单次请求超时、429 限频），换个出口隔十几秒重跑就能过。
RETRYABLE_ERRORS = {
    "TOKENIZE_FAILED",            # Stripe 确认令牌请求传输失败
    "CHECKOUT_CREATE_FAILED",
    "CHECKOUT_RATE_LIMITED",      # 429
    "TAX_FAILED",
    "SENTINEL_UNAVAILABLE",
    "NETWORK_ERROR",
    "PROXY_UNAVAILABLE",
    "SESSION_EXPIRED_AFTER_CHECKOUT",
    "SESSION_TOKEN_EXPIRED",      # AT 过期（refresh 能救；INVALID 不在此列）
    "PROTOCOL_UNKNOWN",
    "POLL_UNKNOWN",
}

# 这些步骤发生在扣款**之后**，出现在这里就绝不自动重跑 —— 重跑即重复扣款。
PAID_STEPS = {"confirm", "approve", "poll"}

# 单个任务最多自动重跑几次。超过就不再勉强，交人工。
MAX_AUTO_RETRY = 2

# 这些错误码说明账号凭证本身已经不可用，重试/换出口都救不回来。
# 命中即把结论回写 turb 的 plan_state，让选号与池维护立刻跳过它，
# 否则同一个死号会被反复选中，每次都在 refresh 阶段白跑一轮。
DEAD_ACCOUNT_CODES = {
    "SESSION_TOKEN_INVALID": "token_invalid",
    "SESSION_TOKEN_EXPIRED": "token_invalid",
    "SESSION_MISSING_TOKEN": "token_invalid",
}

STATUS_TERMINAL = {"completed", "failed", "manual_review", "canceled"}
STATUS_LABEL = {
    "queued": "排队中",
    "running": "执行中",
    "completed": "已完成",
    "failed": "失败",
    "manual_review": "待人工验证",
    "canceled": "已取消",
}


class TaskRunner:
    def __init__(self, store: Store, cipher: Cipher) -> None:
        self.store = store
        self.cipher = cipher
        self._queue: list[str] = []
        self._lock = threading.Lock()
        self._cv = threading.Condition(self._lock)
        self._threads: list[threading.Thread] = []
        self._procs: dict[str, subprocess.Popen] = {}
        self._cancel: set[str] = set()
        self._retry_queue: dict[str, float] = {}
        self._running = False
        self._active: dict[str, dict[str, Any]] = {}
        self._rr_index = 0

    # ------------------------------------------------------------ 生命周期
    def start(self) -> None:
        if self._running:
            return
        self._running = True
        for index in range(self._max_workers()):
            thread = threading.Thread(target=self._loop, name=f"runner-{index}", daemon=True)
            thread.start()
            self._threads.append(thread)
        supply = threading.Thread(target=self._supply_loop, name="proxy-supply", daemon=True)
        supply.start()
        self._threads.append(supply)
        retry = threading.Thread(target=self._retry_loop, name="auto-retry", daemon=True)
        retry.start()
        self._threads.append(retry)
        # 内存队列随进程消失，而 DB 里的状态还停在 queued —— 重启前创建或
        # 正在等待自动重试的任务会永久卡住。启动时扫一次把它们捡回来。
        self._requeue_pending()

    def stop(self) -> None:
        self._running = False
        with self._cv:
            self._cv.notify_all()
        for proc in list(self._procs.values()):
            try:
                proc.terminate()
            except OSError:
                pass

    def _requeue_pending(self) -> None:
        """把 DB 里仍处于 queued 的任务重新放进内存队列（仅在启动时执行）。"""
        try:
            rows = self.store.list_tasks() or []
        except Exception as exc:  # noqa: BLE001
            self.store.log_event("", f"恢复排队任务失败: {type(exc).__name__}: {exc}", "warn")
            return
        recovered = []
        for row in rows:
            if str(row.get("status") or "") != "queued":
                continue
            tid = str(row.get("task_id") or "")
            if not tid:
                continue
            recovered.append(tid)
        if not recovered:
            return
        for tid in recovered:
            self.enqueue(tid)
        self.store.log_event(
            "", "启动恢复：%d 个 queued 任务已重新入队（%s）"
                % (len(recovered), ", ".join(recovered[:8])), "info")

    def _max_workers(self) -> int:
        try:
            return max(1, min(6, int(self.store.get_setting("concurrency", "1") or 1)))
        except ValueError:
            return 1

    @property
    def active(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return dict(self._active)

    # ------------------------------------------------------------ 入队/取消
    def enqueue(self, task_id: str) -> None:
        with self._cv:
            if task_id not in self._queue:
                self._queue.append(task_id)
            self._cv.notify()

    def cancel(self, task_id: str) -> bool:
        with self._lock:
            self._cancel.add(task_id)
            if task_id in self._queue:
                self._queue.remove(task_id)
            self._retry_queue.pop(task_id, None)
            proc = self._procs.get(task_id)
        if proc is not None:
            try:
                proc.terminate()
            except OSError:
                pass
        # 排队中（或尚未入队）的任务：直接落终态，避免 DB 里永远停在 queued
        row = self.store.get_task(task_id)
        if proc is None and row and row.get("status") in {"queued", "running"}:
            self.store.update_task(task_id, status="canceled",
                                   finished_at=time.time(),
                                   outcome_detail="用户取消：任务未进入处理器")
            self.store.log_event(task_id, "任务在排队阶段被取消", "warn")
            self._cancel.discard(task_id)
            with self._lock:
                self._active.pop(task_id, None)
        return True

    # ------------------------------------------------------------ 调度循环
    def _loop(self) -> None:
        while self._running:
            with self._cv:
                while self._running and not self._queue:
                    self._cv.wait(timeout=1.0)
                if not self._running:
                    return
                task_id = self._queue.pop(0)
            try:
                self._run_one(task_id)
            except Exception as exc:  # noqa: BLE001 - 调度线程必须存活
                self.store.update_task(task_id, status="failed",
                                       error_code="CONSOLE_RUNNER_ERROR",
                                       outcome_detail=f"{type(exc).__name__}: {exc}",
                                       finished_at=time.time())
                self.store.log_event(task_id, f"调度器异常: {exc}", "error")

    def _run_one(self, task_id: str) -> None:
        row = self.store.get_task(task_id)
        if not row:
            return
        if task_id in self._cancel:
            self._cancel.discard(task_id)
            self.store.update_task(task_id, status="canceled", finished_at=time.time())
            return

        payload = self.cipher.open_json(row.get("payload_enc") or "", {})
        domain_key = row.get("domain") or payload.get("plan_type", "")
        spec = domains.DOMAINS.get(domain_key)
        log_path = config.TASK_LOG_DIR / f"{task_id}.log"
        started = time.time()
        with self._lock:
            self._active[task_id] = {"task_id": task_id, "started_at": started,
                                     "domain": domain_key}

        self.store.update_task(task_id, status="running", started_at=started,
                               log_path=str(log_path))
        self.store.log_event(task_id, f"开始执行 {spec.title if spec else domain_key}", "info")

        if spec is None:
            self._finish(task_id, "failed", "CONSOLE_UNKNOWN_DOMAIN",
                         f"未知业务域 {domain_key}", "", None, started, log_path)
            return

        processor = config.PROCESSORS.get(domain_key) or (config.MODULES_DIR / spec.processor)
        if not Path(processor).exists():
            self._finish(task_id, "failed", "CONSOLE_PROCESSOR_MISSING",
                         f"处理器不存在: {processor}", "", None, started, log_path)
            return

        endpoint, proxy_error = self._resolve_proxy(payload)
        if proxy_error:
            self._finish(task_id, "failed", "CONSOLE_NO_PROXY", proxy_error, "", None,
                         started, log_path)
            return

        env = self._build_env(payload, endpoint)
        task_json = json.dumps(payload, ensure_ascii=False)

        # 让 ProxyGateway 账密网关与本任务出口对共享运行库可见：
        # config.json 供 _fresh_proxyhub 账密模板使用，状态文件让 codex 的
        # take_ready() 直接消费同一出口。
        try:
            proxy_config.write_config(self.store.all_settings())
            self._sync_proxy_state(endpoint)
        except OSError as exc:
            self.store.log_event(task_id, f"出口配置写入失败: {exc}", "warn")

        lines: list[str] = []
        result: dict[str, Any] = {}
        exit_code: int | None = None
        timeout = int(self.store.get_setting("task_timeout", "900") or 900)

        with open(log_path, "a", encoding="utf-8") as log_fh:
            header = (f"===== {time.strftime('%Y-%m-%d %H:%M:%S')} {task_id} "
                      f"domain={domain_key} queue={spec.queue} =====\n"
                      f"processor: {processor}\n"
                      f"proxy: {endpoint.masked() if endpoint else '(直连)'}\n"
                      f"authorized: {payload.get('authorized_amount_minor')} "
                      f"{payload.get('authorized_currency')}\n")
            log_fh.write(header)
            log_fh.flush()

            try:
                proc = subprocess.Popen(
                    [str(self._python()), str(processor)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", bufsize=1,
                    env=env, cwd=str(config.MODULES_DIR),
                )
            except OSError as exc:
                self._finish(task_id, "failed", "CONSOLE_SPAWN_FAILED", str(exc), "",
                             None, started, log_path)
                return

            with self._lock:
                self._procs[task_id] = proc

            try:
                if proc.stdin is not None:
                    proc.stdin.write(task_json + "\n")
                    proc.stdin.flush()
                    proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

            deadline = time.time() + timeout
            assert proc.stdout is not None
            for line in proc.stdout:
                line = line.rstrip("\r\n")
                log_fh.write(line + "\n")
                log_fh.flush()
                lines.append(line)
                if len(lines) > 4000:
                    del lines[:1000]
                candidate = _try_result(line)
                if candidate:
                    result = candidate
                if time.time() > deadline:
                    proc.kill()
                    break
            try:
                exit_code = proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                exit_code = proc.wait(timeout=10)
            finally:
                with self._lock:
                    self._procs.pop(task_id, None)

            if time.time() > deadline and not result:
                log_fh.write(f"!! 超时（{timeout}s）已终止\n")

        if task_id in self._cancel:
            self._cancel.discard(task_id)
            self._finish(task_id, "canceled", "", "用户取消", json.dumps(result, ensure_ascii=False),
                         exit_code, started, log_path)
            return

        status = str(result.get("status") or "").strip()
        if not status:
            tail = "\n".join(lines[-12:])
            status = "manual_review" if exit_code == 0 else "failed"
            result = {
                "status": status,
                "error_code": "CONSOLE_NO_RESULT" if exit_code != 0 else "",
                "outcome_step": "",
                "outcome_detail": {"console_note": "处理器未输出单行结果 JSON",
                                   "exit_code": exit_code, "tail": tail[-1500:]},
            }
        self._finish(task_id, status, str(result.get("error_code") or ""),
                     json.dumps(result, ensure_ascii=False),
                     json.dumps(result, ensure_ascii=False), exit_code, started, log_path)

    # ------------------------------------------------------------ 结果落库
    def _finish(self, task_id: str, status: str, error_code: str, detail: str,
                result_json: str, exit_code: int | None, started: float, log_path: Path) -> None:
        status = status if status in {"completed", "failed", "manual_review", "canceled"} else "failed"
        step = ""
        outcome_detail = detail[:4000]
        try:
            parsed = json.loads(result_json) if result_json else {}
            step = str(parsed.get("outcome_step") or "")
            outcome_detail = json.dumps(parsed.get("outcome_detail", parsed), ensure_ascii=False)[:4000]
        except ValueError:
            pass
        self.store.update_task(
            task_id, status=status, error_code=error_code, outcome_step=step,
            outcome_detail=outcome_detail, result_enc=self.cipher.seal(result_json) if result_json else "",
            exit_code=exit_code, finished_at=time.time(),
            duration_ms=int((time.time() - started) * 1000), log_path=str(log_path),
        )
        level = {"completed": "success", "failed": "error",
                 "manual_review": "warn", "canceled": "warn"}.get(status, "info")
        self.store.log_event(task_id, f"执行结束：{STATUS_LABEL.get(status, status)}"
                                      + (f"（{error_code}）" if error_code else ""), level)
        with self._lock:
            self._active.pop(task_id, None)
        try:
            self._maybe_cancel_card(task_id, status)
        except Exception as exc:  # noqa: BLE001 - 销卡失败不影响任务结果
            self.store.log_event(task_id, f"自动销卡异常: {type(exc).__name__}: {exc}", "warn")
        try:
            self._ingest_registered_accounts(task_id, status)
        except Exception as exc:  # noqa: BLE001 - 入库失败不影响任务结果
            self.store.log_event(task_id, f"注册账号入库异常: {type(exc).__name__}: {exc}", "warn")
        try:
            self._mark_invalid_account(task_id, error_code, result_json)
        except Exception as exc:  # noqa: BLE001 - 回写失败不影响任务结果
            self.store.log_event(task_id, f"账号状态回写异常: {type(exc).__name__}: {exc}", "warn")
        try:
            self._maybe_requeue(task_id, status, error_code, result_json)
        except Exception as exc:  # noqa: BLE001 - 自动重试失败不影响任务结果
            self.store.log_event(task_id, f"自动重试调度异常: {type(exc).__name__}: {exc}", "warn")

    # ------------------------------------------------------------ 自动重试
    def _maybe_requeue(self, task_id: str, status: str, error_code: str,
                       result_json: str) -> None:
        """扣款之前的瞬时失败 → 换个出口隔一会儿自动重跑。

        **红线**：任何已经产生 PaymentIntent 的失败一律不重跑（重复扣款）。
        """
        if status not in ("failed", "manual_review"):
            return
        code = str(error_code or "").upper()
        if code not in RETRYABLE_ERRORS:
            return
        parsed = {}
        try:
            parsed = json.loads(result_json) if result_json else {}
        except ValueError:
            parsed = {}
        parsed = parsed if isinstance(parsed, dict) else {}
        detail = parsed.get("outcome_detail") or {}
        detail = detail if isinstance(detail, dict) else {}
        step = str(detail.get("outcome_step") or parsed.get("outcome_step") or "")
        if detail.get("has_payment_intent") or step in PAID_STEPS:
            self.store.log_event(
                task_id,
                "失败发生在扣款步骤之后（step=%s, has_pi=%s），不自动重试 —— "
                "重跑会重复扣款" % (step or "?", bool(detail.get("has_payment_intent"))),
                "warn")
            return

        row = self.store.get_task(task_id)
        if not row:
            return
        payload = self.cipher.open_json(row.get("payload_enc") or "", {})
        payload = payload if isinstance(payload, dict) else {}
        try:
            tries = int(payload.get("__auto_retry") or 0)
        except (TypeError, ValueError):
            tries = 0
        if tries >= MAX_AUTO_RETRY:
            self.store.log_event(
                task_id, "已自动重试 %d 次，不再重排（%s）" % (tries, code), "warn")
            return

        payload["__auto_retry"] = tries + 1
        try:
            delay = float(parsed.get("retry_after_seconds") or 15)
        except (TypeError, ValueError):
            delay = 15.0
        delay = max(5.0, min(120.0, delay))
        ready_at = time.time() + delay

        self.store.update_task(
            task_id, status="queued", error_code="", outcome_step="",
            outcome_detail="自动重试排队中（第 %d/%d 次，%s 后执行）：%s"
                           % (tries + 1, MAX_AUTO_RETRY, int(delay), code),
            payload_enc=self.cipher.seal(json.dumps(payload, ensure_ascii=False)),
            finished_at=None)
        with self._lock:
            self._retry_queue[task_id] = ready_at
        self.store.log_event(
            task_id,
            "自动重试：扣款前失败（%s，step=%s），%d 秒后重新排队（第 %d/%d 次）"
            % (code, step or "?", int(delay), tries + 1, MAX_AUTO_RETRY),
            "info")

    def _retry_loop(self) -> None:
        """到点把等着的任务重新入队。"""
        while self._running:
            now = time.time()
            with self._lock:
                due = [tid for tid, at in self._retry_queue.items() if at <= now]
                for tid in due:
                    self._retry_queue.pop(tid, None)
            for tid in due:
                if tid in self._cancel:
                    continue
                self.enqueue(tid)
            time.sleep(2.0)

    # ------------------------------------------------------------ 死号回写
    def _mark_invalid_account(self, task_id: str, error_code: str,
                              result_json: str) -> None:
        """任务因账号凭证失效而失败时，把结论写回 turb 的 plan_state。

        为什么必须即时回写：`pool_maintainer` 与 `pick_usable_accounts` 都以
        turb 的 `plan_state` 判可用性，而该字段原先只有 plan_check 巡检会写。
        巡检是周期性的，两次巡检之间失效的账号会被一直选中 —— 实测 01:04 的
        任务用了一个 00:27 检测仍为 ok、但执行时 AT 已被撤销的账号，失败在
        refresh 阶段（连卡都没开，但白跑一整轮，还占着并发名额）。
        """
        code = str(error_code or "").upper()
        state = DEAD_ACCOUNT_CODES.get(code)
        email = ""
        try:
            parsed = json.loads(result_json) if result_json else {}
            parsed = parsed if isinstance(parsed, dict) else {}
            email = str(parsed.get("account_email") or "").strip()
        except ValueError:
            parsed = {}
        if not email:
            return
        if not state and code == "CHECKOUT_RISK_BLOCKED":
            # 换过出口（attempts>=2）后仍被判风控 => 不是出口问题。
            # 证据：同一时段同一池，专用探针账号用随机出口建单成功，而这个
            # 账号换了三个不同出口全部返回 unusual activity。判在账号上，
            # 继续换出口只是浪费并发名额和额度。
            try:
                extra = parsed.get("extra") or {}
                outcome = parsed.get("outcome_detail") or {}
                attempts = int(extra.get("attempts") or outcome.get("attempts") or 0)
            except (TypeError, ValueError):
                attempts = 0
            if attempts >= 2:
                state = "risk_flagged"
        if not state:
            return

        db = Path(config.TURB_ROOT) / "turb.sqlite3"
        if not db.is_file():
            return
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        conn = sqlite3.connect(str(db), timeout=20)
        try:
            row = conn.execute(
                "select id, payload from accounts where email=?", (email,)).fetchone()
            if not row:
                return
            try:
                payload = json.loads(row[1] or "{}")
            except ValueError:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            if str(payload.get("plan_state") or "") == state:
                return  # 已经是这个结论，不重复写
            payload["plan_state"] = state
            payload["plan_checked_at"] = now
            payload["plan_error"] = "任务执行时判定不可用：%s" % error_code
            conn.execute("update accounts set payload=?, updated_at=? where id=?",
                         (json.dumps(payload, ensure_ascii=False), now, int(row[0])))
            conn.commit()
            self.store.log_event(
                task_id,
                "账号 %s 当前不可用（%s），已回写 plan_state=%s，后续不再选中"
                % (email, error_code, state),
                "warn")
        finally:
            conn.close()

    # ------------------------------------------------------------ 注册产物入库
    def _ingest_registered_accounts(self, task_id: str, status: str) -> None:
        """注册任务成功后，把 accessToken 写进账号库，付款任务可直接引用。"""
        if status != "completed":
            return
        row = self.store.get_task(task_id)
        if not row or row.get("domain") != "register":
            return
        try:
            result = json.loads(self.cipher.open(row.get("result_enc") or "") or "{}")
        except ValueError:
            return
        detail = result.get("outcome_detail") or {}
        accounts = detail.get("accounts") or []
        # 出口模式：静态专线与动态池的账号在账号库里必须能分开看
        try:
            task_payload = json.loads(self.cipher.open(row.get("payload_enc") or "") or "{}")
        except ValueError:
            task_payload = {}
        ip_mode = str(task_payload.get("ip_mode") or "dynamic").strip().lower()
        mode_tag = "[静态IP]" if ip_mode == "static" else "[动态IP]"
        for item in accounts:
            token = str(item.get("access_token") or "")
            email = str(item.get("email") or "")
            account_id = str(item.get("account_id") or "")
            if not token:
                continue
            session_token = str(item.get("session_token") or "")
            session = json.dumps({
                "accessToken": token,
                "sessionToken": session_token,
                "user": item.get("user") or {"email": email},
                "account": item.get("account") or {"id": account_id, "planType": "", "structure": "personal"},
                "expires": item.get("expires") or "",
            }, ensure_ascii=False)
            chain = "付款链/额度链/升级链均可用" if session_token else \
                "无 sessionToken（付款链可用，额度链/升级链需补浏览器 session）"
            self.store.add_account(
                name=email or "turp 注册",
                email=email,
                plan_type="",
                session_enc=self.cipher.seal(session),
                note=f"{mode_tag} turp 注册 · {task_id} · account_id={account_id} · {chain}",
            )
            # 静态出口绑定：记录注册时实际使用的 socks5，后续支付沿用同一 IP
            proxy_url = str(item.get("proxy") or "")
            entry = static_ip.parse_line(proxy_url) if proxy_url else None
            if entry is not None:
                fields: dict[str, Any] = {"email": email, "task_id": task_id,
                                          "scheme": entry.scheme, "host": entry.host,
                                          "port": entry.port, "username": entry.username,
                                          "account_id": int(account_id) if str(account_id).isdigit() else 0}
                for row_acc in self.store.list_accounts():
                    if (row_acc.get("email") or "") == email:
                        fields["account_id"] = int(row_acc["id"])
                        break
                try:
                    fields["password_enc"] = self.cipher.seal(entry.password)
                    fields["proxy_enc"] = self.cipher.seal(entry.url)
                except Exception:  # noqa: BLE001 - 加密失败不阻断入库
                    pass
                self.store.bind_account_ip(**fields)
                self.store.log_event(task_id, f"账号 {email} 绑定静态出口 {entry.masked}", "info")
            elif proxy_url:
                self.store.log_event(task_id, f"账号 {email} 的代理无法解析为静态格式，未绑定", "warn")
            self.store.log_event(
                task_id,
                f"注册成功已入库：{email}（account_id={account_id}"
                + ("，含 sessionToken）" if session_token else "，无 sessionToken）"),
                "success")

    # ------------------------------------------------------------ 成功即销卡
    def _maybe_cancel_card(self, task_id: str, status: str) -> None:
        """支付成功就把这张卡销掉——下次任务重新开卡（可用设置关闭）。"""
        if status != "completed":
            return
        if self.store.get_setting("auto_cancel_card_on_success", "1") != "1":
            return
        row = self.store.get_task(task_id)
        if not row:
            return
        order_no = str(row.get("card_order_no") or "")
        if not order_no:
            return
        from . import cardplatform
        client = cardplatform.client_from_settings(self.store.all_settings())
        last = ""
        for attempt in (1, 2):
            out = client.cancel_card(order_no)
            last = f"{out.get('code')} {out.get('msg')}"
            if out.get("ok"):
                self.store.log_event(task_id, f"支付成功 → 已销卡 {order_no}（{last}）", "success")
                card_id = row.get("card_id")
                if card_id:
                    self.store.delete_card(int(card_id))
                    self.store.log_event(task_id, f"本地卡库已移除卡 #{card_id}", "info")
                return
            time.sleep(2)
        self.store.log_event(task_id, f"支付成功但销卡失败：{last}（需到卡台手动销卡）", "warn")

    # ------------------------------------------------------------ 环境装配
    @staticmethod
    def _python() -> str:
        venv_python = config.HOME / "venv" / "bin" / "python"
        if venv_python.exists():
            return str(venv_python)
        return os.environ.get("PAYCORE_PYTHON") or "python3"

    def _sync_proxy_state(self, endpoint) -> None:
        """把当前出口写进 proxy_prefetch 的 ready 队列（v3 状态格式）。

        `take_ready()` 只要求条目含 `url` / `at`，并在探测开启时要求
        `verified` + `verified_at`；本控制台关闭探测（DPR_PROXY_HEALTHCHECK=0），
        因此两个字段只是留痕。条目过期（proxyhub 池 TTL 240s）后 take_ready 会回落到
        `_fresh_proxyhub` 的账密模板，仍然拿到 ProxyGateway 出口。
        """
        if endpoint is None or not endpoint.url:
            return
        path = config.RUN_DIR / "proxy-prefetch.json"
        now = time.time()
        state: dict[str, Any] = {}
        if path.is_file():
            try:
                state = json.loads(path.read_text(encoding="utf-8")) or {}
            except ValueError:
                state = {}
        if not isinstance(state, dict):
            state = {}
        state.setdefault("version", 3)
        state.setdefault("cursor", 0)
        state.setdefault("health", {})
        state.setdefault("quarantine", {})
        state.setdefault("endpoint_quarantine", {})
        ready = state.setdefault("ready", {})
        ready["proxyhub"] = [{
            "url": endpoint.url,
            "at": now,
            "verified": True,
            "verified_at": now,
            "network_id": "proxygateway",
            "egress_ip": "",
        }]
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------ 出口选择
    def _country_of(self, payload: dict[str, Any]) -> str:
        raw = str(payload.get("billing_country") or "").strip().upper()
        if len(raw) == 2 and raw.isalpha():
            return raw
        return (self.store.get_setting("default_country", "ph") or "ph").upper()

    def _endpoint_from_row(self, row: dict[str, Any]):
        from .proxygateway import ProxyEndpoint
        endpoint = ProxyEndpoint(
            url=self.cipher.open(row.get("url_enc") or ""),
            host=row.get("host") or "", port=int(row.get("port") or 0),
            username=row.get("username") or "",
            password=self.cipher.open(row.get("password_enc") or ""),
            country=row.get("country") or "", city=row.get("city") or "",
            sid=row.get("sid") or "", sticky_minutes=int(row.get("sticky_minutes") or 0),
            source=row.get("kind") or "userpass", label=row.get("label") or "",
        )
        endpoint.meta["proxy_id"] = row.get("id")
        endpoint.meta["exit_ip"] = row.get("exit_ip") or ""
        return endpoint

    @staticmethod
    def _country_matches(row: dict, country: str) -> bool:
        """出口是否属于指定国家。

        `country` 字段可能是中文（日本/加拿大），而任务传的是代码（JP/CA），
        所以同时比 `exit_country`（测活拿到的代码）并支持常见中文名映射。
        """
        want = (country or "").strip().upper()
        if not want:
            return True
        aliases = {"JP": ("日本",), "CA": ("加拿大",), "PH": ("菲律宾",),
                   "EG": ("埃及",), "CL": ("智利",), "US": ("美国",),
                   "GB": ("英国",), "MY": ("马来西亚",)}
        for field in ("country", "exit_country"):
            got = str(row.get(field) or "").strip().upper()
            if got == want:
                return True
        for field in ("country",):
            got = str(row.get(field) or "").strip()
            if got in aliases.get(want, ()):
                return True
        return False

    def _healthy_rows(self, country: str = "") -> list[dict]:
        """可用出口：healthy 优先，未测活/未知的作为兜底（网关抖动时不至于断供）。

        指定国家时**必须精确匹配**，不回退到"随便给一条"：
        账单国家与出口国家不一致会被上游直接拒（billing country must match），
        而回退会让任务看起来分配成功、实际必然失败。
        """
        # Filter after loading, so one large country pool cannot crowd every
        # other country out of the global candidate window.
        rows = self.store.usable_proxies(limit=1000)
        if not country:
            return rows
        return [r for r in rows if self._country_matches(r, country)]

    def _pick_from_pool(self, country: str, *, exclude_static: bool = False):
        """按国家挑一条健康出口；多任务间轮询，避免并发时全挤同一条 IP。

        EXCLUDE_STATIC_IN_DYNAMIC：动态出口模式下必须排除 kind=static 的记录。
        proxies 表把静态专线和动态提取号放在同一张表里，CA 目前只有一条 static
        记录 —— 不排除的话「动态 IP」会一直拿到静态专线，换 IP 过 Radar 无效。
        """
        rows = self._healthy_rows(country)
        if exclude_static:
            rows = [r for r in rows if str(r.get("kind") or "") != "static"]
        if not rows:
            return None
        with self._lock:
            index = self._rr_index % len(rows)
            self._rr_index += 1
        endpoint = self._endpoint_from_row(rows[index])
        return endpoint if endpoint.url else None

    def ensure_pool(self, country: str, *, minimum: int = 1):
        """保证池里至少有 `minimum` 条该国家的可用出口；不足则生成并测活。

        每次至多新增 2 条、条目之间隔 2 秒：供应商对密集建会返回 500，
        因此宁可少补一条也不要连环触发限流。
        """
        tries = 0
        while len(self._healthy_rows(country)) < minimum and tries < 2:
            tries += 1
            if tries > 1:
                time.sleep(2.0)
            try:
                self._spawn_proxy(country)
            except Exception as exc:  # noqa: BLE001 - 供应商面异常不应该打断任务
                self.store.log_event("", f"生成出口失败: {type(exc).__name__}: {exc}", "warn")
                break
        return self._pick_from_pool(country)

    def assign_proxy(self, country: str = "") -> dict[str, Any] | None:
        """为任务分配并"占位"一条出口，返回可写入任务记录的元数据。

        创建任务时就调用（而不是等执行时），这样任务列表能立刻看到它匹配到的出口 IP。
        池里没有可用条目时会即时生成一条，但**探测放到后台线程**——建任务这个动作
        不能被 1~3 秒的探测拖住。
        """
        endpoint = self._pick_from_pool(country)
        if endpoint is None:
            endpoint = self._spawn_proxy(country, probe=False, background_probe=True)
            if endpoint is None:
                endpoint = self.ensure_pool(country, minimum=1)
        if endpoint is None:
            return None
        return {
            "proxy_id": endpoint.meta.get("proxy_id"),
            "label": endpoint.label,
            "masked": endpoint.masked(),
            "exit_ip": endpoint.meta.get("exit_ip", ""),
            "country": endpoint.country,
        }

    def _probe_and_update(self, proxy_id: int, url: str) -> None:
        """后台测活并回写状态（供建任务时异步补状态用）。"""
        from .proxygateway import probe_proxy
        try:
            result = probe_proxy(url, timeout=20, attempts=1)
        except Exception as exc:  # noqa: BLE001
            self.store.update_proxy(proxy_id, last_error=f"{type(exc).__name__}: {exc}"[:200],
                                    checked_at=time.time())
            return
        if result.get("ok"):
            self.store.update_proxy(proxy_id, status="healthy", exit_ip=result.get("ip", ""),
                                    exit_country=result.get("country", ""),
                                    exit_org=result.get("org", ""),
                                    latency_ms=int(result.get("latency_ms") or 0),
                                    last_error="", checked_at=time.time())
            self.store.log_event("", f"出口 #{proxy_id} 后台测活成功 → {result.get('ip')} "
                                     f"{result.get('country')} {result.get('latency_ms')}ms", "info")
        else:
            self.store.update_proxy(proxy_id, last_error=str(result.get("error") or "")[:200],
                                    checked_at=time.time())

    def _bound_proxy_for(self, payload: dict[str, Any]) -> tuple[str, str]:
        """账号有静态 socks5 绑定时返回 (代理 URL, 说明)，否则空串。

        注册时按账号分配的出口记在 account_ip 表。支付沿用同一 IP，
        避免「刚用 A IP 注册完、立刻用 B IP 付款」这种明显异常。
        定位账号的顺序：任务里带的 email → account_id → session_json 里的 user.email。
        """
        try:
            email = str(payload.get("__account_email") or payload.get("account_email") or "").strip()
            if not email:
                account_id = payload.get("account_id")
                if account_id:
                    row = self.store.get_account(int(account_id))
                    email = str((row or {}).get("email") or "").strip()
            if not email:
                raw = payload.get("session_json") or ""
                if isinstance(raw, str) and raw.strip().startswith("{"):
                    try:
                        email = str(((json.loads(raw) or {}).get("user") or {}).get("email") or "").strip()
                    except (ValueError, TypeError):
                        email = ""
            if not email:
                return "", ""
            row = self.store.get_account_ip(email)
            if not row:
                return "", ""
            url = self.cipher.open(row.get("proxy_enc") or "") or ""
            if not url:
                return "", ""
            return url, f"{row.get('scheme')}://{row.get('host')}:{row.get('port')}（账号 {email} 绑定）"
        except Exception:  # noqa: BLE001 - 绑定查询失败不能阻断任务
            return "", ""

    def _resolve_proxy(self, payload: dict[str, Any]):
        # 账号绑定优先：注册时用的静态 socks5 就是这次支付的出口
        bound_url, bound_label = self._bound_proxy_for(payload)
        # PROXY_URL_FORCE：用户手工填的出口优先于注册期绑定
        if payload.get("__proxy_url_force") and str(payload.get("__proxy_url") or "").strip():
            bound_url = ""
            bound_label = "手工指定出口（覆盖注册绑定）"
        # DYNAMIC_IGNORES_BINDING：outlet_mode=dynamic 时必须走动态池，
        # 不能被注册期写进 account_ip 的静态绑定劫持 —— 否则「换动态住宅 IP
        # 过 Stripe Radar」这条路根本走不通（实测三个 dynamic 任务全落回 CA 静态）。
        if str(payload.get("__outlet_mode") or "").strip().lower() == "dynamic" and bound_url:
            bound_url = ""
            bound_label = "outlet_mode=dynamic：忽略注册期绑定"
        # RESOLVE_STATIC_BEATS_BINDING：与 _build_env 保持一致 ——
        # 建单时显式选了静态专线就必须用它，否则注册期绑定的 ProxyApi 出口会盖掉它，
        # 任务头部与 processor 拿到的出口都变成动态池，账单国必然不匹配。
        if payload.get("__outlet_static"):
            _explicit = str(payload.get("__proxy_url") or "").strip()
            if _explicit:
                bound_url = _explicit
                bound_label = "建单指定静态专线（覆盖注册绑定）"
        if bound_url:
            from .proxygateway import ProxyEndpoint
            host_port = bound_url.split("#", 1)[0].rsplit("@", 1)[-1]
            host, _, port_text = host_port.partition(":")
            try:
                port = int(port_text or 0)
            except ValueError:
                port = 0
            return ProxyEndpoint(url=bound_url, host=host, port=port,
                                 username="", password="", source="static-account",
                                 label=bound_label), ""
        proxy_id = payload.get("__proxy_id")
        explicit = payload.get("__proxy_url") or ""
        if explicit:
            # endpoint from urlsplit：手工填的地址可能带 #节点名 或 socks:// scheme，
            # 按 ":" 硬切会把 '1080#JP-SOCKS5' 丢给 int() 直接炸。
            from .proxygateway import ProxyEndpoint
            from urllib.parse import urlsplit
            clean = explicit.split("#", 1)[0].strip()
            parts = urlsplit(clean if "://" in clean else "socks5h://" + clean)
            try:
                ep_port = int(parts.port or 0)
            except (TypeError, ValueError):
                ep_port = 0
            return ProxyEndpoint(url=clean, host=parts.hostname or "",
                                 port=ep_port, username="", password="",
                                 source="manual", label="手工指定"), ""
        if proxy_id:
            row = self.store.get_proxy(int(proxy_id))
            if not row:
                return None, "指定的出口已不存在"
            endpoint = self._endpoint_from_row(row)
            if not endpoint.url:
                return None, "指定的出口缺少可用的 URL"
            return endpoint, ""
        if self.store.get_setting("auto_proxy", "1") == "1":
            country = self._country_of(payload)
            _dyn = str(payload.get("__outlet_mode") or "").strip().lower() == "dynamic"
            endpoint = self._pick_from_pool(country, exclude_static=_dyn)
            if endpoint is not None:
                return endpoint, ""
            endpoint = self.ensure_pool(country, minimum=1)
            if endpoint is not None:
                return endpoint, ""
            return None, "出口池为空且自动生成失败，请先在「出口」页生成或测活一条出口"
        return None, ""

    def _fresh_proxyapi(self, country: str) -> ProxyEndpoint | None:
        """从 ProxyApi 取一条粘性出口（extract 模式，无账密，端口即会话）。

        与 ProxyGateway 的账密网关不是一回事：鉴权靠调用方公网 IP 白名单，取号打一个
        /gen 接口返回 ``ip:port``。**端口唯一即粘性会话** —— 同一对 ip:port 在
        sessTime 窗口内固定落到同一个出口 IP，窗口外自动更换。sid 记端口号，
        排查时能从池记录直接对上是哪条会话。

        与 app/proxy_pool.py 里的同名实现对称：控制台这套调度器不走 ProxyPool，
        两条补池路径各自持有一份，改行为时要一起改。
        """
        # 每国家可配独立取号接口（不同账号/额度）；留空回退通用 proxyapi_api_url
        _cc = (country or "").strip().lower()
        api = (self.store.get_setting(f"proxyapi_api_url_{_cc}", "") or "").strip() \
            or (self.store.get_setting("proxyapi_api_url", "") or "").strip()
        if not api:
            return None
        parsed = urllib.parse.urlsplit(api)
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query = [(key, country.upper() if key.lower() == "region" else value)
                 for key, value in query]
        target = urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query)))

        try:
            timeout = int(self.store.get_setting("proxyapi_timeout", "20") or 20)
        except ValueError:
            timeout = 20
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(
            target, headers={"User-Agent": "paycore-outlet/1", "Accept": "text/plain,*/*"})
        with opener.open(request, timeout=timeout) as response:
            body = response.read(4096).decode("utf-8", "replace")

        entry = ""
        for line in body.splitlines():
            item = line.strip()
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}", item):
                entry = item
                break
        if not entry:
            raise ValueError("取号返回里没有 ip:port：%s"
                             % body[:120].replace("\n", " ").replace("\r", ""))
        host, _, port_text = entry.rpartition(":")
        try:
            minutes = int(self.store.get_setting("proxyapi_sticky_minutes", "180") or 180)
        except ValueError:
            minutes = 180
        scheme = (self.store.get_setting("proxyapi_scheme", "http") or "http").strip()
        return ProxyEndpoint(
            url="%s://%s:%s" % (scheme, host, port_text),
            host=host, port=int(port_text), username="", password="",
            country=country.upper(), sid=port_text, sticky_minutes=minutes,
            source="extract", label="%s ProxyApi 粘性 %dm" % (country.upper(), minutes),
        )

    def _spawn_proxy(self, country: str = "", *, probe: bool = True,
                     background_probe: bool = False):
        """用供应商账密网关生成一条出口；默认立即测活并落真实状态。"""
        settings = self.store.all_settings()
        country = (country or self.store.get_setting("default_country", "ph") or "ph").upper()
        try:
            minutes = int(self.store.get_setting("default_sticky_minutes", "5") or 5)
        except ValueError:
            minutes = 5
        endpoint = None
        provider = (self.store.get_setting("outlet_provider", "proxygateway")
                    or "proxygateway").strip().lower()
        if provider == "proxyapi":
            try:
                endpoint = self._fresh_proxyapi(country)
            except Exception as exc:  # noqa: BLE001
                # 取号失败不能让池子断供：回退账密网关，并在事件里留痕
                self.store.log_event(
                    "", "ProxyApi 取号失败，回退 ProxyGateway：%s" % str(exc)[:120], "warn")
                endpoint = None
        if endpoint is None:
            client = client_from_settings(settings)
            if not client.username:
                return None
            endpoint = client.endpoint(country=country, sticky_minutes=minutes,
                                       label=f"{country} 粘性 {minutes}m")
        minutes = endpoint.sticky_minutes or minutes
        status, exit_ip, exit_country, exit_org, latency, error = "unknown", "", "", "", 0, ""
        if probe:
            from .proxygateway import probe_proxy
            result = probe_proxy(endpoint.url, timeout=20, attempts=2)
            if result.get("ok"):
                status = "healthy"
                exit_ip = result.get("ip", "")
                exit_country = result.get("country", "")
                exit_org = result.get("org", "")
                latency = int(result.get("latency_ms") or 0)
            else:
                # 网关对密集会话会返回 500，这属于瞬时状态，不能判死；
                # 保留 unknown 让任务仍可用它，等后台/手动测活再修正。
                status = "unknown"
                error = str(result.get("error") or "")[:300]
        proxy_id = self.store.add_proxy(
            label=endpoint.label, kind=endpoint.source, country=country,
            sid=endpoint.sid, sticky_minutes=minutes, rotate=0,
            url_enc=self.cipher.seal(endpoint.url), host=endpoint.host, port=endpoint.port,
            username=endpoint.username, password_enc=self.cipher.seal(endpoint.password),
            status=status, exit_ip=exit_ip, exit_country=exit_country, exit_org=exit_org,
            latency_ms=latency, last_error=error, checked_at=time.time() if probe else None,
        )
        endpoint.meta["proxy_id"] = proxy_id
        endpoint.meta["exit_ip"] = exit_ip
        note = (f" → {exit_ip} {exit_country} {latency}ms" if status == "healthy"
                else (f" → 未通过测活（保留可用）：{error[:80]}" if error else ""))
        self.store.log_event("", f"生成出口 #{proxy_id} {endpoint.masked()}{note}",
                             "info" if status == "healthy" else "warn")
        if background_probe and not probe:
            threading.Thread(target=self._probe_and_update, args=(proxy_id, endpoint.url),
                             name=f"probe-{proxy_id}", daemon=True).start()
        return endpoint

    # ------------------------------------------------------------ 池补给
    def _supply_loop(self) -> None:
        while self._running:
            try:
                interval = max(30, int(self.store.get_setting("proxy_supply_interval", "180") or 180))
            except ValueError:
                interval = 180
            time.sleep(interval)
            if not self._running:
                return
            try:
                self.supply_once()
            except Exception as exc:  # noqa: BLE001 - 补给失败不影响调度
                self.store.log_event("", f"出口补给异常: {type(exc).__name__}: {exc}", "warn")

    def supply_once(self) -> dict[str, Any]:
        """低于阈值时补一条健康出口；被周期线程与手动接口共用。"""
        if self.store.get_setting("proxy_autosupply", "1") != "1":
            return {"ok": False, "reason": "autosupply_disabled"}
        try:
            minimum = max(1, int(self.store.get_setting("proxy_pool_min_healthy", "2") or 2))
        except ValueError:
            minimum = 2
        country = (self.store.get_setting("default_country", "ph") or "ph").upper()
        healthy = self._healthy_rows(country)
        if len(healthy) >= minimum:
            return {"ok": True, "action": "skip", "healthy": len(healthy), "minimum": minimum}
        endpoint = self.ensure_pool(country, minimum=minimum)
        return {"ok": endpoint is not None, "action": "spawn",
                "healthy": len(self._healthy_rows(country)), "minimum": minimum,
                "masked": endpoint.masked() if endpoint else ""}


    def _fresh_pay_proxy(self) -> str:
        """实时提取一个可用出口，供支付类任务使用。

        为什么不复用任务创建时分配的端点：任务从创建到真正执行之间有排队
        间隔，而这类动态端点的存活时间很短（实测几分钟就失效）。拿着旧端点
        执行会直接传输失败，继而把整个池熔断。所以执行时现取现用。

        为什么要测支付接口而不是只测连通：curl 首页只要拿到 200/403 就算"通"，
        但 **403 恰恰是 OpenAI 对出口 IP 的风控响应**。这样的端点取去做支付，
        建单必然被判 ip_risk_blocked（CHECKOUT_RISK_BLOCKED），白白消耗掉一次
        换出口机会。实测 ProxyApi 的 PH 池里通行与被拒几乎各占一半，取号阶段不筛，
        等于把一半的机会直接扔进垃圾桶。

        判据：无凭证访问支付接口时，正常端点给 401/405（缺凭证/方法不对），
        被风控才是 403。所以 403 视为不可用，继续取下一个。
        """
        import re as _re
        import subprocess as _sp
        import time as _time

        # 2026-10-16：ProxyApi 静态粘性会话池优先；顺带修正出口预检判据。
        #
        # 原判据用**匿名、不带 sentinel token** 的 /backend-api/payments/checkout
        # 状态码，并把 403 当成"该出口被 OpenAI 风控"。实测（canary 源码注释 +
        # 本轮 96 条样本复现）证明：匿名裸请求时**健康出口同样返回 403**
        # （Cloudflare 挑战页），只有带上合成 sentinel token 才是 401。所以裸
        # 403 不是风控信号，拿它筛出口会把可用出口全部误杀、直接掉进兜底分支。
        #
        # 静态池改用 trace 预检：能取到公网 IP 且 loc 与计费区域一致即通过——
        # 快，且与 canary tier0 的 egress 判据同源。2026-10-16 实测该池出口
        # tier0 全绿（loc=PH colo=MNL / sentinel ok / checkout·taxes·confirm
        # 匿名形状 401），tier1 真实建单成功（cs=oaics_* 内部单、taxes
        # due=98214 免税）。
        try:
            import sys as _sys

            _shared = "/opt/paycore/modules/shared"
            if _shared not in _sys.path:
                _sys.path.insert(0, _shared)
            import proxyapi_session_pool as _lsp

            _outlet = str(
                self.store.get_setting("outlet_provider", "") or ""
            ).strip().lower()
            if _lsp.enabled() and _outlet in ("proxyapi", ""):
                _item = _lsp.pick_verified(attempts=4)
                _url = str(_item.get("url") or "")
                if _url:
                    try:
                        self.store.log_event(
                            "",
                            "支付出口=proxyapi 静态会话池 session=%s %s"
                            % (_item.get("session"), _item.get("detail") or ""),
                            "info",
                        )
                    except Exception:  # noqa: BLE001
                        pass
                    return _url
                try:
                    self.store.log_event(
                        "",
                        "proxyapi 静态会话池预检全灭，回退 /gen：%s"
                        % str(_item.get("failed") or "")[:160],
                        "warn",
                    )
                except Exception:  # noqa: BLE001
                    pass
        except Exception as _exc:  # noqa: BLE001
            try:
                self.store.log_event(
                    "",
                    "proxyapi 静态会话池不可用，回退 /gen：%s" % str(_exc)[:160],
                    "warn",
                )
            except Exception:  # noqa: BLE001
                pass

        api = (self.store.get_setting("proxyapi_api_url", "") or "").strip()
        if not api:
            return ""
        _UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")
        # 无凭证时这些码都说明"端点本身是通的、只是请求不完整"。
        # 403 必须计入：2026-10-16 实测（96 条出口样本 + canary 源码注释）
        # 证明匿名、不带 sentinel token 打支付端点时，**健康出口同样返回
        # 403**（Cloudflare 挑战页），而 cdn-cgi/trace 是 200；带上合成
        # sentinel token 后，同一出口的 checkout/taxes/confirm 全部回到 401。
        # proxy_prefetch._probe_once 一直就是这个判据（100 <= status < 500
        # 算通），此处此前与它相反 —— 会把健康出口全部误杀、直接掉进兜底，
        # 使这条回退路径永远取不到号。
        _OK_CODES = ("200", "400", "401", "403", "404", "405", "429")
        # 出口协议由 proxyapi_scheme 决定：ProxyApi 的 /gen 只回 ip:port，
        # 不带协议；proto=socks5 的套餐必须补 socks5:// 前缀，否则 curl 和
        # 处理器都会把它当 HTTP 代理去连，直接传输失败。
        scheme = (self.store.get_setting("proxyapi_scheme", "http")
                  or "http").strip().lower()
        if scheme not in ("http", "https", "socks5", "socks5h", "socks4"):
            scheme = "http"
        tried: set[str] = set()
        # rotating 套餐的 /gen 永远回同一个入口（实测 203.0.113.10:9050），
        # 出口 IP 是每次请求时由供应商侧轮换的。这种情况下"地址重复"是正常的，
        # 不能像 sticky 那样见重复就跳过——否则第二圈就再也取不到号。
        rotating = "rotating" in api.lower()
        # 预算 20 次：sticky 套餐下各端口段质量差异极大（2026-10-15 实测
        # 135xx 段 8 个号里 7 个 checkout=403，当天成功的单子全走 12xxx 段）；
        # rotating 下代理地址固定、出口 IP 由供应商侧轮换，同样只能靠重试
        # 去撞能过的出口。用取号开销换成功率。
        for _ in range(20):
            try:
                out = _sp.run(["curl", "-s", "--max-time", "20", api],
                              capture_output=True, text=True, timeout=28)
                found = _re.findall(r"(\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})", out.stdout or "")
                if not found:
                    _time.sleep(0.8)
                    continue
                ep = "%s://%s" % (scheme, found[0])
                if ep in tried and not rotating:
                    # sticky 套餐下地址重复说明拿不到新号，别在原地打转；
                    # rotating 套餐本来就只有同一个入口，地址必然重复，不能跳。
                    _time.sleep(0.8)
                    continue
                tried.add(ep)
                chk = _sp.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                               "--max-time", "20", "-x", ep,
                               "-H", "User-Agent: " + _UA,
                               "-H", "Accept: application/json, text/plain, */*",
                               "-H", "Referer: https://chatgpt.com/",
                               "https://chatgpt.com/backend-api/payments/checkout"],
                              capture_output=True, text=True, timeout=28)
                code = (chk.stdout or "").strip()
                if code in _OK_CODES:
                    return ep
                # 403 = 该出口被 OpenAI 风控；0/超时 = 连不上。两种情况都换下一个。
            except Exception:
                pass
            _time.sleep(0.8)
        # 兜底：预检全灭时仍然交出最后试过的入口，而不是空手返回。
        # 两种模式都需要：空手返回等于任务直接 CONSOLE_NO_PROXY 失败，连
        # "那一刻 IP 恰好恢复"的机会都没有；而 403 是即时响应，代价很低。
        # 2026-10-15 实测 ProxyApi 整池 135xx/136xx 段 checkout 全 403，若不兜底
        # 所有支付任务都会在第一道门就死掉，反而看不出真实失败原因。
        if tried:
            fallback = sorted(tried)[-1]
            try:
                self.store.log_event(
                    "", "支付出口预检未通过（%s），按兜底交出 %s"
                        % ("rotating" if rotating else "sticky", fallback), "warn")
            except Exception:  # noqa: BLE001
                pass
            return fallback
        return ""

    @staticmethod
    def _price_first_domain(payload: dict[str, Any]) -> bool:
        """价格优先（先建单拿真实应付、再开卡回填）只适用于这两个域。"""
        domain = str(payload.get("__domain") or "").strip().lower()
        if domain:
            return domain.startswith("upgrade") or domain == "subscribe"
        # 老任务没有 __domain：按 plan_type 兜底，business 是唯一能区分的取值
        plan = str(payload.get("plan_type") or "").strip().lower()
        return bool(plan) and plan != "business"

    def _build_env(self, payload: dict[str, Any], endpoint) -> dict[str, str]:
        env = dict(os.environ)
        # 账号绑定优先：命中 account_ip 就用注册时的那个 socks5，否则按老逻辑现取
        bound_url, _bound_label = self._bound_proxy_for(payload)
        # PROXY_URL_FORCE：用户手工填的出口优先于注册期绑定
        if payload.get("__proxy_url_force") and str(payload.get("__proxy_url") or "").strip():
            bound_url = ""
            _bound_label = "手工指定出口（覆盖注册绑定）"
        if str(payload.get("__outlet_mode") or "").strip().lower() == "dynamic" and bound_url:
            bound_url = ""
            _bound_label = "outlet_mode=dynamic：忽略注册期绑定"
        # 建单时显式选了静态专线（outlet_mode=static）：它就是本次账单国家对应
        # 的出口，优先级高于动态池。退回动态池会让「账单国 ≠ 出口国」，建单必被
        # 判 ip_risk_blocked；池标签也会错成 proxyapi，导致风控后继续往错国家切。
        # STATIC_BEATS_BINDING：建单时显式选了静态专线（outlet_mode=static）
        # 就必须用它，**优先级高于 account_ip 里注册期的绑定**。
        # 否则注册时绑的 ProxyApi 出口会盖掉静态专线，出现「账单国 CA 走 PH/US 动态
        # 出口」→ 建单 400 Billing country must match request country。
        if payload.get("__outlet_static"):
            _explicit_static = str(payload.get("__proxy_url") or "").strip()
            if _explicit_static:
                bound_url = _explicit_static
                _bound_label = "建单指定静态专线（覆盖注册绑定）"
        # EXPLICIT_PROXY_WINS：建单时手工指定的出口（proxy_id 或 __proxy_url）
        # 优先级最高。原来 _fresh_pay_proxy() 排在 endpoint.url 前面，会把这个
        # 指定出口覆盖掉，表现为「指定了 Bell Canada 粘性住宅，实际却走静态专线」，
        # 而静态专线建 CA 单会被判 country_mismatch。
        _explicit_endpoint = endpoint.url if endpoint is not None else ""
        _pinned = bool(payload.get("__proxy_id")) or bool(str(payload.get("__proxy_url") or "").strip())
        if _pinned and _explicit_endpoint:
            proxy_url = _explicit_endpoint
        else:
            # 优先执行时现取端点；取不到才退回任务创建时分配的（可能已失效）
            proxy_url = bound_url or self._fresh_pay_proxy() or _explicit_endpoint
        # 池标签必须与 _fresh_pay_proxy 实际取号的来源一致：它读的是
        # proxyapi_api_url，出口根本来自 ProxyApi。过去这里写死 "proxyhub"，
        # 于是 processor 把所有 ProxyApi 出口都当成 proxyhub，风控/跨池换出口的判断
        # 全部落空（ProxyApi 也不在 proxy_prefetch 的已知池里，取不到替补）。
        proxyapi_api = str(self.store.get_setting("proxyapi_api_url", "") or "").strip()
        outlet = (self.store.get_setting("outlet_provider", "proxygateway")
                  or "proxygateway").strip().lower()
        if bound_url:
            # 账号绑定的静态 socks5 不属于任何动态池，单独打标签并加入放行名单，
            # 否则处理器会按 "proxyhub"/"proxyapi" 去校验来源，判定出口非法。
            proxy_pool_label = "static"
            allowed_pools = "static," + ("proxyapi,proxyhub,b2proxy" if proxyapi_api else "proxyhub,b2proxy")
        else:
            proxy_pool_label = "proxyapi" if (bool(proxyapi_api) and outlet == "proxyapi"
                                               and bool(proxy_url)) else "proxyhub"
            allowed_pools = "proxyapi,proxyhub,b2proxy" if proxyapi_api else "proxyhub,b2proxy"
        env.update({
            "PAYCORE_HOME": str(config.HOME),
            "PYTHONPATH": config.module_path_string(),
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            # 模块定位（与生产 role env 对齐）
            "DPR_MODULE_DIR": str(config.MODULES_DIR / "shared"),
            "CODEX_CREDIT_MODULE_DIR": str(config.MODULES_DIR / "codex"),
            "UPGRADE_MODULE_DIR": str(config.MODULES_DIR / "upgrade"),
            "BUSINESS_MODULE_DIR": str(config.MODULES_DIR / "business"),
            # 出口：business/upgrade 直接消费 DPR_PREFETCH_PROXY；
            # codex 走 proxy_prefetch.take_ready()，因此需要同时把池状态文件
            # 指到本控制台的路径，并关掉"生产者"身份与健康探测。
            "DPR_PREFETCH_PROXY": proxy_url,
            "DPR_READ_PROXY": proxy_url,
            "DPR_PREFETCH_POOL": proxy_pool_label,
            "PROXY_PREFETCH_PATH": str(config.RUN_DIR / "proxy-prefetch.json"),
            "DPR_PROXY_CONSUMER_ONLY": "1",
            "DPR_PROXY_HEALTHCHECK": "0",
            "DPR_PROXY_ALLOWED_POOLS": allowed_pools,
            "DPR_PROXYAPI_API_URL": proxyapi_api,
            "DPR_PROXY_BRIDGE_URL": "",
            "DPR_FRONT": "",
            "DPR_BILLING_REGION": (endpoint.country or "").lower() if endpoint else "ph",
            # 价格优先：开启后处理器建单拿到真实应付就返回 need_card，不直接 confirm。
            # 默认关闭，关闭时处理器行为与升级前完全一致。
            # DPR_PRICE_FIRST_EFFECTIVE：这个变量会让处理器的税额护栏直接短路
            # （oaics tax_halt 里 DPR_PRICE_FIRST=1 就 return None）。但价格优先只对
            # subscribe/upgrade 生效（_build_payload 的 _pf_ok），business 建单前就
            # 必须带卡，压根拿不到"真实应付"。早先无条件透传，等于把 business 的
            # 税额护栏也一起关了 —— 实测 4 席 JP 授权 12200、实扣 15400 也没拦。
            "DPR_PRICE_FIRST": ("1" if (
                self.store.get_setting("pay_price_first", "0") == "1"
                and self._price_first_domain(payload)) else ""),
            # 注册并发：CloakBrowser 免费版只允许 1 个并发会话，多开会抢同一 profile 卡死
            "GPT_CUSTOM_CHECKOUT": (self.store.get_setting("protocol_custom_checkout", "1") or "1").strip(),
            "REGISTER_WORKERS": (self.store.get_setting("register_workers", "1") or "1").strip(),
            # 有头浏览器需要虚拟显示：Xvfb :99（同机常驻）。纯 headless 在云端
            # 风控下更容易在发码环节被拦，同类开源注册机均推荐 xvfb + 有头。
            "DISPLAY": os.environ.get("DISPLAY") or ":99",
            # 断点与埋点
            "DPR_PROCESSOR_JOURNAL_DIR": str(config.JOURNAL_DIR),
            "DPR_PROCESSOR_LOG_DIR": str(config.TASK_LOG_DIR),
            "DPR_SESSION_HANDOFF_DIR": str(config.HANDOFF_DIR),
            "DPR_TIMING_DIR": str(config.TIMING_DIR),
            "DPR_SESSION_CHECKPOINT_ENABLED": "1",
            # 时间预算
            "PROCESSOR_BUDGET_SECONDS": self.store.get_setting("processor_budget_seconds", "600"),
            "UPGRADE_TIME_BUDGET_SECONDS": self.store.get_setting("upgrade_time_budget_seconds", "480"),
            "UPGRADE_POLL_SECONDS": self.store.get_setting("settle_poll_seconds", "180"),
            "UPGRADE_CAPTCHA_CONFIG": self.store.get_setting(
                "captcha_config_path", str(config.CAPTCHA_DIR / "config.json")),
            # 无 stations 侧的 worker 服务
            "EXCHANGE_API_BASE": "",
            "PROXY_MANAGER_ENABLED": "0",
            "DPR_EXECUTION_SCOPE_ENABLED": "0",
            "WORKER_ROLE": payload.get("__queue", "payment"),
            "WORKER_INSTANCE_ID": f"console-{payload.get('task_id', '')}",
        })
        return env


def _try_result(line: str) -> dict[str, Any] | None:
    """从一行输出里识别 ProcessorResult。"""
    text = (line or "").strip()
    if not text.startswith("{"):
        return None
    try:
        value = json.loads(text)
    except ValueError:
        return None
    if not isinstance(value, dict):
        return None
    if "status" in value and ("task_id" in value or "error_code" in value
                              or "outcome_step" in value or "outcome_detail" in value):
        return value
    return None


def client_for(store: Store) -> ProxyGatewayClient:
    return client_from_settings(store.all_settings())
