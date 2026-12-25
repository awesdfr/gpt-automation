"""注册处理器：把 turp（turb-gpt-free-register）的注册能力接到控制台。

契约与控制台里其它处理器一致：stdin 一行任务 JSON → stdout 一行结果 JSON。
调用的是 turp 的 `main.run_registration()`（纯协议驱动，不需要浏览器），
注册成功后把账号信息回传给控制台，由控制台写入账号库。

三个已知坑（来自对 turp 的代码分析，这里逐个规避）：
1. turp 的 logging 默认写 stdout，会污染结果通道 → 本适配器强制把日志重定向到 stderr；
2. `USE_EMAIL_SERVICE=False` 或邮箱为空时 turp 会 `input()` 阻塞 stdin → 这里预先
   校验邮箱来源，缺素材直接返回结构化失败，不进 turp；
3. turp 用 fcntl 锁 `turb.sqlite3`，所有调用必须指向同一个 DB → 统一 chdir 到项目根。
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path

TURB_ROOT = Path(os.environ.get("TURB_ROOT", "/opt/turb-register"))


def emit(payload: dict) -> None:
    """结果只有这一行允许进 stdout。"""
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def redirect_logging() -> None:
    logging.basicConfig(
        level=os.environ.get("TURB_LOG_LEVEL", "INFO"),
        stream=sys.stderr,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        force=True,
    )


def email_material_state() -> tuple[int, list[str]]:
    """返回 (可用邮箱条数, 缺失的材料文件名)。"""
    missing = []
    total = 0
    sources: list[Path] = []
    api_txt = TURB_ROOT / "用于注册的API邮箱.txt"
    outlook_txt = TURB_ROOT / "用于注册的邮箱.txt"
    for path in (outlook_txt, api_txt):
        if path.is_file():
            sources.append(path)
        else:
            missing.append(path.name)
    for path in sources:
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "----" in line:
                    total += 1
        except OSError:
            continue
    # 池里已有的（上次导入但没用完的）也算
    try:
        import sqlite3
        db = TURB_ROOT / "turb.sqlite3"
        if db.is_file():
            conn = sqlite3.connect(str(db))
            row = conn.execute(
                "SELECT COUNT(*) FROM email_pool WHERE status='available'").fetchone()
            conn.close()
            total += int(row[0] or 0)
    except Exception:  # noqa: BLE001
        pass
    return total, missing


def read_turb_account(account_id: str | int) -> dict:
    """从 turp 的库里把账号 payload 读回来（含 session_token / user / account）。

    为什么不直接用 run_registration 的返回值：返回值里没有 cookie 字段，
    而补丁把 session_token 写进了 payload.extra_json，这里按 account_id 取回最稳。
    """
    try:
        import sqlite3
    except ImportError:
        return {}
    db = TURB_ROOT / "turb.sqlite3"
    if not db.is_file():
        return {}
    try:
        conn = sqlite3.connect(str(db))
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT payload FROM accounts WHERE id=?", (account_id,)).fetchone()
        conn.close()
    except Exception:  # noqa: BLE001
        return {}
    if not row:
        return {}
    try:
        payload = json.loads(row["payload"] or "{}")
    except ValueError:
        return {}
    extra = payload.get("extra_json")
    if isinstance(extra, str):
        try:
            extra = json.loads(extra)
        except ValueError:
            extra = {}
    extra = extra if isinstance(extra, dict) else {}
    return {
        "session_token": str(payload.get("session_token") or extra.get("session_token") or ""),
        "access_token": str(payload.get("access_token") or ""),
        "user": extra.get("user") or {},
        "account": extra.get("account") or {},
        "expires": extra.get("expires") or payload.get("expires_at") or "",
        "plan_type": str(payload.get("plan_type") or ""),
    }


def pick_worker_proxy(fallback: str) -> str:
    """给每个注册线程抽一个独立出口。

    并发注册必须各用各的 IP：多个账号从同一个出口同时注册是风控高危特征。

    优先级：
    1. 控制台静态 socks5 专用池为本任务分配的出口（fallback 形如 socks5h://…）——最高，
       这条通道是人工指定的专属 IP，不能被下面的自动池抢走；
    2. ProxyApi 静态会话池（已实测 PH 住宅出口、且带粘性确认）；
    3. 都没有就退回 fallback（可能是动态住宅池的出口，或空）。
    """
    if fallback and fallback.lower().startswith(("socks5://", "socks5h://", "socks4://")):
        return fallback
    try:
        shared = os.environ.get("DPR_MODULE_DIR") or "/opt/paycore/modules/shared"
        if shared not in sys.path:
            sys.path.insert(0, shared)
        import proxyapi_session_pool  # noqa: PLC0415

        if proxyapi_session_pool.enabled():
            item = proxyapi_session_pool.pick_verified()
            if item.get("url"):
                return str(item["url"])
            # pick_verified 内部会测活，某些地区（如 US 住宅）测活目标不可达时
            # 会被整体丢弃。这里直接构造一条，地区由 PROXYAPI_REGION 决定。
            try:
                import secrets as _secrets
                sess = "".join(_secrets.choice("0123456789") for _ in range(8))
                fallback_url = proxyapi_session_pool.build_proxy(sess)
                if fallback_url:
                    return fallback_url
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001 - 抽不到就退回既定出口
        pass
    return fallback


def run_one(index: int, payload: dict) -> dict:
    """跑一次注册；任何异常都收敛成结构化结果。"""
    import main as turb_main  # noqa: PLC0415 - 必须在 chdir 之后导入
    from config import email as turb_email  # noqa: F401 触发配置加载

    email_source = payload.get("email_source") or ""
    if email_source:
        os.environ["EMAIL_SOURCE"] = str(email_source)
    name = str(payload.get("register_name") or "")
    # 静态池按账号逐个分配：第 index 个账号用第 index 个出口，做到一对一
    proxy_list = payload.get("proxy_list") or []
    fallback = str(payload.get("proxy") or "")
    if isinstance(proxy_list, list) and 0 < index <= len(proxy_list):
        fallback = str(proxy_list[index - 1] or fallback)
    proxy = pick_worker_proxy(fallback)
    started = time.time()
    try:
        result = turb_main.run_registration(email=None, name=name, proxy=proxy or None)
    except Exception as exc:  # noqa: BLE001
        return {"index": index, "success": False,
                "error": f"{type(exc).__name__}: {exc}"[:400],
                "elapsed_s": round(time.time() - started, 1)}
    result = result if isinstance(result, dict) else {"success": False, "error": "empty result"}
    info = read_turb_account(result.get("account_id")) if result.get("account_id") else {}
    return {
        "index": index,
        "success": bool(result.get("success")),
        "email": result.get("email", ""),
        "account_id": result.get("account_id", ""),
        "access_token": result.get("access_token", "") or info.get("access_token", ""),
        "session_token": info.get("session_token", ""),
        "totp_secret": result.get("totp_secret", ""),
        "user": info.get("user") or {},
        "account": info.get("account") or {},
        "expires": info.get("expires") or "",
        "error": (result.get("error") or "")[:400],
        "account_state": str(result.get("account_state") or "unknown"),
        "proxy": proxy,          # 回传给控制台，用于写账号-IP 绑定
        "elapsed_s": round(time.time() - started, 1),
    }


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw or "{}")
    except ValueError as exc:
        emit({"status": "failed", "error_code": "REGISTER_BAD_INPUT",
              "outcome_step": "parse", "outcome_detail": {"error": str(exc)[:200]}})
        return 0

    redirect_logging()
    if not TURB_ROOT.is_dir():
        emit({"status": "failed", "error_code": "REGISTER_PROJECT_MISSING",
              "outcome_step": "bootstrap",
              "outcome_detail": {"root": str(TURB_ROOT)}})
        return 0

    os.chdir(TURB_ROOT)
    sys.path.insert(0, str(TURB_ROOT))
    os.environ.setdefault("USE_EMAIL_SERVICE", "True")
    os.environ.setdefault("REGISTRATION_DRIVER", payload.get("driver") or "cloak")
    os.environ["PYTHONUNBUFFERED"] = "1"

    # 上限从 10 放开到 100：批次内由工作池自动排队跑完，不需要人工分批。
    count = max(1, min(100, int(payload.get("count") or 1)))
    try:
        workers = int(payload.get("workers") or os.environ.get("REGISTER_WORKERS") or 2)
    except (TypeError, ValueError):
        workers = 2
    workers = max(1, min(8, workers))
    available, missing_files = email_material_state()
    if available <= 0:
        emit({
            "status": "failed",
            "error_code": "REGISTER_NO_EMAIL_MATERIAL",
            "outcome_step": "email_acquire",
            "settlement": "NO_CHARGE",
            "failure_reason": "注册邮箱素材为空：请先导入邮箱池文件",
            "outcome_detail": {
                "need": "至少一条邮箱素材",
                "outlook_format": "email----password----clientId----refreshToken",
                "generic_api_format": "email----code_url",
                "expected_files": [f"{TURB_ROOT}/用于注册的邮箱.txt",
                                   f"{TURB_ROOT}/用于注册的API邮箱.txt"],
                "missing_files": missing_files,
                "driver": os.environ.get("REGISTRATION_DRIVER"),
            },
        })
        return 0

    # 自动排队：一次性把 count 个作业交给工作池，池子始终维持 workers 个在跑，
    # 跑完一个立刻补下一个，直到全部完成。并发默认 2（REGISTER_WORKERS 可覆盖）。
    results = []
    if count <= 1 or workers <= 1:
        for index in range(count):
            results.append(run_one(index + 1, payload))
    else:
        from concurrent.futures import ProcessPoolExecutor, as_completed

        # 必须用进程而不是线程：Playwright sync API 在线程间共享会互相踩事件循环，
        # 表现为输入随机截断。子进程各有一套 Playwright，互不干扰。
        #
        # 必须用 spawn 而不是 fork：fork 只复制调用线程，父进程的日志/网络线程
        # 在子进程里是半死状态，继承的浏览器管道 fd 会失效，表现为
        # TargetClosedError（5 并发实测 3/5 命中，单进程从不复现）。
        import multiprocessing as _mp

        print(f"[reg] 并发注册（多进程/spawn）：目标 {count} 个，并发 {workers}", file=sys.stderr)
        with ProcessPoolExecutor(max_workers=workers,
                                 mp_context=_mp.get_context("spawn")) as pool:
            futures = [pool.submit(run_one, index + 1, payload)
                       for index in range(count)]
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    results.append({"success": False,
                                    "error": "%s: %s" % (type(exc).__name__, exc)})

    ok = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    created = [r for r in ok if r.get("account_state") == "created"]
    existing = [r for r in ok if r.get("account_state") == "existing"]
    status = "completed" if ok else "failed"
    code = "OK_REGISTERED" if ok else "REGISTER_FAILED"
    if ok and failed:
        code = "OK_REGISTERED_PARTIAL"
    emit({
        "status": status,
        "error_code": code,
        "outcome_step": "registered" if ok else "register_flow",
        "settlement": "NO_CHARGE",
        "failure_reason": "" if ok else (failed[0].get("error") or "全部失败")[:200],
        "outcome_detail": {
            "requested": count,
            "succeeded": len(ok),
            "failed": len(failed),
            "workers": workers,
            "newly_created": len(created),
            "already_registered": len(existing),
            "already_registered_emails": [r.get("email", "") for r in existing][:20],
            "email_pool_available": available,
            "accounts": [
                {"email": r.get("email", ""), "account_id": r.get("account_id", ""),
                 "access_token": r.get("access_token", ""),
                 "session_token": r.get("session_token", ""),
                 "totp_secret": r.get("totp_secret", ""),
                 "user": r.get("user") or {},
                 "account": r.get("account") or {},
                 "proxy": r.get("proxy", ""),
                 "expires": r.get("expires") or ""}
                for r in ok
            ],
            "errors": [r.get("error", "") for r in failed][:5],
        },
    })
    return 0


if __name__ == "__main__":
    sys.exit(main())
