"""批量支付：选套餐 → 选账号（或数量）→ 自动取 session → 自动提交支付。

和「账号 session」页的批量取 session 是上下游关系：那边负责把凭证补齐，
这边负责把补齐后的账号直接推进支付链路。

关键点：
  - 支付任务读的是**控制台库**的 `session_enc`（见 server._build_payload），
    而最新的 sessionToken 存在 **turb 库**。所以提交前必须先把 turb 库的
    最新凭证同步进控制台库，否则支付会拿着旧 session（或只有 AT 的残缺
    session）去跑，必然失败。
  - 缺 ST 的账号先尝试补取；补不到说明号已废，直接跳过而不是硬提交，
    避免白占队列和卡台额度。
  - 支付并发默认 2（`_worker` 现在是真的并发：旧版收下 concurrency 参数
    但函数体是串行 while 循环，参数只写进 _JOB 供 UI 显示、实际并发恒为 1）。
    收单方与卡台对并发敏感，所以上限仍压在 6。
  - 每个账号**提交前**先用它自己的 AT 打一次 accounts/check 实时确认没有生效
    订阅（`_precheck_plan`）。旧版只有 auto_open_card 分支里才有开卡前预检，
    批量支付靠「撞 409 再换号」，那时卡可能已经开出来了 —— 每张卡 10 USD
    手续费、销卡不退。
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

from fastapi import APIRouter, Body, Cookie, HTTPException

router = APIRouter(prefix="/api/batch-pay", tags=["batch-pay"])


def _require(paycore_session):
    """延迟导入 require_session。

    server 模块末尾会 include 本模块的 router；若在模块顶层直接
    `from app.server import require_session`，当本模块被提前导入时
    server 尚未初始化完成，会形成循环导入并导致路由挂载失败。
    """
    try:
        from app.server import require_session  # noqa: PLC0415
        require_session(paycore_session)
    except ImportError:
        pass

TURB_DB = Path(os.environ.get("TURB_ROOT", "/opt/turb-register")) / "turb.sqlite3"

_LOCK = threading.Lock()
_JOB_LOCK = threading.Lock()
_JOB: dict = {
    "running": False, "total": 0, "done": 0, "ok": 0, "failed": 0, "skipped": 0,
    "current": "", "started_at": 0.0, "results": [], "stop": False,
    "concurrency": 1, "domain": "", "params": {},
}


# ---------------------------------------------------------------- 工具

def _turb_conn() -> sqlite3.Connection:
    if not TURB_DB.is_file():
        raise HTTPException(status_code=503, detail="账号库不存在")
    c = sqlite3.connect(str(TURB_DB), timeout=20)
    c.row_factory = sqlite3.Row
    return c


def _decode(raw) -> dict:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            raw = {}
    return raw if isinstance(raw, dict) else {}


def _turb_payload(aid: int) -> dict | None:
    c = _turb_conn()
    try:
        r = c.execute("select email, payload from accounts where id=?", (aid,)).fetchone()
        return {"email": r["email"], "payload": _decode(r["payload"])} if r else None
    finally:
        c.close()


def build_session_json(aid: int) -> tuple[str, dict]:
    """从 turb 库拼出完整 session JSON。返回 (json串, 账号元信息)。"""
    got = _turb_payload(aid)
    if not got:
        return "", {}
    p = got["payload"]
    ej = _decode(p.get("extra_json")) if isinstance(p.get("extra_json"), str) else (p.get("extra_json") or {})
    at = str(p.get("access_token") or "")
    st = str(ej.get("session_token") or p.get("session_token") or "")
    if not at:
        return "", {}
    session = {
        "accessToken": at,
        "sessionToken": st,
        "user": ej.get("user") or {},
        "account": ej.get("account") or {},
        "expires": ej.get("expires") or p.get("expires_at"),
    }
    meta = {
        "email": got["email"],
        "has_at": bool(at),
        "has_st": bool(st),
        "st_len": len(st),
    }
    return json.dumps(session, ensure_ascii=False), meta


def ensure_console_account(email: str, session_json: str) -> int | None:
    """确保控制台库里有这个账号，返回**控制台库的 id**。

    为什么必须这么做：turb 库（注册机）和控制台库是两个独立自增的库，
    实测 turb#70 对应控制台里的另一个账号、也有 37 个号压根没同步过来。
    支付任务是在控制台库按 id 查 session 的，直接拿 turb 的 id 提交会
    报 "账号不存在" 或错配到别的号上。

    所以这里统一按 email 关联：存在就更新 session，不存在就补建一条。
    """
    if not email:
        return None
    try:
        from app.server import cipher, store  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return None
    sealed = cipher.seal(session_json)
    try:
        for row in store.list_accounts():
            if str(row.get("email") or "").strip().lower() == email.strip().lower():
                # 已有记录：刷新 session（并清掉可能的死号标记备注）
                store.update_account(int(row["id"]), session_enc=sealed)
                return int(row["id"])
        # 没有：补建。付款链只需要 session，其余字段留空即可。
        new_id = store.add_account(
            name=email,
            email=email,
            plan_type="",
            session_enc=sealed,
            note="批量支付自动同步（控制台库原本缺该账号）",
        )
        return int(new_id) if new_id else None
    except Exception:  # noqa: BLE001
        return None


def sync_to_console(aid: int, session_json: str, email: str = "") -> int | None:
    """把最新 session 写进控制台库，返回控制台库的账号 id（失败返回 None）。

    cipher / store 是 server 模块里的单例实例（不是独立模块），
    复用它们可以避免重复初始化加解密上下文和数据库连接池。
    """
    if not email:
        got = _turb_payload(aid)
        email = (got or {}).get("email", "")
    return ensure_console_account(email, session_json)


def refresh_one(aid: int) -> dict:
    """给单个账号补 session（走 turb 的重新登录链路）。"""
    got = _turb_payload(aid)
    if not got:
        return {"ok": False, "status": "missing", "error": "账号不存在"}
    email = got["email"]

    root = str(TURB_DB.parent)
    cwd = os.getcwd()
    if root not in sys.path:
        sys.path.insert(0, root)
    os.chdir(root)
    try:
        for bad in ("config", "core"):
            mod = sys.modules.get(bad)
            if mod is not None and not getattr(mod, "__file__", None):
                for k in [k for k in sys.modules if k == bad or k.startswith(bad + ".")]:
                    sys.modules.pop(k, None)
        try:
            from config.proxy import pick_proxy  # noqa: PLC0415
            proxy = pick_proxy()
        except Exception:  # noqa: BLE001
            proxy = None
        from core.account_liveness import check_account_liveness  # noqa: PLC0415
        res = check_account_liveness(email, proxy=proxy, email_source="outlook", clear_log=True)
        status = str(res.get("status") or "")
        sess = res.get("session") if isinstance(res.get("session"), dict) else {}
        st = str(sess.get("session_token") or sess.get("sessionToken") or "")
        if st:
            # 同步写回 turb 库，保持两库一致
            c = sqlite3.connect(str(TURB_DB), timeout=20)
            try:
                r = c.execute("select payload from accounts where id=?", (aid,)).fetchone()
                if r:
                    p = _decode(r[0])
                    ej = _decode(p.get("extra_json")) if isinstance(p.get("extra_json"), str) else (p.get("extra_json") or {})
                    ej["session_token"] = st
                    p["extra_json"] = json.dumps(ej, ensure_ascii=False)
                    c.execute("update accounts set payload=?, updated_at=? where id=?",
                              (json.dumps(p, ensure_ascii=False),
                               time.strftime("%Y-%m-%dT%H:%M:%S"), aid))
                    c.commit()
            finally:
                c.close()
        return {"ok": bool(st) or status == "live", "status": status,
                "st_len": len(st), "error": str(res.get("error") or "")[:150]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": "exception",
                "error": "%s: %s" % (type(exc).__name__, str(exc)[:150])}
    finally:
        os.chdir(cwd)


def submit_pay_task(domain: str, params: dict) -> dict:
    """下发一个支付任务（走和手动提交完全一样的接口）。

    409 + "已有订阅" 会被单独标成 already_subscribed，让批量流程能据此换号，
    而不是当成普通失败把这一单丢掉。
    """
    import urllib.error
    import urllib.request

    body = json.dumps({"domain": domain, "params": params, "auto_start": True}).encode()
    req = urllib.request.Request(
        "http://127.0.0.1:8788/api/tasks", data=body,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            out = json.loads(resp.read().decode())
        return {"ok": True, "task_id": out.get("task_id"),
                "card": (out.get("card") or {}).get("card_masked", ""),
                "card_calc": (out.get("card_calc") or {}).get("amount", "")}
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        raw = ""
        try:
            raw = exc.read().decode()[:400]
        except Exception:  # noqa: BLE001
            raw = ""
        out = {"ok": False, "http_status": code,
               "error": "HTTPError: HTTP Error %d: %s" % (code, raw[:200])}
        if code == 409 and "已有" in raw and "订阅" in raw:
            out["already_subscribed"] = True
        return out
    except Exception as exc:  # noqa: BLE001
        detail = ""
        if hasattr(exc, "read"):
            try:
                detail = exc.read().decode()[:200]
            except Exception:
                pass
        return {"ok": False, "error": "%s: %s %s" % (type(exc).__name__, str(exc)[:120], detail)}


SUBSCRIBED_PLANS = ("plus", "pro", "pro_5", "pro5", "business", "team", "enterprise")


def pick_usable_accounts(count: int, need_st: bool = True,
                         exclude: set[int] | None = None) -> list[int]:
    """挑出可用于支付的账号：优先有 ST 的，按注册时间倒序（新的先上）。

    已知已订阅的号直接跳过——充了也会被建单接口拒掉，白白开一张卡。
    库里的 plan_type 可能滞后（注册时跳过套餐查询），所以这只是第一道过滤，
    真正的把关在 server._precheck_subscription（提交时实时探测）。
    """
    skip = set(exclude or ())
    c = _turb_conn()
    try:
        ids = []
        for r in c.execute("select id, payload from accounts order by id desc"):
            aid = int(r["id"])
            if aid in skip:
                continue
            p = _decode(r["payload"])
            ej = _decode(p.get("extra_json")) if isinstance(p.get("extra_json"), str) else (p.get("extra_json") or {})
            at = str(p.get("access_token") or "")
            st = str(ej.get("session_token") or "")
            if not at:
                continue
            if need_st and not st:
                continue          # 只要带 ST 的（可直接支付）
            if str(p.get("pool_state") or "") == "dead":
                continue          # 明确标记过已废的跳过
            if str(p.get("plan_state") or "") in (
                    "deactivated", "token_invalid", "risk_flagged"):
                continue          # 已停用/凭证失效/被风控，支付必然失败
            if str(p.get("plan_type") or "").strip().lower() in SUBSCRIBED_PLANS:
                continue          # 已有订阅，充了也是白充（还会白开一张卡）
            ids.append(aid)
            if len(ids) >= count:
                break
        return ids
    finally:
        c.close()


# ---------------------------------------------------------------- worker

def _mark_subscribed(aid: int, plan: str = "") -> None:
    """把「已有订阅」的探测结论回写 turb 库。

    库内 plan_type 是注册时的快照（注册流程跳过套餐查询），常常滞后成 free，
    导致 pick_usable_accounts 每次都把这个号捞出来、再靠提交时探测拦一次。
    回写之后下次选号就能直接跳过，省掉一整轮 sync + 探测。
    """
    name = str(plan or "").strip().lower()
    if name not in SUBSCRIBED_PLANS:
        name = "plus"     # 拿不到具体套餐名时给一个保守值，只要非 free 即可被过滤
    c = _turb_conn()
    try:
        r = c.execute("select payload from accounts where id=?", (aid,)).fetchone()
        if not r:
            return
        p = _decode(r["payload"])
        p["plan_type"] = name
        p["plan_state"] = "ok"
        p["plan_checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        p["plan_detail"] = {"source": "batch_pay_precheck", "verdict": "already_subscribed"}
        c.execute("update accounts set payload=? where id=?",
                  (json.dumps(p, ensure_ascii=False), aid))
        c.commit()
    finally:
        c.close()


def _card_balance_usd() -> float | None:
    """卡台账户余额（USD）。查不到返回 None —— 绝不因为查询本身阻断流程。"""
    try:
        from app import cardplatform  # noqa: PLC0415
        from app.server import store as _store  # noqa: PLC0415 - 延迟导入避免循环

        client = cardplatform.client_from_settings(_store.all_settings())
        data = cardplatform._maybe_json(client.account_balance().get("data"))
        if not isinstance(data, dict):
            return None
        for item in (data.get("abroadList") or []):
            if isinstance(item, dict) and str(item.get("currency") or "").upper() == "USD":
                return float(item.get("balance") or 0)
        for key in ("balance", "availableBalance"):
            if key in data:
                return float(data[key] or 0)
    except Exception:  # noqa: BLE001
        return None
    return None


def _precheck_plan(aid: int) -> str:
    """实时确认账号在 ChatGPT 侧是否已有生效订阅；探不到一律返回 ""（放行）。

    复用 plan_check_api 的 fast 检测（账号自己的 AT 打 `/backend-api/accounts/check`，
    2~5 秒）。刻意的"异常即放行"策略与 server._precheck_subscription 一致：
    探测本身的问题绝不能挡住正常支付，只是失去一次提前拦截的机会。

    为什么必须放在提交之前：建单被拒时卡已经开出来了，每张卡付了
    `open_card_extra_usd`（默认 10 USD）手续费，销卡只退面值、手续费不退。
    """
    try:
        from app import plan_check_api as pc  # noqa: PLC0415

        recs = pc._load_accounts([int(aid)], "")
        if not recs:
            return ""
        res = pc._check_one(recs[0], deep=False, timeout=20.0)
        if str(res.get("state") or "") != "ok":
            return ""
        detail = res.get("detail") or {}
        if detail.get("has_active_subscription"):
            plan = str(res.get("plan_type") or detail.get("plan_type") or "").strip().lower()
            return plan or "已订阅"
    except Exception:  # noqa: BLE001
        return ""
    return ""


def _worker(account_ids: list[int], domain: str, params: dict,
            refresh_missing: bool, concurrency: int,
            allow_replacement: bool = True) -> None:
    """批量支付主循环：真并发 + 提交前查订阅 + 受目标数量约束的补号。

    ``allow_replacement``：只有「按数量自动选号」才允许补号 —— 手动勾选时
    用户已经明确选了哪几个账号，自动加号不是他的预期。
    """
    import queue as _queue  # noqa: PLC0415

    try:
        with _JOB_LOCK:
            _JOB.update({"running": True, "total": len(account_ids), "done": 0, "ok": 0,
                         "failed": 0, "skipped": 0, "current": "", "results": [],
                         "stop": False, "concurrency": concurrency,
                         "domain": domain, "params": params})

        work: "_queue.Queue[int]" = _queue.Queue()
        for _aid in account_ids:
            work.put(int(_aid))

        # 目标成功数 = 用户要求的数量（初始队列长度）。
        # 「已成功 + 正在跑」达到它就绝不再补号 —— 否则会超额下单：
        # 实测设了 1 个、却创建了 3 个任务、真实扣了 3 笔。
        target = max(1, len(account_ids))
        # ok 与 inflight 放同一把锁：并发下只看 _JOB["ok"] 会有窗口，
        # 两个线程各自补一个，最终还是超额。
        state = {"inflight": 0, "replaced": 0, "ok": 0}
        state_lock = threading.Lock()
        tried: set[int] = set()
        # 补号次数的硬上限只作为防死循环的兜底；真正的约束是 target。
        max_replace = max(3, len(account_ids) * 3)

        def _note(detail: str, aid: int = 0, status: str = "note") -> None:
            with _JOB_LOCK:
                _JOB["results"].append({"id": aid, "status": status, "detail": detail})

        def _enqueue_replacement(reason: str) -> None:
            """线程安全地补一个没试过的账号进工作队列。

            两道闸门：① 已成功 + 正在跑的占位数达到 target —— 名额已满；
            ② 补号次数到达硬上限（防死循环）。任一击中都停。
            """
            if not allow_replacement:
                return
            with state_lock:
                # 调用者自己这个名额已经确定不成功（已订阅 / 无 session /
                # 提交被拒），不该占成功名额；但它仍在 inflight 计数里，
                # 必须先扣掉自己，否则 target=1 时会把"自己"算成占位、
                # 判定名额已满而拒绝补号 —— 实测就是这里漏掉补号、
                # 提交数为 0。
                others = max(0, state["inflight"] - 1)
                committed = state["ok"] + others
                if committed >= target:
                    over = True
                    exclude_now = set(tried)
                elif state["replaced"] >= max_replace:
                    over = True
                    exclude_now = set(tried)
                else:
                    over = False
                    exclude_now = set(tried)
            if over:
                # 注意锁顺序：全项目的顺序是 _JOB_LOCK -> state_lock，
                # 而 _note() 内部会拿 _JOB_LOCK，所以必须先放掉 state_lock
                # 再记日志，否则与 _handle 的加锁顺序相反、可能死锁。
                with state_lock:
                    full = state["ok"] + state["inflight"] >= target
                if full:
                    _note("已凑够目标 %d 个成功名额，停止替补" % target)
                else:
                    _note("换号已达上限（%d 次），停止替补" % max_replace)
                return
            try:
                spare = pick_usable_accounts(1, exclude=exclude_now)
            except Exception:  # noqa: BLE001
                spare = []
            if spare:
                nxt = int(spare[0])
                work.put(nxt)
                with state_lock:
                    state["replaced"] += 1
                with _JOB_LOCK:
                    _JOB["total"] += 1
                _note("替补账号入队（%s）" % reason, aid=nxt, status="queued")
            else:
                _note("池中没有可替换的账号了（%s）" % reason)

        def _handle(aid: int) -> None:
            with state_lock:
                if aid in tried:
                    return
                tried.add(aid)

            got = _turb_payload(aid)
            email = (got or {}).get("email", "")
            with _JOB_LOCK:
                _JOB["current"] = email
            t0 = time.time()

            def _skip(detail: str, reason: str, replace: bool = True,
                      status: str = "skipped") -> None:
                with _JOB_LOCK:
                    _JOB["results"].append({
                        "id": aid, "email": email, "status": status,
                        "detail": detail, "elapsed": round(time.time() - t0, 1)})
                    _JOB["skipped"] += 1
                    _JOB["done"] += 1
                if replace:
                    _enqueue_replacement(reason)

            # 1) 确保 session 完整
            session_json, meta = build_session_json(aid)
            if not meta.get("has_st") and refresh_missing:
                rf = refresh_one(aid)
                session_json, meta = build_session_json(aid)
                if not rf.get("ok") or not meta.get("has_st"):
                    _skip("session 不全（%s），已跳过"
                          % (rf.get("status") or "unknown"), "session 不全")
                    return

            if not session_json:
                _skip("无 accessToken", "无 accessToken")
                return

            # 1.5) 提交前实时查订阅：命中就地换号，省掉同步与开卡
            plan = _precheck_plan(aid)
            if plan:
                try:
                    _mark_subscribed(aid, plan)
                except Exception:  # noqa: BLE001
                    pass
                with _JOB_LOCK:
                    _JOB["results"].append({
                        "id": aid, "email": email, "status": "replaced",
                        "detail": "已有 %s 订阅（提交前探测），未开卡、未下单" % plan,
                        "elapsed": round(time.time() - t0, 1)})
                    _JOB["skipped"] += 1
                    _JOB["done"] += 1
                _enqueue_replacement("上一个账号已有订阅")
                return

            # 2) 同步进控制台库，并拿到**控制台库的 id**（两库 id 不对应）
            console_id = sync_to_console(aid, session_json, meta.get("email", ""))
            if not console_id:
                with _JOB_LOCK:
                    _JOB["results"].append({
                        "id": aid, "email": email, "status": "failed",
                        "detail": "无法在控制台库建立账号记录",
                        "elapsed": round(time.time() - t0, 1)})
                    _JOB["failed"] += 1
                    _JOB["done"] += 1
                _enqueue_replacement("控制台库写入失败")
                return

            # 3) 提交支付（必须用控制台库的 id）
            pay_params = dict(params or {})
            pay_params["account_id"] = console_id
            res = submit_pay_task(domain, pay_params)

            need_replace = False
            need_mark = False
            with _JOB_LOCK:
                if res.get("ok"):
                    _JOB["ok"] += 1
                    with state_lock:
                        state["ok"] += 1
                    _JOB["results"].append({
                        "id": aid, "email": email, "status": "submitted",
                        "task_id": res.get("task_id"), "card": res.get("card", ""),
                        "detail": "控制台账号 #%s" % console_id,
                        "elapsed": round(time.time() - t0, 1)})
                elif res.get("already_subscribed"):
                    # 兜底：探测没拦住时仍然不占名额，换号继续
                    _JOB["skipped"] += 1
                    _JOB["results"].append({
                        "id": aid, "email": email, "status": "replaced",
                        "detail": "已有订阅，已换号（未开卡）",
                        "elapsed": round(time.time() - t0, 1)})
                    need_replace = True
                    need_mark = True
                else:
                    _JOB["failed"] += 1
                    err = str(res.get("error") or "")
                    _JOB["results"].append({
                        "id": aid, "email": email, "status": "failed",
                        "detail": err[:160],
                        "elapsed": round(time.time() - t0, 1)})
                    # 卡台额度不足是**整批性**故障：再换账号也开不出卡，
                    # 继续跑只会把剩下的账号逐个白跑（每个几秒，还会消耗
                    # 它们的 session）。命中即停批，并说明怎么办。
                    if "额度不足" in err or "100004" in err:
                        _JOB["stop"] = True
                        _JOB["results"].append({
                            "id": 0, "status": "note",
                            "detail": "卡台余额不足以开新卡，已停止本批 —— "
                                      "请先充值，或让批次只使用可复用的卡"
                                      "（把「未选卡时自动开卡」取消勾选）"})
                _JOB["done"] += 1
            if need_mark:
                try:
                    import re as _re
                    m = _re.search(r"已有\s*([A-Za-z0-9_]+)\s*订阅", str(res.get("error") or ""))
                    _mark_subscribed(aid, m.group(1) if m else "")
                except Exception:  # noqa: BLE001
                    pass
            if need_replace:
                _enqueue_replacement("上一个账号已有订阅")

        def _loop() -> None:
            while True:
                with _JOB_LOCK:
                    if _JOB.get("stop"):
                        return
                try:
                    aid = work.get(timeout=0.6)
                except _queue.Empty:
                    # 队列空且没有在跑的作业 => 全部收工（替补会重新放入队列）
                    with state_lock:
                        if state["inflight"] <= 0:
                            return
                    continue
                with state_lock:
                    state["inflight"] += 1
                try:
                    _handle(aid)
                except Exception as exc:  # noqa: BLE001
                    with _JOB_LOCK:
                        _JOB["failed"] += 1
                        _JOB["done"] += 1
                        _JOB["results"].append({
                            "id": aid, "status": "failed",
                            "detail": "%s: %s" % (type(exc).__name__, exc)})
                finally:
                    with state_lock:
                        state["inflight"] -= 1
                    work.task_done()

        threads = [threading.Thread(target=_loop, name="batch-pay-%d" % i, daemon=True)
                   for i in range(max(1, int(concurrency)))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        with _JOB_LOCK:
            _JOB["running"] = False
            _JOB["current"] = ""


# ---------------------------------------------------------------- API

@router.get("/preview")
def api_preview(
    domain: str = "subscribe",
    count: int = 5,
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """预览：当前有多少账号能直接用于支付。"""
    _require(paycore_session)
    with_st = pick_usable_accounts(count, need_st=True)
    without_st = pick_usable_accounts(count, need_st=False)
    return {"ok": True, "domain": domain,
            "ready": len(with_st), "ready_ids": with_st,
            "total_without_st_filter": len(without_st)}


@router.post("")
def api_batch_pay(
    payload: dict = Body(...),
    paycore_session: str | None = Cookie(default=None),
) -> dict:
    """批量支付。

    body:
      domain        业务域（subscribe / business / codex_credit / upgrade_*）
      params        该域的套餐参数，如 {"subscribe_plan":"plus","billing_country":"ph"}
      account_ids   指定账号（模式 A）
      count         自动挑 N 个可用账号（模式 B，与 account_ids 二选一）
      refresh_missing  缺 ST 时先补取，默认 true
      concurrency   支付并发，默认 1
      auto_open_card   传 true 时在 params 里补上自动开卡
    """
    _require(paycore_session)

    domain = str(payload.get("domain") or "").strip()
    if not domain:
        raise HTTPException(status_code=400, detail="缺少业务域 domain")
    params = payload.get("params") or {}
    if not isinstance(params, dict):
        raise HTTPException(status_code=400, detail="params 必须是对象")

    ids = payload.get("account_ids") or []
    if isinstance(ids, str):
        ids = [int(x) for x in ids.replace(" ", "").split(",") if x.strip().isdigit()]
    ids = [int(x) for x in ids]

    if not ids:
        count = max(1, min(int(payload.get("count") or 1), 100))
        ids = pick_usable_accounts(count, need_st=True)
        if not ids:
            ids = pick_usable_accounts(count, need_st=False)
        if not ids:
            raise HTTPException(status_code=400, detail="没有可用账号")

    if payload.get("auto_open_card") and "auto_open_card" not in params:
        params["auto_open_card"] = True

    refresh_missing = bool(payload.get("refresh_missing", True))
    # 默认并发 2（旧默认 1，且旧 worker 是串行的，见 _worker 文档串）
    conc = max(1, min(int(payload.get("concurrency") or 2), 6))

    with _LOCK:
        if _JOB.get("running"):
            raise HTTPException(status_code=409, detail="已有批量支付在运行中")
        _JOB.update({"running": True, "started_at": time.time()})

    # 余额预检：不够开新卡时提前说清楚，而不是跑到中途才炸。
    warning = ""
    if params.get("auto_open_card"):
        try:
            from app.server import store as _store  # noqa: PLC0415
            need = float(_store.get_setting("open_card_extra_usd", "10") or 10)
        except Exception:  # noqa: BLE001
            need = 10.0
        bal = _card_balance_usd()
        if bal is not None and bal < need:
            warning = ("卡台余额 %.2f USD 不足以开新卡（每张约 %.2f USD）："
                       "本批只能靠复用未刷过的旧卡，若没有可用卡会直接失败。"
                       % (bal, need))

    # 有 account_ids 说明是「手动勾选」模式：只跑勾选的账号，不自动补号。
    # 按数量自动选号才允许补号（失败/跳过的名额用新账号顶上，凑够目标数）。
    allow_replacement = not bool(payload.get("account_ids"))
    t = threading.Thread(target=_worker,
                         args=(ids, domain, params, refresh_missing, conc,
                               allow_replacement),
                         name="batch-pay", daemon=True)
    t.start()
    return {"ok": True, "started": True, "total": len(ids),
            "account_ids": ids, "domain": domain,
            "refresh_missing": refresh_missing, "concurrency": conc,
            "allow_replacement": allow_replacement,
            "target_success": len(ids) if allow_replacement else 0,
            "warning": warning}


@router.get("/status")
def api_status(paycore_session: str | None = Cookie(default=None)) -> dict:
    _require(paycore_session)
    with _JOB_LOCK:
        job = {k: v for k, v in _JOB.items() if k != "stop"}
    return {"ok": True, "job": job}


@router.post("/stop")
def api_stop(paycore_session: str | None = Cookie(default=None)) -> dict:
    _require(paycore_session)
    with _JOB_LOCK:
        if not _JOB.get("running"):
            return {"ok": True, "stopped": False, "detail": "当前没有运行中的批量支付"}
        _JOB["stop"] = True
    return {"ok": True, "stopped": True}
