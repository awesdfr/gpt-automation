"""对外 OpenAPI v1 —— 供第三方系统对接。

设计要点
--------
* 前缀 `/v1`，与控制台内部 API（用 cookie 会话）完全隔离。
* 认证走 `X-API-Key` 头，key 存在 settings 的 `api_v1_keys`（逗号分隔，
  支持多把轮换）。不依赖浏览器会话，服务端之间可直接调用。
* 只暴露对接方真正需要的动作：查价格、查余额、查账号/出口、下单、查单、取消。
  账号密码、卡号、卡台密钥一律不出现在任何响应里。
* 与内部 API 共享同一套业务实现（domains.authorize_preview / server._build_payload），
  避免两套逻辑漂移。

调用示例
--------
  curl -H 'X-API-Key: <key>' https://host/v1/price?plan=pro20&country=jp
  curl -H 'X-API-Key: <key>' -X POST https://host/v1/orders \
       -H 'Content-Type: application/json' \
       -d '{"domain":"subscribe","params":{"subscribe_plan":"pro20",
            "billing_country":"jp","account_id":135,"proxy_id":29}}'
"""
from __future__ import annotations

import json
import secrets
import time
from typing import Any

from fastapi import APIRouter, Body, Header, HTTPException, Query
from pydantic import BaseModel, Field

from . import domains

router = APIRouter(prefix="/v1", tags=["OpenAPI v1"])


# --------------------------------------------------------------------------
# 认证
# --------------------------------------------------------------------------
def _keys() -> list[str]:
    """读取允许的 API Key 列表。"""
    from .server import store  # noqa: PLC0415 延迟导入避免循环依赖

    raw = store.get_setting("api_v1_keys", "") or ""
    return [k.strip() for k in raw.split(",") if k.strip()]


def ensure_key(x_api_key: str = Header(default="", alias="X-API-Key")) -> str:
    allowed = _keys()
    if not allowed:
        raise HTTPException(status_code=503,
                            detail="服务端未配置 api_v1_keys，请联系管理员生成密钥")
    got = (x_api_key or "").strip()
    if not got:
        raise HTTPException(status_code=401, detail="缺少 X-API-Key 请求头")
    # 定长比较，避免时序侧信道
    for k in allowed:
        if len(k) == len(got) and secrets.compare_digest(k, got):
            return k
    raise HTTPException(status_code=401, detail="X-API-Key 无效")


def _mask(value: Any, keep: int = 4) -> str:
    s = str(value or "")
    if len(s) <= keep:
        return "***"
    return "*" * (len(s) - keep) + s[-keep:]


# --------------------------------------------------------------------------
# 健康检查
# --------------------------------------------------------------------------
@router.get("/ping", summary="健康检查")
def ping(x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    return {"ok": True, "service": "paycore-openapi", "version": "1.0",
            "ts": int(time.time())}


# --------------------------------------------------------------------------
# 套餐目录
# --------------------------------------------------------------------------
@router.get("/plans", summary="列出所有业务域与可用参数")
def list_plans(x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    catalog = domains.domain_catalog()
    out = []
    for item in catalog:
        out.append({
            "domain": item.get("key") or item.get("name"),
            "title": item.get("title"),
            "queue": item.get("queue"),
            "description": item.get("description"),
            "fields": item.get("fields") or [],
        })
    return {"ok": True, "count": len(out), "domains": out}


# --------------------------------------------------------------------------
# 价格查询
# --------------------------------------------------------------------------
@router.get("/price", summary="查询指定套餐/地区的应付金额")
def price(domain: str = Query(..., description="业务域，如 subscribe / business / upgrade_pro20"),
          plan: str = Query("", description="套餐，如 pro20 / pro5 / plus / go"),
          country: str = Query("ph", description="账单国家，如 ph / eg / cl / jp / ca"),
          standard: int = Query(0, description="business 标准席位数"),
          premium: int = Query(0, description="business 高级席位数"),
          quantity: int = Query(0, description="codex 额度数量"),
          x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    # 参数名必须与 domains 里的 guard/build 严格一致：
    #   business → business_standard_seats / business_premium_seats
    #   codex    → credit_quantity
    params: dict[str, Any] = {"billing_country": country.lower()}
    if domain == "subscribe":
        params["subscribe_plan"] = (plan or "plus").lower()
    elif domain == "business":
        params["business_standard_seats"] = standard or 2
        params["business_premium_seats"] = premium or 0
    elif domain.startswith("codex"):
        params["credit_quantity"] = quantity or 250
    q = domains.authorize_preview(domain, params)
    if not q.get("ok"):
        return {"ok": False, "error": q.get("error") or "算价失败"}

    minor = int(q.get("minor") or 0)
    currency = str(q.get("currency") or "")
    # 最小货币单位 → 展示金额。JPY/KRW 等零小数币种 minor 即整数。
    decimals = 0 if currency in ("JPY", "KRW", "CLP", "VND", "IDR") else 2
    amount = minor if decimals == 0 else round(minor / 100, 2)
    return {
        "ok": True,
        "domain": domain,
        "plan": params.get("subscribe_plan", ""),
        "country": country.lower(),
        "currency": currency,
        "amount": amount,
        "amount_minor": minor,
        "pending": bool(q.get("pending")),
        "note": "pending=true 表示该地区走价格优先，真实金额由建单时上游返回"
                if q.get("pending") else "",
    }


# --------------------------------------------------------------------------
# 官方定价探针：直读 ChatGPT 官方价格表（不建单、不登录、不扣费）
# 国家是 URL 路径段，所以一条能过 Cloudflare 的出口即可读所有市场。
# --------------------------------------------------------------------------


@router.get("/price/official", summary="直读 ChatGPT 官方价格表（支持多国）")
def price_official(country: str = Query("jp", description="国家，逗号分隔：jp,ca,ph"),
                   plan: str = Query("", description="过滤套餐：pro / plus / go / business / promax / prolite"),
                   cycle: str = Query("", description="过滤周期：month / year"),
                   refresh: int = Query(0, description="1=跳过缓存强制重新探测"),
                   x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    from . import official_pricing  # noqa: PLC0415

    wanted = [c.strip() for c in str(country or "").split(",") if c.strip()]
    if not wanted:
        return {"ok": False, "error": "缺少 country 参数"}

    try:
        data = official_pricing.get_many(wanted, refresh=bool(refresh))
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "探价失败: %s" % exc}

    results: dict[str, Any] = {}
    for cc, payload in data.items():
        rows = payload.get("rows") or []
        matched = official_pricing.pick(rows, plan, cycle) if (plan or cycle) else rows
        results[cc.lower()] = {
            "ok": bool(payload.get("ok")),
            "country_code": payload.get("country_code"),
            "currency": payload.get("currency"),
            "cached": payload.get("cached"),
            "age_sec": payload.get("age_sec"),
            "exit": payload.get("exit"),
            "error": payload.get("error"),
            "rows": matched,
        }
    return {
        "ok": all(v["ok"] for v in results.values()),
        "plan": (plan or "").lower(),
        "cycle": (cycle or "").lower(),
        "cache_ttl_sec": official_pricing.CACHE_TTL,
        "countries": results,
    }


# --------------------------------------------------------------------------
# OpenAI 平台 API credits 充值（一条龙：登录 → 开卡 → 绑卡 → 充值 → 解绑 → 销卡 → 建 key）
# --------------------------------------------------------------------------


class OpenAICreditReq(BaseModel):
    email: str = Field(..., description="OpenAI 平台账号邮箱")
    password: str = Field(..., description="账号密码")
    totp_secret: str = Field(..., description="2FA TOTP secret（base32）")
    amount_usd: float = Field(5.0, description="充值金额（美元），默认 5")
    proxy: str = Field("", description="出口代理；留空用调度器默认")
    card_type: str = Field("", description="卡种，留空用 card_type")
    mcc_group: str = Field("", description="风控产品组，留空用 openai_credit_mcc_group / ecom")
    key_name: str = Field("paycore-auto", description="新建 API key 的名字")


@router.post("/openai/credit", summary="给 OpenAI 平台账号充 API credits 并建 key")
def openai_credit(payload: OpenAICreditReq,
                  x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    """同步执行，耗时约 40–90 秒（含一次浏览器过 Cloudflare）。

    成功后返回 api_key（sk-...，只出现这一次）、卡信息、发票号与逐步日志。
    失败也会把已开的卡销掉，不会留下悬空额度。
    """
    ensure_key(x_api_key)
    import asyncio  # noqa: PLC0415
    import json as _json  # noqa: PLC0415
    import os  # noqa: PLC0415
    import subprocess  # noqa: PLC0415
    import sys as _sys  # noqa: PLC0415
    from pathlib import Path as _Path  # noqa: PLC0415

    script = _Path("/opt/paycore/tools/openai_credit_cli.py")
    if not script.exists():
        return {"ok": False, "error": "缺少 tools/openai_credit_cli.py"}

    job = {
        "email": payload.email, "password": payload.password,
        "totp_secret": payload.totp_secret, "amount_usd": payload.amount_usd,
        "proxy": payload.proxy, "card_type": payload.card_type,
        "mcc_group": payload.mcc_group, "key_name": payload.key_name,
    }
    env = dict(os.environ)
    env.setdefault("DISPLAY", ":99")
    try:
        proc = subprocess.run(
            [_sys.executable, str(script)], input=_json.dumps(job),
            capture_output=True, text=True, timeout=300, env=env,
            cwd="/opt/paycore")
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "执行超时（300s）"}

    out = (proc.stdout or "").strip().splitlines()
    result = {}
    if out:
        try:
            result = _json.loads(out[-1])
        except ValueError:
            result = {"ok": False, "error": "结果非 JSON", "raw": out[-1][:300]}
    else:
        result = {"ok": False, "error": "无输出",
                  "stderr": (proc.stderr or "")[-400:]}
    return result


# --------------------------------------------------------------------------
# 卡台余额
# --------------------------------------------------------------------------
@router.get("/balance", summary="查询卡台余额")
def balance(x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    from . import config, cardplatform  # noqa: PLC0415
    from .server import store  # noqa: PLC0415

    settings = store.all_settings()
    client = cardplatform.CardPlatformClient(cardplatform.config_from_settings(settings))
    try:
        resp = client.account_balance()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:120]}"}
    data = resp.get("data") or {}
    rows = data.get("abroadList") or []
    balances = [{"currency": r.get("currency"), "balance": r.get("balance"),
                 "currency_name": r.get("currencyName")} for r in rows]
    return {"ok": resp.get("code") == "000000", "balances": balances,
            "raw_code": resp.get("code")}


# --------------------------------------------------------------------------
# 账号池
# --------------------------------------------------------------------------
@router.get("/accounts", summary="列出账号池（不含任何凭证）")
def accounts(status: str = Query("", description="按套餐过滤，如 free / pro"),
             limit: int = Query(200, le=500),
             x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    from .server import store  # noqa: PLC0415

    rows = store.list_accounts()
    if status:
        rows = [r for r in rows if str(r.get("plan_type")) == status]
    rows = rows[:limit]
    return {
        "ok": True,
        "count": len(rows),
        "accounts": [{
            "id": r.get("id"),
            "email": r.get("email"),
            "plan_type": r.get("plan_type"),
            "note": r.get("note"),
            "created_at": r.get("created_at"),
        } for r in rows],
    }


# --------------------------------------------------------------------------
# 出口池
# --------------------------------------------------------------------------
@router.get("/proxies", summary="列出可用出口（不含账密）")
def proxies(country: str = Query("", description="按国家过滤，如 jp / ca"),
            x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    from .server import store  # noqa: PLC0415

    rows = store.list_proxies(limit=1000)
    if country:
        rows = [r for r in rows
                if str(r.get("country", "")).upper() == country.upper()]
    return {
        "ok": True,
        "count": len(rows),
        "proxies": [{
            "id": r.get("id"),
            "label": r.get("label"),
            "kind": r.get("kind"),
            "country": r.get("country"),
            "status": r.get("status"),
            "exit_ip": r.get("exit_ip"),
            "exit_country": r.get("exit_country"),
            "latency_ms": r.get("latency_ms"),
        } for r in rows],
    }


# --------------------------------------------------------------------------
# 下单
# --------------------------------------------------------------------------
@router.post("/orders", summary="创建任务（订阅/充值/注册/升级）")
def create_order(payload: dict = Body(...),
                 x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    from .server import _build_payload, cipher, runner, store  # noqa: PLC0415

    domain = str(payload.get("domain") or "")
    params = dict(payload.get("params") or {})
    if not domain:
        raise HTTPException(status_code=400, detail="缺少 domain")

    # session_json 兼容两种传法：JSON 字符串，或直接嵌一个对象。
    # 下游 _build_payload 里是 json.loads(session_json)，只吃字符串；
    # 传 dict 会在那里抛 "the JSON object must be str, bytes or bytearray, not dict"
    # 变成 500。对接方在 JSON body 里嵌对象是最自然的写法，这里统一归一化。
    sj = params.get("session_json")
    if isinstance(sj, dict):
        params["session_json"] = json.dumps(sj, ensure_ascii=False)
    elif sj is not None and not isinstance(sj, str):
        raise HTTPException(status_code=400,
                            detail="session_json 必须是 JSON 对象或 JSON 字符串")

    task_payload, summary, meta = _build_payload(domain, params)
    spec = domains.DOMAINS[domain]
    store.create_task(
        task_id=task_payload["task_id"], queue=spec.queue, domain=domain,
        plan_type=task_payload.get("plan_type", ""),
        payload_enc=cipher.seal_json(task_payload),
        summary=summary, status="queued",
        proxy_id=meta.get("proxy_id"),
        proxy_label=meta.get("proxy_label", "") or "",
        proxy_masked=meta.get("proxy_masked", "") or "",
        proxy_exit_ip=meta.get("proxy_exit_ip", "") or "",
        card_id=meta.get("card_id"),
        card_order_no=meta.get("card_order_no", "") or "",
        card_masked=meta.get("card_masked", "") or "",
    )
    store.log_event(task_payload["task_id"],
                    f"[API] 任务已创建：{summary}", "info")
    if payload.get("auto_start", True):
        runner.enqueue(task_payload["task_id"])
    return {
        "ok": True,
        "task_id": task_payload["task_id"],
        "domain": domain,
        "summary": summary,
        "status": "queued",
        "proxy_id": meta.get("proxy_id"),
        "proxy_exit_ip": meta.get("proxy_exit_ip") or "",
        "card_masked": _mask(meta.get("card_masked") or ""),
        "card_amount": (meta.get("card_calc") or {}).get("amount"),
        "card_currency": (meta.get("card_calc") or {}).get("currency"),
    }


# --------------------------------------------------------------------------
# 查单 / 取消
# --------------------------------------------------------------------------
@router.get("/orders/{task_id}", summary="查询任务状态与结果")
def get_order(task_id: str,
              x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    from .server import store  # noqa: PLC0415

    row = store.get_task(task_id)
    if not row:
        raise HTTPException(status_code=404, detail="任务不存在")
    return {
        "ok": True,
        "task_id": task_id,
        "status": row.get("status"),
        "error_code": row.get("error_code") or "",
        "domain": row.get("domain"),
        "plan_type": row.get("plan_type"),
        "summary": row.get("summary"),
        "proxy_exit_ip": row.get("proxy_exit_ip") or "",
        "card_masked": _mask(row.get("card_masked") or ""),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


@router.post("/orders/{task_id}/cancel", summary="取消任务")
def cancel_order(task_id: str,
                 x_api_key: str = Header(default="", alias="X-API-Key")) -> dict:
    ensure_key(x_api_key)
    from .server import runner, store  # noqa: PLC0415

    row = store.get_task(task_id)
    if not row:
        raise HTTPException(status_code=404, detail="任务不存在")
    st = str(row.get("status") or "")
    if st in ("completed", "failed", "cancelled"):
        return {"ok": False, "error": f"任务已处于终态 {st}"}
    try:
        runner.cancel(task_id)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:100]}"}
    return {"ok": True, "task_id": task_id, "status": "cancelled"}
