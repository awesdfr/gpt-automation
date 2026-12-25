"""Native FastAPI adapter for int31 checkout-capability qualification."""
from __future__ import annotations

import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from itertools import cycle
from typing import Any

from fastapi import APIRouter, HTTPException, Query

from qualification import checker
from qualification.int31_client import Int31Error, Int31HTTPError, Int31TaskError, Int31TimeoutError, check_checkout_capabilities
from .proxy_screening import DynamicProxyFactory, FixedAsnConfig, generate_session_proxy, parse_proxyhub_template

from . import qualification_store
from .asn_performance import AsnPerformanceStore


MAX_WORKERS = 32
MAX_ITEMS = 2000


def _lines(value: Any) -> list[str]:
    if isinstance(value, list):
        values = value
    else:
        values = str(value or "").replace("\r", "").split("\n")
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        item = str(value or "").strip()
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _redact(item)
            for key, item in value.items()
            if key not in {"access_token", "token", "proxy", "proxies", "proxy_template", "submitted_row"}
        }
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


BUILTIN_PRESETS = {
    name: dict(preset)
    for name, preset in checker.BUILTIN_PRESETS.items()
}
REGION_COUNTRY_CODES = {
    name: str(preset.get("country") or "").upper()
    for name, preset in BUILTIN_PRESETS.items()
}
PROXY_RETRY_LIMIT = 6
PROXY_FAIL_BLACKLIST_THRESHOLD = 5


def _is_finished_result(row: Any) -> bool:
    if not isinstance(row, dict):
        return False
    if row.get("interrupted") or row.get("error"):
        return True
    if row.get("status") in {"checking", "queued", "running"}:
        return False
    return row.get("regions") is not None or "payment_method_types" in row or "available_channels" in row


def _count_finished(results: list[Any]) -> int:
    return sum(1 for row in results if _is_finished_result(row))



def proxy_fingerprint(proxy_url: str) -> dict[str, str]:
    """Return non-secret proxy identity for failure attribution."""
    raw = str(proxy_url or "").strip()
    host = ""
    session = ""
    try:
        # Prefer URL parsing when credentials are present.
        from urllib.parse import urlsplit, unquote
        value = raw if "://" in raw else ("http://" + raw)
        parts = urlsplit(value)
        if parts.hostname and parts.port:
            host = f"{parts.hostname}:{parts.port}"
        elif parts.hostname:
            host = parts.hostname
        username = unquote(parts.username or "")
        match = re.search(r"-session-([A-Za-z0-9_-]+?)(?:-sessTime-|-sessAuto-|$)", username, flags=re.I)
        if match:
            session = match.group(1)
    except Exception:
        host = ""
        session = ""
    if not host:
        # Fallback for host:port:user:pass
        fields = raw.split(":")
        if len(fields) >= 2 and "@" not in raw:
            host = f"{fields[0]}:{fields[1]}"
    fingerprint = host if not session else f"{host}#{session}"
    return {
        "proxy_host": host,
        "proxy_session": session,
        "proxy_fingerprint": fingerprint,
    }



def _normalize_targets(regions: list[Any]) -> list[dict[str, str]]:
    targets: list[dict[str, str]] = []
    for entry in regions or ["momo_vn"]:
        if isinstance(entry, dict):
            name = str(entry.get("preset") or entry.get("name") or "momo_vn").strip() or "momo_vn"
            preset = dict(BUILTIN_PRESETS.get(name, BUILTIN_PRESETS.get("momo_vn", {})))
            preset.update({k: str(v) for k, v in entry.items() if v is not None and k not in {"preset"}})
        else:
            name = str(entry or "momo_vn").strip() or "momo_vn"
            preset = dict(BUILTIN_PRESETS.get(name, BUILTIN_PRESETS.get("momo_vn", {})))
        targets.append({
            "preset": name,
            "channel": str(preset.get("channel") or name).lower(),
            "country": str(preset.get("country") or REGION_COUNTRY_CODES.get(name) or "").upper(),
            "currency": str(preset.get("currency") or "").upper(),
            "label": str(preset.get("label") or name),
            "plan": str(preset.get("plan") or "plus"),
        })
    return targets


def _primary_country(targets: list[dict[str, str]]) -> str:
    for target in targets:
        country = str(target.get("country") or "").upper()
        if country:
            return country
    return "VN"


def recover_interrupted_jobs() -> int:
    """Mark leftover running slots after a process restart as interrupted."""
    tasks, _total = qualification_store.list_tasks(limit=500, offset=0)
    changed = 0
    for summary in tasks:
        status = str(summary.get("status") or "")
        # Also repair terminal jobs that still contain null slots after a crash/restart.
        if status not in {"running", "retrying", "failed", "completed"}:
            continue
        job = qualification_store.get(str(summary.get("job_id") or ""))
        if not job:
            continue
        results = list(job.get("results") or [])
        items = list(job.get("items") or [])
        mutated = False
        for index in range(max(len(results), len(items), int(job.get("total") or 0))):
            row = results[index] if index < len(results) else None
            item = items[index] if index < len(items) else {}
            email = str((row or {}).get("email") if isinstance(row, dict) else "") or str(item.get("email") or "")
            asn = str((row or {}).get("asn") if isinstance(row, dict) else "") or str(item.get("asn") or "")
            in_flight = row is None or (
                isinstance(row, dict)
                and not row.get("error")
                and (
                    row.get("status") in {"checking", "queued", "running"}
                    or (not row.get("regions") and "qualified" not in row)
                )
            )
            if not in_flight:
                continue
            if index >= len(results):
                results.extend([None] * (index + 1 - len(results)))
            results[index] = {
                "index": index,
                "email": email,
                "asn": asn,
                "qualified": False,
                "interrupted": True,
                "status": "interrupted",
                "error": "检测中断，请重试",
            }
            mutated = True
        if not mutated:
            # Still repair inflated completed counters on terminal jobs.
            finished = _count_finished(results)
            if int(job.get("completed") or 0) != finished or int(job.get("completed") or 0) > int(job.get("total") or 0):
                job["completed"] = finished
                if finished < int(job.get("total") or 0) and str(job.get("status") or "") in {"completed", "failed"}:
                    # Keep terminal, but ensure failed when unfinished leftovers existed historically.
                    job["status"] = "failed" if any(isinstance(row, dict) and row.get("error") for row in results) else job.get("status")
                qualification_store.save(job)
                changed += 1
            continue
        job["results"] = results
        job["completed"] = _count_finished(results)
        job["status"] = "failed"
        job["finished_at"] = job.get("finished_at") or time.time()
        qualification_store.save(job)
        changed += 1
    return changed


class QualificationManager:
    def __init__(self, db_module: Any):
        self.db = db_module
        self.jobs: dict[str, dict[str, Any]] = {}
        self.lock = threading.RLock()
        self.asn_policy = AsnPerformanceStore(qualification_store.db.DB_PATH)

    def list_accounts(self, *, limit: int = 20, offset: int = 0, query: str = "", pool_filter: str = "all") -> dict[str, Any]:
        rows = self.db.list_registered(limit=limit, offset=offset, query=query, pool_filter=pool_filter)
        total = self.db.count_registered(query=query, pool_filter=pool_filter)
        public = []
        for row in rows:
            public.append({
                "email": row.get("email", ""),
                "account_pool": row.get("account_pool", "pending"),
                "plus_check": row.get("plus_check"),
                "created_at": row.get("created_at"),
                "authorization_present": bool(row.get("authorization_present") or row.get("access_token") or row.get("at_len")),
            })
        return {"ok": True, "accounts": public, "total": total, "limit": limit, "offset": offset}

    def _items(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        raw_items = payload.get("items")
        if isinstance(raw_items, list):
            items = []
            for raw in raw_items:
                if not isinstance(raw, dict):
                    continue
                items.append({"token": str(raw.get("token") or raw.get("access_token") or "").strip(), "email": str(raw.get("email") or "").strip(), "proxy": str(raw.get("proxy") or "").strip()})
        else:
            emails = _lines(payload.get("emails"))
            tokens = _lines(payload.get("tokens") or payload.get("access_tokens"))
            items = []
            for email in emails:
                row = self.db.get_registered(email)
                if row and row.get("access_token"):
                    items.append({"token": str(row["access_token"]), "email": email, "proxy": ""})
            items.extend({"token": token, "email": "", "proxy": ""} for token in tokens)
        proxies = _lines(payload.get("proxies") or payload.get("proxy") or payload.get("proxy_pool"))
        if proxies:
            proxy_cycle = cycle(proxies)
            for item in items:
                if not item.get("proxy"):
                    item["proxy"] = next(proxy_cycle)
        return [item for item in items if item.get("token")][:MAX_ITEMS]

    @staticmethod
    def _proxy_config(payload: dict[str, Any], regions: list[Any]) -> tuple[str, str, int]:
        mode = str(payload.get("proxy_mode") or "manual").strip().lower()
        if mode not in {"manual", "proxyhub"}:
            raise ValueError("proxy_mode 必须是 manual 或 proxyhub")
        if mode == "manual":
            return mode, "", 60
        template = str(payload.get("proxy_template") or "").strip()
        if not template:
            raise ValueError("proxyhub 模式必须提供 proxy_template")
        try:
            parse_proxyhub_template(template)
            session_minutes = int(payload.get("session_minutes") or 60)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"proxyhub 配置无效: {exc}") from exc
        if session_minutes not in {10, 30, 60, 120, 180}:
            raise ValueError("session_minutes 必须是 10/30/60/120/180")
        for entry in regions:
            name = str(entry.get("preset") or entry.get("name") or "momo_vn") if isinstance(entry, dict) else str(entry or "momo_vn")
            if REGION_COUNTRY_CODES.get(name, "") == "":
                raise ValueError(f"地区预设没有国家代码: {name}")
        return mode, template, session_minutes

    def create_batch(self, payload: dict[str, Any]) -> dict[str, Any]:
        items = self._items(payload)
        if not items:
            raise ValueError("请至少输入一条有效 Token 或注册账号")
        regions = payload.get("regions")
        if not isinstance(regions, list) or not regions:
            regions = [str(payload.get("preset") or "momo_vn")]
        proxy_mode, proxy_template, session_minutes = self._proxy_config(payload, regions)
        active_asns = self.asn_policy.allocate(len(items))
        if active_asns:
            for index, item in enumerate(items):
                item["asn"] = active_asns[index]
        try:
            workers = max(1, min(MAX_WORKERS, int(payload.get("workers") or 4)))
        except (TypeError, ValueError) as exc:
            raise ValueError("workers 必须是整数") from exc
        job_id = uuid.uuid4().hex
        job = {
            "job_id": job_id, "status": "running", "total": len(items), "completed": 0,
            "created_at": time.time(), "finished_at": None, "results": [None] * len(items),
            "items": items, "regions": regions, "workers": min(workers, len(items)),
            "proxy_mode": proxy_mode, "proxy_template": proxy_template,
            "session_minutes": session_minutes,
        }
        with self.lock:
            self.jobs[job_id] = job
        qualification_store.save(job)
        threading.Thread(target=self._run_batch, args=(job_id,), daemon=True, name=f"qualification-{job_id[:8]}").start()
        return {"ok": True, "job_id": job_id, "total": len(items), "workers": job["workers"]}

    def _run_item(self, index: int, item: dict[str, Any], regions: list[Any], job: dict[str, Any] | None = None) -> dict[str, Any]:
        proxy_mode = str((job or {}).get("proxy_mode") or "manual")
        proxy_template = str((job or {}).get("proxy_template") or "")
        session_minutes = int((job or {}).get("session_minutes") or 60)
        targets = _normalize_targets(regions)
        country = _primary_country(targets)
        assigned_asn = str(item.get("asn") or "")
        attempts = 0
        last_error = ""
        last_meta = {"proxy_host": "", "proxy_session": "", "proxy_fingerprint": ""}
        blacklisted = ""
        factory = None
        if proxy_mode == "proxyhub" and assigned_asn:
            stored = self.asn_policy.internal_config(assigned_asn)
            stored.update({
                "asns": [assigned_asn],
                "country_code": stored.get("country_code") or country or "VN",
                "session_minutes": stored.get("session_minutes") or session_minutes,
                "proxy_template": stored.get("proxy_template") or proxy_template,
                "max_attempts": stored.get("max_attempts") or 30,
            })
            factory = DynamicProxyFactory(FixedAsnConfig.from_mapping(stored))

        while attempts < PROXY_RETRY_LIMIT:
            attempts += 1
            proxy = ""
            try:
                if proxy_mode == "proxyhub":
                    if factory is not None:
                        proxy = factory.next_proxy()
                    else:
                        session_id = f"q{uuid.uuid4().hex[:24]}"
                        proxy = generate_session_proxy(proxy_template, country, session_id, session_minutes)
                else:
                    proxy = item.get("proxy") or ""
                last_meta = proxy_fingerprint(proxy)
                result = dict(check_checkout_capabilities(item["token"], proxy, targets=targets))
                result["index"] = index
                result["email"] = item.get("email") or result.get("email") or ""
                result["asn"] = item.get("asn") or ""
                result["proxy_attempts"] = attempts
                result.update(last_meta)
                if item.get("asn"):
                    self.asn_policy.record(item["asn"], hit=bool(result.get("qualified")), valid=True)
                    self.asn_policy.record_proxy_outcome(
                        item["asn"],
                        ok=True,
                        threshold=PROXY_FAIL_BLACKLIST_THRESHOLD,
                    )
                return _redact(result)
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                msg = str(exc)
                rate_limited = isinstance(exc, Int31HTTPError) and ("HTTP 429" in msg or " 429" in msg)
                remote_timeout = (
                    isinstance(exc, Int31TaskError)
                    and ("TimeoutException" in msg or "TIMEOUT" in msg.upper())
                ) or isinstance(exc, Int31TimeoutError)
                # Rate limits / remote timeouts are int31-side. Back off, rotate session, do not burn ASN.
                if rate_limited or remote_timeout:
                    time.sleep(min(60, 4 * (2 ** max(0, attempts - 1))))
                    if attempts >= PROXY_RETRY_LIMIT:
                        break
                    continue
                if item.get("asn") and proxy_mode == "proxyhub":
                    disabled = self.asn_policy.record_proxy_outcome(
                        item["asn"],
                        ok=False,
                        threshold=PROXY_FAIL_BLACKLIST_THRESHOLD,
                    )
                    if disabled:
                        blacklisted = disabled
                if proxy_mode != "proxyhub" or attempts >= PROXY_RETRY_LIMIT:
                    break
                if not isinstance(exc, (Int31Error, Int31TaskError, RuntimeError, ValueError)):
                    break
                continue

        row = {
            "index": index,
            "email": item.get("email") or "",
            "asn": item.get("asn") or "",
            "qualified": False,
            "proxy_attempts": attempts,
            "error": last_error or "qualification failed",
        }
        row.update(last_meta)
        if blacklisted:
            row["asn_blacklisted"] = blacklisted
        return _redact(row)


    def _run_batch(self, job_id: str) -> None:
        with self.lock:
            job = self.jobs.get(job_id)
        if not job:
            return
        with ThreadPoolExecutor(max_workers=job["workers"]) as executor:
            hits_by_asn = {str(item.get("asn") or "").upper(): 0 for item in job["items"] if item.get("asn")}
            futures = {}
            for index, item in enumerate(job["items"]):
                with self.lock:
                    job["results"][index] = {
                        "index": index,
                        "email": item.get("email") or "",
                        "asn": item.get("asn") or "",
                        "qualified": False,
                        "status": "checking",
                    }
                    qualification_store.save(job)
                futures[executor.submit(self._run_item, index, item, job["regions"], job)] = index
            for future in as_completed(futures):
                index = futures[future]
                try:
                    row = future.result()
                except Exception as exc:
                    row = {"index": index, "email": job["items"][index].get("email") or "", "qualified": False, "error": f"{type(exc).__name__}: {exc}"}
                with self.lock:
                    job["results"][index] = row
                    job["completed"] = _count_finished(job["results"])
                    asn = str(row.get("asn") or "").upper()
                    if asn in hits_by_asn and row.get("qualified") and not row.get("error"):
                        hits_by_asn[asn] += 1
                    qualification_store.save(job)
        with self.lock:
            # Any leftover checking placeholders mean the worker exited uncleanly.
            for index, row in enumerate(list(job.get("results") or [])):
                if isinstance(row, dict) and row.get("status") in {"checking", "queued", "running"} and not row.get("error") and row.get("regions") is None:
                    job["results"][index] = {
                        "index": index,
                        "email": row.get("email") or (job["items"][index].get("email") if index < len(job.get("items") or []) else "") or "",
                        "asn": row.get("asn") or (job["items"][index].get("asn") if index < len(job.get("items") or []) else "") or "",
                        "qualified": False,
                        "interrupted": True,
                        "status": "interrupted",
                        "error": "检测中断，请重试",
                    }
            job["completed"] = _count_finished(job["results"])
            job["status"] = "failed" if any(isinstance(row, dict) and row.get("error") for row in job["results"]) else "completed"
            job["finished_at"] = time.time()
            if job["status"] == "completed" and hits_by_asn:
                job["asn_round_hits"] = hits_by_asn
                job["asn_disabled"] = self.asn_policy.finalize_round(hits_by_asn)
            qualification_store.save(job)

    def public_job(self, job_id: str) -> dict[str, Any]:
        with self.lock:
            job = self.jobs.get(job_id)
        if not job:
            job = qualification_store.get(job_id)
            if job:
                with self.lock:
                    self.jobs[job_id] = job
        if not job:
            raise KeyError(job_id)
        return _redact({key: value for key, value in job.items() if key != "items"})

    def retry_item(self, job_id: str, index: int) -> dict[str, Any]:
        with self.lock:
            job = self.jobs.get(job_id) or qualification_store.get(job_id)
            if job and job_id not in self.jobs:
                self.jobs[job_id] = job
            if not job:
                raise KeyError(job_id)
            if not (0 <= index < len(job.get("items") or [])):
                raise IndexError(index)
            job["status"] = "running"
            item = job["items"][index]
            job["results"][index] = {
                "index": index,
                "email": item.get("email") or "",
                "asn": item.get("asn") or "",
                "qualified": False,
                "status": "checking",
            }
            job["completed"] = max(0, int(job.get("completed", 0)) - 1)
            job["status"] = "running"
            job["finished_at"] = None
            qualification_store.save(job)
        threading.Thread(target=self._retry_worker, args=(job_id, index, item, job["regions"], job), daemon=True).start()
        return {"ok": True, "job_id": job_id, "index": index, "status": "retrying"}

    def _retry_worker(self, job_id: str, index: int, item: dict[str, Any], regions: list[Any], job: dict[str, Any]) -> None:
        row = self._run_item(index, item, regions, job)
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return
            job["results"][index] = row
            job["completed"] = _count_finished(job["results"])
            pending = any(
                isinstance(item_row, dict)
                and item_row.get("status") in {"checking", "queued", "running"}
                and not item_row.get("error")
                and item_row.get("regions") is None
                for item_row in (job.get("results") or [])
            )
            if pending:
                # Keep the parent batch alive while other accounts are still running.
                job["status"] = "running"
                job["finished_at"] = None
            else:
                has_error = any(isinstance(item_row, dict) and item_row.get("error") for item_row in (job.get("results") or []))
                job["status"] = "failed" if has_error else "completed"
                job["finished_at"] = time.time()
            qualification_store.save(job)



def create_qualification_router(db_module: Any) -> APIRouter:
    manager = QualificationManager(db_module)
    router = APIRouter(prefix="/api/qualification", tags=["qualification"])

    @router.get("/presets")
    def presets() -> dict[str, Any]:
        return {"ok": True, "presets": checker.list_presets()}

    @router.get("/asn-policy")
    def asn_policy() -> dict[str, Any]:
        return {"ok": True, "asns": manager.asn_policy.list()}

    @router.post("/asn-policy")
    def configure_asn_policy(payload: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "asns": manager.asn_policy.configure(payload.get("asns") or payload.get("candidates") or [])}

    @router.patch("/asn-policy/{asn}")
    def toggle_asn_policy(asn: str, payload: dict[str, Any]) -> dict[str, Any]:
        manager.asn_policy.set_enabled(asn, bool(payload.get("enabled")))
        return {"ok": True, "asns": manager.asn_policy.list()}

    @router.get("/accounts")
    def accounts(limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0), query: str = "", pool_filter: str = "all") -> dict[str, Any]:
        return manager.list_accounts(limit=limit, offset=offset, query=query, pool_filter=pool_filter)

    @router.get("/proxies")
    def proxies() -> dict[str, Any]:
        return {"ok": True, "proxies": [], "source": "client_proxy_pool"}

    @router.post("/check")
    def check(payload: dict[str, Any]) -> dict[str, Any]:
        items = manager._items(payload)
        if len(items) != 1:
            raise HTTPException(400, "单条检测只能提交一个 Token 或注册账号")
        regions = payload.get("regions") if isinstance(payload.get("regions"), list) else [payload.get("preset") or "momo_vn"]
        try:
            proxy_mode, proxy_template, session_minutes = manager._proxy_config(payload, regions)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        job = {"proxy_mode": proxy_mode, "proxy_template": proxy_template, "session_minutes": session_minutes}
        return manager._run_item(0, items[0], regions, job)

    @router.post("/batch")
    def batch(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return manager.create_batch(payload)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @router.get("/batch")
    def list_batch(limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict[str, Any]:
        tasks, total = qualification_store.list_tasks(limit, offset)
        return {"ok": True, "tasks": tasks, "total": total, "limit": limit, "offset": offset}

    @router.get("/batch/{job_id}")
    def get_batch(job_id: str) -> dict[str, Any]:
        try:
            return {"ok": True, **manager.public_job(job_id)}
        except KeyError as exc:
            raise HTTPException(404, "任务不存在或已过期") from exc

    @router.post("/batch/{job_id}/retry")
    def retry(job_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            return manager.retry_item(job_id, int(payload.get("index")))
        except (TypeError, ValueError):
            raise HTTPException(400, "index 必须是整数")
        except KeyError as exc:
            raise HTTPException(404, "任务不存在或已过期") from exc
        except IndexError as exc:
            raise HTTPException(400, f"index 超出范围: {exc.args[0]}") from exc

    @router.delete("/batch/{job_id}")
    def delete_batch(job_id: str) -> dict[str, Any]:
        with manager.lock:
            manager.jobs.pop(job_id, None)
        if not qualification_store.delete(job_id):
            raise HTTPException(404, "任务不存在或已过期")
        return {"ok": True, "job_id": job_id}

    return router


from . import db as _db

router = create_qualification_router(_db)

