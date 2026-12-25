"""Per-task HTTP pooling and allowlisted timing; no payment retry policy here."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from email.message import Message
import io
import json
import os
from pathlib import Path
import re
import ssl
import time
import urllib.error
import urllib.request
from urllib.response import addinfourl
import uuid

import httpx
import certifi

try:  # Chrome (curl_cffi) transport for the payment endpoints; optional.
    import browser_transport
except Exception:  # pragma: no cover - keep the httpx fallback
    browser_transport = None

# Loading the CA bundle is CPU work. Do it once before tasks, and reuse only
# this immutable TLS configuration (never the clients or account state).
TLS_CONTEXT = ssl.create_default_context(cafile=certifi.where())

CURRENT: ContextVar[TaskRuntime | None] = ContextVar("payment_runtime", default=None)
STEPS = frozenset({"start", "proxy", "session_refresh", "sentinel", "checkout_create",
                   "dpr_fallback", "tax", "tokenize", "confirm", "approve", "poll",
                   "recovery"})
RESULTS = frozenset({"completed", "failed", "manual_review"})
TRANSPORT_PHASES = frozenset({"connect_tcp", "start_tls", "send_request_headers",
    "send_request_body", "receive_response_headers", "receive_response_body"})
ERROR_TYPES = (httpx.ConnectTimeout, httpx.ReadTimeout, httpx.WriteTimeout,
    httpx.PoolTimeout, httpx.ConnectError, httpx.ReadError, httpx.WriteError,
    httpx.CloseError, httpx.ProxyError, httpx.RemoteProtocolError,
    httpx.LocalProtocolError, httpx.DecodingError, httpx.TooManyRedirects,
    httpx.UnsupportedProtocol, httpx.TimeoutException, httpx.HTTPError)


def error_type(exc: BaseException) -> str:
    # Fixed labels only: exception messages, URLs and custom class names may
    # carry proxy credentials, account tokens or response content.
    for cls in ERROR_TYPES:
        if isinstance(exc, cls):
            return cls.__name__
    return "DeadlineExceeded" if isinstance(exc, TimeoutError) else "unknown"


class TaskRuntime:
    def __init__(self, task_id: str, plan: str):
        self.task_id = task_id if re.fullmatch(r"TASK-\d{8}-[A-F0-9]{12}", str(task_id)) else "invalid"
        self.plan = plan if isinstance(plan, str) and plan in {"plus", "go", "pro5", "pro20"} else "unknown"
        self.runner = asyncio.Runner()
        self.clients: dict[str, httpx.AsyncClient] = {}
        self.chrome_clients: dict[str, object] = {}
        # Explicit opt-in: the production payment env sets DPR_CHROME_TRANSPORT=1,
        # so tests/standalone tools keep the historical httpx transport by default.
        self.chrome_enabled = bool(
            os.environ.get("DPR_CHROME_TRANSPORT") == "1"
            and browser_transport is not None
            and browser_transport.available()
        )
        self.started = self.step_started = time.monotonic()
        self.step = "start"
        self.attempt = 0
        self.events: list[dict] = []
        self.result = "interrupted"
        self.requests = self.connections = 0

    def emit(self, event: dict) -> None:
        if len(self.events) < 256:
            self.events.append(event)

    def mark(self, step: str) -> None:
        now = time.monotonic()
        self.emit({"kind": "step", "step": self.step, "attempt": self.attempt,
                   "elapsed_ms": round((now-self.step_started)*1000, 2)})
        self.step = step if step in STEPS else "start"
        self.step_started = now

    async def _chrome_request(self, request, proxy: str, budget: float):
        """curl_cffi Chrome transport with the httpx path's semantics/events."""
        started = time.monotonic()
        status = None
        error = None
        headers_ms = None
        subtype, failure_phase = None, None
        client = self.chrome_clients.get(proxy)
        if client is None:
            client = browser_transport.ChromeSession(proxy)
            self.chrome_clients[proxy] = client
        try:
            if budget <= 0:
                raise TimeoutError
            async with asyncio.timeout(budget):
                status, reason, headers, content = await client.request(
                    request.get_method(), request.full_url,
                    dict(request.header_items()), request.data, budget)
                headers_ms = round((time.monotonic()-started)*1000, 2)
                if status >= 300:
                    raise urllib.error.HTTPError(request.full_url, status,
                        reason, headers, io.BytesIO(content))
                return addinfourl(io.BytesIO(content), headers, request.full_url, status)
        except (TimeoutError, asyncio.TimeoutError) as exc:
            error = "timeout"
            subtype, failure_phase = type(exc).__name__, "chrome_transport"
            raise urllib.error.URLError("request deadline exceeded") from exc
        except urllib.error.HTTPError:
            raise
        except (ConnectionError, OSError) as exc:
            error = "transport"
            subtype, failure_phase = type(exc).__name__, "chrome_transport"
            raise urllib.error.URLError("transport request failed") from exc
        finally:
            self.requests += 1
            self.emit({"kind": "request", "step": self.step, "attempt": self.attempt,
                       "elapsed_ms": round((time.monotonic()-started)*1000, 2),
                       "connection_ms": 0.0, "http_status": status,
                       "response_headers_ms": headers_ms,
                       "response_headers_received": status is not None,
                       "error": error, "error_type": subtype,
                       "error_phase": failure_phase})

    async def _request(self, request, proxy: str, budget: float):
        started = time.monotonic()
        deadline = started + budget
        if self.chrome_enabled:
            return await self._chrome_request(request, proxy, budget)
        # One event loop and one pool per proxy within this task. Never share
        # cookies, account headers or connections across different tasks.
        client = self.clients.get(proxy)
        if client is None:
            client = httpx.AsyncClient(proxy=proxy or None, trust_env=False, verify=TLS_CONTEXT,
                follow_redirects=False, limits=httpx.Limits(max_connections=4,
                max_keepalive_connections=4, keepalive_expiry=60))
            self.clients[proxy] = client
        phases: dict[str, float] = {}
        connection_ms = 0.0
        headers_ms = None
        active_phase = "unknown"
        failed_phase = None

        async def trace(name, info):
            nonlocal connection_ms, active_phase, failed_phase
            # Never serialize trace info: it can contain URLs and credentials.
            parts = name.split(".")
            if len(parts) >= 2 and parts[-2] in TRANSPORT_PHASES:
                if parts[-1] == "started":
                    active_phase = parts[-2]
                elif parts[-1] == "failed":
                    failed_phase = parts[-2]
                elif parts[-1] == "complete":
                    active_phase = "unknown"
            if name.endswith(("connect_tcp.started", "start_tls.started")):
                phases[name.rsplit(".", 1)[0]] = time.monotonic()
                if name.endswith("connect_tcp.started"):
                    self.connections += 1
            elif name.endswith(("connect_tcp.complete", "start_tls.complete")):
                at = phases.pop(name.rsplit(".", 1)[0], None)
                if at is not None:
                    connection_ms += (time.monotonic()-at)*1000

        status, error = None, None
        subtype, failure_phase = None, None
        try:
            budget = deadline - time.monotonic()
            if budget <= 0:
                raise TimeoutError
            async with asyncio.timeout(budget):
                client.cookies.clear()
                # Read the origin status before the body. A body disconnect may
                # happen after HTTP 200; a null status must not imply that the
                # server did not receive or act on the request. CONNECT proxy
                # response headers are not origin response headers either.
                async with client.stream(request.get_method(), request.full_url,
                    headers=dict(request.header_items()), content=request.data,
                    timeout=httpx.Timeout(budget, connect=min(10, budget), pool=min(5, budget)),
                    extensions={"trace": trace}) as response:
                    status = response.status_code
                    headers_ms = round((time.monotonic()-started)*1000, 2)
                    # The outer deadline can cancel body streaming before
                    # httpcore gets a chance to emit its ``failed`` trace.
                    # Mark the phase eagerly so a cancelled read is still
                    # attributed to the response body.
                    active_phase = "receive_response_body"
                    await response.aread()
                headers = Message()
                for key, value in response.headers.multi_items():
                    headers[key] = value
                content = response.content
                # HTTPX decoded the body. Keep the urllib response consistent.
                for key in ("Content-Encoding", "Content-Length"):
                    if key in headers:
                        del headers[key]
                headers["Content-Length"] = str(len(content))
                if status >= 300:
                    raise urllib.error.HTTPError(request.full_url, status,
                        response.reason_phrase, headers, io.BytesIO(content))
                return addinfourl(io.BytesIO(content), headers, request.full_url, status)
        except (TimeoutError, httpx.TimeoutException) as exc:
            error = "timeout"
            subtype, failure_phase = error_type(exc), failed_phase or active_phase
            raise urllib.error.URLError("request deadline exceeded") from exc
        except httpx.HTTPError as exc:
            error = "transport"
            subtype, failure_phase = error_type(exc), failed_phase or active_phase
            raise urllib.error.URLError("transport request failed") from exc
        finally:
            client.cookies.clear()
            self.requests += 1
            self.emit({"kind": "request", "step": self.step, "attempt": self.attempt,
                       "elapsed_ms": round((time.monotonic()-started)*1000, 2),
                       "connection_ms": round(connection_ms, 2), "http_status": status,
                       "response_headers_ms": headers_ms,
                       "response_headers_received": status is not None,
                       "error": error, "error_type": subtype, "error_phase": failure_phase})

    def open(self, request, proxy: str, timeout: float):
        if timeout <= 0:
            raise urllib.error.URLError("request deadline exceeded")
        return self.runner.run(self._request(request, proxy, float(timeout)))

    def close(self):
        async def close_clients():
            await asyncio.gather(
                *(client.close() for client in self.chrome_clients.values()),
                *(client.aclose() for client in self.clients.values()),
            )
        try:
            self.runner.run(close_clients())
        except Exception:
            pass  # Closing a failed socket must not replace a payment result.
        finally:
            try:
                self.runner.close()
            except Exception:
                pass
        self.mark("start")
        # Timing is diagnostic; its failure must never change a payment result.
        try:
            configured = os.environ.get("DPR_TIMING_DIR")
            if not configured and os.name == "nt":
                return
            root = Path(configured or "/var/lib/dpr-worker/timings")
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            path = root / f"{self.task_id}-{uuid.uuid4().hex}.json"
            value = {"version": 1, "diagnostics_version": 2,
                     "task_id": self.task_id, "plan": self.plan,
                     "at_unix": int(time.time()), "result": self.result if self.result in RESULTS else "interrupted",
                     "attempts": self.attempt, "request_count": self.requests,
                     "connection_count": self.connections,
                     "elapsed_ms": round((time.monotonic()-self.started)*1000, 2),
                     "events": self.events}
            with os.fdopen(os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600), "w", encoding="utf-8") as out:
                json.dump(value, out, separators=(",", ":"))
        except (OSError, ValueError):
            pass


@contextmanager
def task_runtime(task_id: str, plan: str):
    runtime = TaskRuntime(task_id, plan)
    token = CURRENT.set(runtime)
    try:
        yield runtime
    finally:
        try:
            runtime.close()
        finally:
            CURRENT.reset(token)


def mark_step(step: str) -> None:
    runtime = CURRENT.get()
    if runtime:
        runtime.mark(step)


def begin_attempt() -> None:
    runtime = CURRENT.get()
    if runtime:
        runtime.mark("proxy")
        runtime.attempt += 1


def record_proxy_event(
    action: str,
    pool: str,
    *,
    outcome: str,
    network_id: str = "",
    reason: str = "",
    source: str = "",
) -> None:
    """Add only allowlisted, non-sensitive proxy facts to the task timing."""
    runtime = CURRENT.get()
    if not runtime:
        return

    def clean(value: str, allowed: set[str], fallback: str) -> str:
        item = re.sub(r"[^a-z0-9_]+", "_", str(value or "").lower()).strip("_")
        return item if item in allowed else fallback

    safe_action = clean(action, {"bind", "failure", "failover"}, "bind")
    # ``clean`` folds '-' to '_', so region pool ids are recorded in that form
    # (b2proxy-eg -> b2proxy_eg). Derive every <provider>_<region> explicitly so
    # a new egress region (2026-09-20 CL) cannot silently degrade to "unknown".
    _pool_allow = {"proxyhub", "1024", "b2proxy", "novproxy", "proxyapi"}
    for _suffix in ("_eg", "_cl"):
        _pool_allow |= {_base + _suffix
                        for _base in ("proxyhub", "1024", "b2proxy", "novproxy", "proxyapi")}
    safe_pool = clean(pool, _pool_allow, "unknown")
    safe_outcome = clean(outcome, {"selected", "rejected", "breaker_open"}, "selected")
    safe_source = clean(
        source,
        {"scheduled", "prefetched", "replacement", "cross_pool", "fallback", "runtime"},
        "scheduled",
    )
    safe_reason = re.sub(r"[^a-z0-9_]+", "_", str(reason or "").lower()).strip("_")[:48]
    safe_network = str(network_id or "").lower()
    if not re.fullmatch(r"[a-f0-9]{10}|unknown", safe_network):
        safe_network = "unknown"
    runtime.emit({
        "kind": "proxy",
        "step": runtime.step,
        "attempt": runtime.attempt,
        "action": safe_action,
        "pool": safe_pool,
        "outcome": safe_outcome,
        "source": safe_source,
        "network_id": safe_network,
        "reason": safe_reason,
    })


def open_request(request, proxy: str, timeout: float = 30):
    runtime = CURRENT.get()
    if runtime:
        return runtime.open(request, proxy, timeout)
    # Standalone tools retain their historical transport; production run_task
    # always enters task_runtime. No retry of writes occurs in either path.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return opener.open(request, timeout=timeout)
