#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Chrome (curl_cffi) transport for the chatgpt.com payment endpoints.

Cloudflare bot management scores the raw client fingerprint (TLS/JA3,
HTTP/2, header shape).  urllib/httpx score low on ``payments/checkout/*``
and get the 403 block page, while the same session and cookies delivered
with a Chrome fingerprint pass.  This module wraps curl_cffi's Chrome
impersonation, adds the browser headers the web app sends, appends a
cached ``__cf_bm`` cookie and maps failures onto the urllib semantics the
payment callers already handle.

The transport is optional: ``available()`` is False without curl_cffi and
``payment_runtime`` keeps its httpx path in that case.
"""
from __future__ import annotations

import asyncio
import email.message
import threading
import time
import urllib.parse

try:
    from curl_cffi import requests as cffi_requests

    HAVE_CURL_CFFI = hasattr(cffi_requests, "AsyncSession")
except Exception:  # pragma: no cover - dependency is optional at runtime
    cffi_requests = None
    HAVE_CURL_CFFI = False

# curl_cffi 0.17.0 下固定用 chrome152，与注册端 UA
# (Chrome/152.0.0.0) 及 sentinel client-version headers 对齐。
IMPERSONATE = "chrome152"
CF_BM_TTL_SECONDS = 20 * 60
CF_BM_TIMEOUT_SECONDS = 15

_BROWSER_DEFAULTS = {
    "Accept": "*/*",
    "Accept-Language": "en-US,en;q=0.9",
    "Origin": "https://chatgpt.com",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "Priority": "u=1, i",
}
_STRIP_HEADERS = {"content-length", "host", "connection", "accept-encoding"}

_bm_lock = threading.Lock()
_bm_cache: dict[str, tuple[float, str]] = {}


def available() -> bool:
    """True when the Chrome transport can be used."""
    return bool(HAVE_CURL_CFFI)


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_chatgpt(url: str) -> bool:
    host = _host(url)
    return host == "chatgpt.com" or host.endswith(".chatgpt.com")


def _prepare_headers(url: str, headers: dict, data) -> dict:
    value = {k: v for k, v in dict(headers or {}).items()
             if str(k).lower() not in _STRIP_HEADERS}
    if not _is_chatgpt(url):
        return value
    for key, default in _BROWSER_DEFAULTS.items():
        value.setdefault(key, default)
    if data is not None and not any(str(k).lower() == "content-type" for k in value):
        value["Content-Type"] = "application/json"
    return value


def _fetch_cf_bm(proxy: str) -> str:
    """Fetch (once per TTL/egress) the Cloudflare bot-management cookie."""
    value = ""
    try:
        with cffi_requests.Session(
            impersonate=IMPERSONATE,
            proxies={"http": proxy, "https": proxy} if proxy else None,
        ) as session:
            response = session.get("https://chatgpt.com/",
                                   timeout=CF_BM_TIMEOUT_SECONDS)
            value = str(response.cookies.get("__cf_bm") or "")
    except Exception:
        value = ""
    return value


def _cf_bm(proxy: str) -> str:
    if not available():
        return ""
    key = proxy or "-"
    now = time.monotonic()
    with _bm_lock:
        cached = _bm_cache.get(key)
        if cached and cached[0] > now:
            return cached[1]
    value = _fetch_cf_bm(proxy)
    with _bm_lock:
        _bm_cache[key] = (now + CF_BM_TTL_SECONDS, value)
    return value


def _decode(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value or "")


class ChromeSession:
    """One AsyncSession per task runtime and egress; closed by the runtime.

    ``request`` returns ``(status, reason, headers, content)`` with the same
    header shape the httpx path produced.  Transport failures raise
    ``TimeoutError``/``ConnectionError`` so the caller can map them to
    ``urllib.error.URLError`` exactly like the fallback transport.
    """

    def __init__(self, proxy: str):
        if not available():
            raise RuntimeError("curl_cffi AsyncSession unavailable")
        self.proxy = proxy or ""
        options = {
            "impersonate": IMPERSONATE,
            "proxies": {"http": proxy, "https": proxy} if proxy else None,
            "trust_env": False,
        }
        try:
            self._session = cffi_requests.AsyncSession(**options)
        except TypeError:  # older curl_cffi without trust_env
            options.pop("trust_env", None)
            self._session = cffi_requests.AsyncSession(**options)

    async def request(self, method, url, headers, data, timeout):
        value = _prepare_headers(url, headers, data)
        if _is_chatgpt(url):
            bm = await asyncio.to_thread(_cf_bm, self.proxy)
            if bm:
                cookie_key = next((k for k in value if k.lower() == "cookie"), None)
                cookie = _decode(value.pop(cookie_key)) if cookie_key else ""
                if "__cf_bm" not in cookie:
                    cookie = ((cookie + "; ") if cookie else "") + "__cf_bm=" + bm
                value["Cookie"] = cookie
        try:
            response = await asyncio.wait_for(
                self._session.request(method, url, headers=value, data=data,
                                      timeout=timeout, allow_redirects=False),
                timeout=timeout,
            )
        except asyncio.TimeoutError as exc:
            raise TimeoutError("chrome transport timeout") from exc
        except Exception as exc:  # curl errors are not a stable public type
            text = f"{type(exc).__name__}: {exc}".lower()
            if "timeout" in text or "timed out" in text:
                raise TimeoutError("chrome transport timeout") from exc
            raise ConnectionError(
                f"chrome transport {type(exc).__name__}") from exc
        status = int(getattr(response, "status_code", 0) or 0)
        reason = str(getattr(response, "reason", "") or "")
        headers_obj = getattr(response, "headers", None)
        items = headers_obj.multi_items() if headers_obj is not None else ()
        message = email.message.Message()
        for key, item in items:
            message[key] = item
        content = bytes(getattr(response, "content", b"") or b"")
        for key in ("Content-Encoding", "Content-Length"):
            if key in message:
                del message[key]
        message["Content-Length"] = str(len(content))
        return status, reason, message, content

    async def close(self):
        try:
            await self._session.close()
        except Exception:
            pass
