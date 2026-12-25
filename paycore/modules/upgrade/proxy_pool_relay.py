#!/usr/bin/env python3
"""Loopback-only PH proxy pool relay for the exchange node.

The relay is intended to run on a private host and be reached only through a
reverse SSH forward from a trusted jump host.  It never serves a web UI and never
logs proxy URLs.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

POOL_PATH = Path(os.environ.get("PROXY_POOL_PATH", "/data/proxy_pool.json"))
TOKEN_PATH = Path(os.environ.get("PROXY_POOL_RELAY_TOKEN_FILE", "/run/secrets/proxy_pool_relay_token"))
HOST = os.environ.get("PROXY_POOL_RELAY_BIND", "127.0.0.1")
PORT = int(os.environ.get("PROXY_POOL_RELAY_PORT", "18766"))


def _token() -> str:
    try:
        return TOKEN_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return os.environ.get("PROXY_POOL_RELAY_TOKEN", "").strip()


def _authorized(handler: BaseHTTPRequestHandler) -> bool:
    expected = _token()
    supplied = handler.headers.get("Authorization", "")
    if supplied.startswith("Bearer "):
        supplied = supplied[7:].strip()
    return bool(expected) and hmac.compare_digest(supplied, expected)


def _load_candidates() -> list[dict]:
    data = json.loads(POOL_PATH.read_text(encoding="utf-8"))
    rows = data.get("proxies") if isinstance(data, dict) else []
    out: list[dict] = []
    for row in rows or []:
        if not isinstance(row, dict) or not row.get("enabled"):
            continue
        test = row.get("last_test") if isinstance(row.get("last_test"), dict) else {}
        label = str(row.get("label") or "")
        country = str(test.get("country") or "").upper()
        if country != "PH" and "PH" not in label.upper():
            continue
        proxy = str(row.get("proxy") or "").strip()
        if not proxy:
            continue
        out.append({"id": str(row.get("id") or ""), "proxy": proxy})
    return out


class RelayHandler(BaseHTTPRequestHandler):
    server_version = "DprProxyRelay/1"

    def log_message(self, _format: str, *_args) -> None:
        return

    def _send(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/healthz":
            self._send(200, {"ok": True})
            return
        if path != "/v1/lease" or not _authorized(self):
            self._send(404 if path != "/v1/lease" else 401, {"ok": False, "error": "unauthorized"})
            return
        try:
            candidates = _load_candidates()
        except Exception:
            self._send(503, {"ok": False, "error": "pool_unavailable"})
            return
        if not candidates:
            self._send(503, {"ok": False, "error": "no_ph_proxy"})
            return
        selected = secrets.choice(candidates)
        self._send(200, {"ok": True, "lease_id": selected["id"], "proxy": selected["proxy"], "expires_in": 300})


def main() -> None:
    ThreadingHTTPServer((HOST, PORT), RelayHandler).serve_forever()


if __name__ == "__main__":
    main()
