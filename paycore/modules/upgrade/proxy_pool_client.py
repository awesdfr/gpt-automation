"""Backend client for the loopback PH proxy relay."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request


def acquire_proxy() -> str:
    url = os.environ.get("DPR_PROXY_BRIDGE_URL", "http://127.0.0.1:18766/v1/lease").strip()
    token_path = os.environ.get("DPR_PROXY_BRIDGE_TOKEN_FILE", "/opt/dpr/config/proxy_pool_relay.token")
    try:
        token = open(token_path, encoding="utf-8").read().strip()
    except OSError:
        token = os.environ.get("DPR_PROXY_BRIDGE_TOKEN", "").strip()
    if not token:
        return ""
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read(65536).decode("utf-8"))
    except (OSError, ValueError, urllib.error.URLError):
        return ""
    proxy = data.get("proxy") if isinstance(data, dict) and data.get("ok") else ""
    return str(proxy or "").strip()
