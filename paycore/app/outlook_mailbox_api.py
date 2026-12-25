"""Outlook 收件箱 HTTP 接口：给一个邮箱，直接返回最新邮件的验证码。

用法：
    http://<host>:8790/mail?email=xxx@outlook.com          # 最近 10 封
    http://<host>:8790/code?email=xxx@outlook.com          # 自动抓最新验证码
    http://<host>:8790/list                                # 列出池内可用邮箱

数据源：/opt/paycore/data/outlook_available_4col.txt
        email----password----client_id----refresh_token

每次刷新会拿到新的 refresh_token，服务会把新值原子写回池文件，
避免 RT 滚动后失效。
"""
from __future__ import annotations

import io
import json
import os
import re
import threading
import time
from typing import Any

import requests
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse

POOL = "/opt/paycore/data/outlook_available_4col.txt"
GRAPH = "https://graph.microsoft.com/v1.0"
TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
SCOPE = "https://graph.microsoft.com/.default offline_access"
LOCK = threading.Lock()

app = FastAPI(title="Outlook Mailbox", docs_url="/docs")


def _load_pool() -> list[dict[str, str]]:
    out = []
    if not os.path.isfile(POOL):
        return out
    with io.open(POOL, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            p = line.split("----")
            if len(p) != 4:
                continue
            out.append({"email": p[0], "password": p[1],
                        "client_id": p[2], "refresh_token": p[3]})
    return out


def _save_pool(rows: list[dict[str, str]]) -> None:
    tmp = POOL + ".tmp"
    with io.open(tmp, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(f"{r['email']}----{r['password']}----"
                    f"{r['client_id']}----{r['refresh_token']}\n")
    os.replace(tmp, POOL)


def _find(email: str) -> dict[str, str] | None:
    low = email.lower()
    for r in _load_pool():
        if r["email"].lower() == low:
            return r
    return None


def _refresh(row: dict[str, str]) -> str:
    """用 refresh_token 换 access_token；RT 滚动则写回池文件。"""
    r = requests.post(TOKEN_URL,
                      data={"client_id": row["client_id"],
                            "grant_type": "refresh_token",
                            "refresh_token": row["refresh_token"],
                            "scope": SCOPE},
                      timeout=40)
    if r.status_code != 200:
        raise HTTPException(502, f"MS OAuth {r.status_code}: {r.text[:200]}")
    d = r.json() or {}
    at = d.get("access_token") or ""
    new_rt = d.get("refresh_token") or ""
    if not at:
        raise HTTPException(502, "MS 未返回 access_token")
    if new_rt and new_rt != row["refresh_token"]:
        with LOCK:
            rows = _load_pool()
            for x in rows:
                if x["email"].lower() == row["email"].lower():
                    x["refresh_token"] = new_rt
                    break
            _save_pool(rows)
    return at


def _messages(at: str, top: int = 10) -> list[dict[str, Any]]:
    r = requests.get(f"{GRAPH}/me/messages",
                     params={"$top": top,
                             "$select": "subject,from,receivedDateTime,bodyPreview",
                             "$orderby": "receivedDateTime desc"},
                     headers={"Authorization": "Bearer " + at}, timeout=40)
    if r.status_code != 200:
        raise HTTPException(502, f"Graph {r.status_code}: {r.text[:200]}")
    return (r.json() or {}).get("value") or []


CODE_PAT = re.compile(r"\b(\d{6})\b")


@app.get("/list")
def list_accounts(limit: int = Query(20, ge=1, le=200)):
    rows = _load_pool()
    return {"count": len(rows),
            "accounts": [{"email": r["email"], "password": r["password"]}
                         for r in rows[:limit]]}


@app.get("/mail")
def mail(email: str, top: int = Query(10, ge=1, le=50)):
    row = _find(email)
    if not row:
        raise HTTPException(404, "该邮箱不在池内")
    at = _refresh(row)
    msgs = _messages(at, top)
    return {"email": row["email"], "count": len(msgs),
            "messages": [{"subject": m.get("subject"),
                          "from": (m.get("from") or {}).get("emailAddress", {}).get("address"),
                          "received": m.get("receivedDateTime"),
                          "preview": m.get("bodyPreview")} for m in msgs]}


@app.get("/code")
def code(email: str, top: int = Query(5, ge=1, le=20)):
    """抓最近几封里的 6 位验证码。"""
    row = _find(email)
    if not row:
        raise HTTPException(404, "该邮箱不在池内")
    at = _refresh(row)
    msgs = _messages(at, top)
    for m in msgs:  # 已按时间倒序
        blob = f"{m.get('subject') or ''} {m.get('bodyPreview') or ''}"
        hit = CODE_PAT.findall(blob)
        if hit:
            return {"email": row["email"], "code": hit[0],
                    "subject": m.get("subject"),
                    "received": m.get("receivedDateTime")}
    return JSONResponse({"email": row["email"], "code": None,
                         "hint": f"最近 {len(msgs)} 封未找到 6 位数字",
                         "messages": [m.get("subject") for m in msgs]}, status_code=404)


@app.get("/health")
def health():
    return {"ok": True, "pool": POOL, "exists": os.path.isfile(POOL),
            "count": len(_load_pool()), "ts": int(time.time())}
