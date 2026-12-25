"""额度查询 CLI：stdin 收 JSON，stdout 出单行 JSON。

必须用 /opt/paycore/venv/bin/python 运行（依赖该环境的 playwright 与 app 模块）。
Outlook Register 以子进程方式调用，避免跨 venv 导入。
"""
from __future__ import annotations

import asyncio
import json
import sys

sys.path.insert(0, "/opt/paycore")

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001
    pass


def _collect(sess: str, org: str) -> dict:
    import requests

    from app import openai_credit as oc

    headers = oc.api_headers(sess, org)
    out: dict = {"ok": True}

    def get(name: str, url: str) -> dict:
        try:
            r = requests.get(url, headers=headers, timeout=30)
            if r.status_code != 200:
                out.setdefault("warnings", []).append(f"{name}: HTTP {r.status_code}")
                return {}
            return r.json() or {}
        except Exception as exc:  # noqa: BLE001
            out.setdefault("warnings", []).append(f"{name}: {type(exc).__name__}")
            return {}

    grants = get("credit_grants", "https://api.openai.com/v1/dashboard/billing/credit_grants")
    out["credit_granted"] = grants.get("total_granted")
    out["credit_used"] = grants.get("total_used")
    out["credit_available"] = grants.get("total_available")
    out["credit_paid"] = grants.get("total_paid_available")

    sub = get("subscription", "https://api.openai.com/v1/dashboard/billing/subscription")
    plan = sub.get("plan") or {}
    out["plan_id"] = plan.get("id") or ""
    out["plan_title"] = plan.get("title") or ""
    out["hard_limit_usd"] = sub.get("system_hard_limit_usd")
    out["has_payment_method"] = sub.get("has_payment_method")

    wallet = get("wallet", "https://api.openai.com/v1/dashboard/billing/wallet")
    out["wallet_balance"] = wallet.get("balance")
    out["wallet_currency"] = wallet.get("currency")

    proj = ""
    try:
        proj = oc.ensure_project(sess, org)
    except Exception:  # noqa: BLE001
        pass
    out["project_id"] = proj

    if proj:
        keys = get(
            "api_keys",
            f"https://api.openai.com/dashboard/organizations/{org}/projects/{proj}/api_keys",
        )
        items = keys.get("data") or []
        out["api_key_count"] = len(items)
        out["api_keys"] = [
            {
                "id": k.get("id"),
                "name": k.get("name"),
                "created_at": k.get("created_at"),
                "last_used_at": k.get("last_used_at"),
                "redacted": k.get("redacted_value") or k.get("sensitive_id") or "",
            }
            for k in items[:50]
        ]
    return out


def main() -> int:
    raw = sys.stdin.read()
    try:
        job = json.loads(raw) if raw.strip() else {}
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": f"JSON 解析失败: {exc}"}, ensure_ascii=False))
        return 1

    from app import openai_credit as oc

    def log(*a):
        print(*a, file=sys.stderr, flush=True)

    try:
        who = asyncio.run(
            oc.login(
                str(job.get("email") or ""),
                str(job.get("password") or ""),
                str(job.get("totp_secret") or ""),
                proxy=str(job.get("proxy") or ""),
                log=log,
            )
        )
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": f"登录失败: {type(exc).__name__}: {exc}"},
                         ensure_ascii=False))
        return 1

    try:
        result = _collect(who["sess"], who["org"])
        result["org"] = who["org"]
        result["email"] = job.get("email")
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    print(json.dumps(result, ensure_ascii=False, default=str))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
