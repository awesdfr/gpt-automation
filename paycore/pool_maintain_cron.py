#!/usr/bin/env python3
"""定时池维护：探测失效账号 +（可选）缺口补号。

供 cron 调用。auto_maintain 关闭时直接退出。

补号默认关闭（settings: pool_auto_refill=0）。原因：探测一次就是对账号做一次
完整重登（新设备指纹 + 新出口 + 邮箱 OTP），而对刚注册的账号频繁重登本身就是
风险动作；且注册链路成功率不到一半，缺口一出现就补号会把邮箱素材白烧掉
（实测 56 → 1）。需要补号时由人在控制台点「维护并补号」。
"""
import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8788"


def post(path, body):
    req = urllib.request.Request(
        BASE + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=60) as r:
        return json.loads(r.read().decode())


def main() -> int:
    st = get("/api/pool/status")
    if not st.get("auto_maintain"):
        print("auto_maintain 关闭，跳过")
        return 0

    refill = False
    try:
        cfg = (get("/api/pool/config") or {}).get("config") or {}
        refill = str(cfg.get("pool_auto_refill", "0")) == "1"
    except Exception as exc:  # noqa: BLE001
        print("读池配置失败，按不补号处理: %s" % exc)

    print("目标 %s / 可用 %s / 缺口 %s / 邮箱 %s / 补号 %s"
          % (st.get("target"), st.get("usable"), st.get("gap"),
             st.get("email_available"), "开" if refill else "关"))
    res = post("/api/pool/maintain", {"refill": refill, "driver": "cloak"})
    print("已触发维护:", res)
    return 0


if __name__ == "__main__":
    sys.exit(main())
