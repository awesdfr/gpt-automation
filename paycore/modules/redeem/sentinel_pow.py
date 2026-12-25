#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""纯算法生成 sentinel requirements token (p) —— 零浏览器、无需密钥。

已逆向确认（SDK 20260810913b，实测捕获验证）：
    p = "gAAAAAB" + base64url_nopad? NO —— base64(JSON(config)) + "~S"
    实际 = "gAAAAAB" + btoa(JSON.stringify(config)) + "~S"
    config[3]  = attempt 序号（PoW 搜索变量）
    config[9]  = elapsed ms
    PoW: h = FNV-1a32(b64, off=2166136261, prime=16777619) + murmur3 fmix32
         hex(h)[:len(difficulty)] <= difficulty  （字典序比较）

用法:
    python sentinel_pow.py --template sentinel_headers.json --diff 3f
    # 输出: 新 requirements token (p)，可直接作为 {"p": <p>} 调 /backend-api/sentinel/req
    # --verify 模式: 用模板中已捕获 p 的 cfg 重建，验证算法一致
"""
import argparse
import base64
import json
import os
import sys
import time
from datetime import datetime


# ---------- SDK 算法（纯 Python 复现） ----------

def fmix32(x: int) -> int:
    x &= 0xFFFFFFFF
    x ^= x >> 16
    x = (x * 2246822507) & 0xFFFFFFFF
    x ^= x >> 13
    x = (x * 3266489909) & 0xFFFFFFFF
    x ^= x >> 16
    return x


def pow_hash(s: str) -> str:
    """FNV-1a 32bit + murmur3 finalizer → 8 位小写 hex。"""
    h = 2166136261
    for ch in s:
        h ^= ord(ch)
        h = (h * 16777619) & 0xFFFFFFFF
    return format(fmix32(h), '08x')


def b64json(o) -> str:
    """SDK 的 _(): btoa(JSON.stringify(o))，压缩格式、utf-8。"""
    j = json.dumps(o, separators=(',', ':'), ensure_ascii=False)
    return base64.b64encode(j.encode('utf-8')).decode()


def build_p(cfg: list, diff: str, max_attempts: int = 500000) -> tuple:
    """按 SDK _generateAnswerSync 暴力搜 attempt，返回 (p, attempt, hash)。"""
    start = time.perf_counter()
    for att in range(max_attempts):
        c = list(cfg)
        c[3] = att
        c[9] = int(round((time.perf_counter() - start) * 1000)) + 1
        b = b64json(c)
        h = pow_hash(b)
        if h[:len(diff)] <= diff:
            return "gAAAAAB" + b + "~S", att, h
    return "", -1, ""


def decode_p(p: str):
    """解析已捕获 p → (cfg, b64)。"""
    if not (p.startswith('gAAAAAB') and p.endswith('~S')):
        raise ValueError("p 必须以 gAAAAAB 开头、~S 结尾")
    b = p[7:-2]
    cfg = json.loads(base64.b64decode(b + '=' * (-len(b) % 4)))
    return cfg, b


def new_cfg_from_template(tpl: list) -> list:
    """以捕获 cfg 为模板，重建"活的" config（替换时间敏感/随机字段）。"""
    c = list(tpl)
    # [1] date: "Tue Aug 25 2026 13:24:34 GMT+0800 (Philippine Standard Time)"
    now = datetime.now()
    tz = time.strftime("%Z")
    c[1] = now.strftime("%a %b %d %Y %H:%M:%S") + f" GMT{time.strftime('%z')} ({tz})"
    # [9] elapsed: PoW 时自动重算; [13] performance.now() 相对值
    c[13] = round(time.perf_counter() * 1000, 1)
    c[17] = time.time() * 1000  # timeOrigin（ms 时间戳）
    return c


def default_cfg(ua: str, device_id: str, version: str = "prod-05e15ce020ae32b10bcc0042da44e5a3853ae67c") -> list:
    """内置 cfg 模板（SDK getConfig 形态，无捕获可用；2026-08-25 实测 checkout 接受）。
    字段与 SDK 一一对应: 0 screen 和 / 1 date / 2 jsHeapSizeLimit / 3 attempt / 4 UA /
    5 script src / 6 data-build / 7 lang / 8 langs / 9 elapsed / 10-12 随机键 /
    13 perf.now / 14 sid / 15 search / 16 hardwareConcurrency / 17 timeOrigin / 18-24 标志位。
    """
    import random
    return [2400, "", 4395630592, 0, ua,
            "https://chatgpt.com/backend-api/sentinel/sdk.js", version,
            "en-US", "en-US,en", 0,
            "vendorSub", "__reactResources$%08x" % int(random.random() * 1e8), "opener",
            10150.0, device_id, "", 12, 1787635463944.2,
            0, 0, 0, 0, 0, 0, 0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--template", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                       "sentinel_headers.json"),
                    help="captured sentinel_headers.json（提供 cfg 模板）")
    ap.add_argument("--diff", default="3f", help="difficulty 前缀（字符串比较）")
    ap.add_argument("--max-attempts", type=int, default=500000)
    ap.add_argument("--verify", action="store_true",
                    help="用模板中捕获 p 重建，验证生成器与捕获完全一致（自测）")
    args = ap.parse_args()

    d = json.load(open(args.template, encoding="utf-8"))
    tok = json.loads(d["headers"]["openai-sentinel-token"])
    cap_p = tok.get("p", "")
    cfg, cap_b = decode_p(cap_p)
    print(f"[template] captured p: attempt={cfg[3]} elapsed={cfg[9]} len={len(cap_p)}")

    if args.verify:
        # 用捕获 cfg 原样重建（attempt/elapsed 不动）→ b64 应与捕获一致
        b = b64json(cfg)
        print(f"[verify] rebuilt b64 == captured: {b == cap_b}")
        h = pow_hash(b)
        print(f"[verify] hash={h}  hex[:2]={h[:2]}  diff 候选比较:")
        for diff in ["3", "3f", "3f3"]:
            print(f"    diff={diff!r}  satisfy={h[:len(diff)] <= diff}")
        # 反推 attempt 空间：0..20 哪些满足
        hits = []
        for att in range(0, 20):
            c = list(cfg)
            c[3] = att
            hh = pow_hash(b64json(c))
            if hh[:len(args.diff)] <= args.diff:
                hits.append(att)
        print(f"[verify] diff={args.diff!r}: attempts 满足={hits} (捕获实际={cfg[3]})")
        return 0

    tpl = new_cfg_from_template(cfg)
    tpl[14] = ""  # sid 可留空（或复用捕获值；服务端暂未知）
    print(f"[gen] difficulty={args.diff!r} max_attempts={args.max_attempts}")
    p, att, h = build_p(tpl, args.diff, args.max_attempts)
    if not p:
        print("[!] 未找到满足 PoW 的 attempt")
        return 1
    print(f"[gen] attempt={att} hash={h} p_len={len(p)}")
    print(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
