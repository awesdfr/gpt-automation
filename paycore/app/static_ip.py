#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""静态 socks5 专用通道：注册时给每个账号分配固定出口，账号与 IP 一对一绑定。

为什么单独一层：

* 动态住宅池（ProxyGateway）每次提取 IP 都会变，注册流程里邮箱、OAuth、建号分属
  不同请求，中途换 IP 是封号主因之一。静态 socks5 是固定出口，天然粘性。
* 默认用 `socks5h` 而不是 `socks5`：前者让域名在代理端解析，避免本机 DNS
  泄漏真实出口，也避免「DNS 解析到的 IP 与实际出口不一致」。
* 分配策略取「已绑定账号数最少」的那个，同数时按池内顺序，保证长期均匀，
  不会把新账号持续压在同一个 IP 上。

池子来源两处，文件优先：

1. `settings.static_ip_file` 指向的文件，每行一条（适合大量、也适合放凭据）；
2. `settings.static_ip_pool` 文本，用分号或换行分隔（适合少量临时粘贴）。

单行支持这几种写法，都能正常解析：

    socks5://user:pass@1.2.3.4:1080
    socks5h://user:pass@1.2.3.4:1080
    user:pass@1.2.3.4:1080
    1.2.3.4:1080:user:pass
    1.2.3.4:1080
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote

DEFAULT_SCHEME = "socks5h"
ALLOWED_SCHEMES = ("socks5h", "socks5")


@dataclass(frozen=True)
class StaticProxy:
    host: str
    port: int
    username: str = ""
    password: str = ""
    scheme: str = DEFAULT_SCHEME
    # 出口所属国家（ISO 代码，来自 proxies.country）。支付要求账单国家与
    # 出口国家一致，所以分配时必须按它过滤，不能只按绑定数挑。
    country: str = ""

    @property
    def key(self) -> str:
        """池内去重与统计绑定数用的稳定标识（不含密码）。"""
        return f"{self.host}:{self.port}"

    @property
    def url(self) -> str:
        auth = ""
        if self.username:
            auth = f"{quote(self.username, safe='')}:{quote(self.password, safe='')}@"
        return f"{self.scheme}://{auth}{self.host}:{self.port}"

    @property
    def masked(self) -> str:
        """日志与界面展示用，绝不暴露密码。"""
        auth = f"{self.username}:***@" if self.username else ""
        return f"{self.scheme}://{auth}{self.host}:{self.port}"


def _normalize_scheme(scheme: str) -> str:
    value = (scheme or "").strip().lower().rstrip(":")
    return value if value in ALLOWED_SCHEMES else DEFAULT_SCHEME


def parse_line(raw: str, scheme: str = DEFAULT_SCHEME) -> StaticProxy | None:
    """解析一条池记录；无法识别返回 None（由调用方计入 skipped）。"""
    line = (raw or "").strip()
    if not line or line.startswith("#"):
        return None
    scheme = _normalize_scheme(scheme)

    # 带协议的写法：socks5://... 或 socks5h://...
    m = re.match(r"^(?P<scheme>[a-zA-Z0-9]+)://(?P<rest>.+)$", line)
    if m:
        scheme = _normalize_scheme(m.group("scheme"))
        line = m.group("rest")

    user = password = ""
    if "@" in line:
        auth, _, line = line.rpartition("@")
        if ":" in auth:
            user, _, password = auth.partition(":")
        else:
            user = auth

    parts = line.split(":")
    if len(parts) == 2:
        host, port_text = parts
    elif len(parts) >= 4:            # host:port:user:pass（密码允许含冒号）
        host, port_text = parts[0], parts[1]
        user, password = parts[2], ":".join(parts[3:])
    else:
        return None

    host = host.strip().strip("[]")
    if not host:
        return None
    try:
        port = int(port_text)
    except (TypeError, ValueError):
        return None
    if not (0 < port < 65536):
        return None
    # 解析时解码、构造 URL 时编码，保证来回一趟不变形（否则 %40 会被二次编码成 %2540）
    return StaticProxy(host=host, port=port, username=unquote(user.strip()),
                       password=unquote(password.strip()), scheme=scheme)


def parse_pool(text: str, scheme: str = DEFAULT_SCHEME) -> tuple[list[StaticProxy], int]:
    """返回 (去重后的代理列表, 无法解析的行数)。"""
    seen: set[str] = set()
    out: list[StaticProxy] = []
    bad = 0
    for chunk in re.split(r"[;\n\r]+", text or ""):
        entry = parse_line(chunk, scheme)
        if entry is None:
            if (chunk or "").strip() and not chunk.strip().startswith("#"):
                bad += 1
            continue
        if entry.key in seen:
            continue
        seen.add(entry.key)
        out.append(entry)
    return out, bad


def load_pool(settings: dict[str, str]) -> tuple[list[StaticProxy], int, str]:
    """返回 (池, 解析失败行数, 池来源描述)。文件优先于文本。"""
    scheme = settings.get("static_ip_scheme", DEFAULT_SCHEME)
    file_path = (settings.get("static_ip_file") or "").strip()
    if file_path:
        try:
            text = Path(file_path).expanduser().read_text(encoding="utf-8", errors="replace")
            entries, bad = parse_pool(text, scheme)
            return entries, bad, f"file:{file_path}"
        except OSError as exc:
            return [], 0, f"file:{file_path}（读取失败: {exc}）"
    entries, bad = parse_pool(settings.get("static_ip_pool", ""), scheme)
    return entries, bad, "settings"


def enabled(settings: dict[str, str]) -> bool:
    return (settings.get("static_ip_enabled", "0") or "0").strip() == "1"


def allocate(settings: dict[str, str], usage: dict[str, int] | None = None,
             exclude: set[str] | None = None,
             extra_entries: list["StaticProxy"] | None = None,
             exclusive: bool = False,
             country: str = "") -> tuple[StaticProxy | None, str]:
    """按「已绑定账号数最少」挑一个；返回 (代理, 说明)。

    settings 里的池（文件/文本）与 extra_entries（出口代理页手动添加的静态记录）
    合并成一个池。extra 优先参与排序，因为它们是人明确加进来的固定出口。

    exclusive=True 时不复用：只从「从未绑定过账号」的出口里挑，挑不到就返回 None。
    专线语义就该如此——一条静态 IP 服务一个账号，用掉即从可用集里消失，
    避免同一个 IP 被两个账号共用而暴露关联。
    """
    entries, bad, source = load_pool(settings)
    if extra_entries:
        # 出口代理页手动添加的固定出口优先于文本框里的同名条目
        merged: dict[str, StaticProxy] = {e.key: e for e in extra_entries}
        for e in entries:
            merged.setdefault(e.key, e)
        entries = list(merged.values())
        source = f"{source} + 出口代理页({len(extra_entries)})"
    if not entries:
        return None, f"静态池为空（来源 {source}）"
    # 指定国家时必须精确匹配：支付要求账单国家与出口国家一致，
    # 退而求其次用别国的 IP 会让上游直接拒（upgrade_preview 就是这么失败的）。
    want = str(country or "").strip().upper()
    if want and want != "AUTO":
        matched = [e for e in entries if str(getattr(e, "country", "") or "").upper() == want]
        if not matched:
            known = sorted({str(getattr(e, "country", "") or "?").upper() for e in entries})
            return None, (f"静态池里没有 {want} 的出口（现有国家：{'/'.join(known)}）；"
                          f"请到「出口代理」页补充该国静态 IP")
        entries = matched
        source = f"{source} [国家 {want}]"
    usage = usage or {}
    exclude = exclude or set()
    if exclusive:
        candidates = [e for e in entries
                      if usage.get(e.key, 0) == 0 and e.key not in exclude]
        if not candidates:
            return None, (f"静态池里 {len(entries)} 条出口都已分配过；专线不复用，"
                          f"请补充新的静态 IP")
    else:
        candidates = [e for e in entries if e.key not in exclude] or entries
    # 用位置字典排序，不依赖 dataclass 相等（池内对象每次 load 都是新实例）
    order = {entry.key: idx for idx, entry in enumerate(entries)}
    candidates.sort(key=lambda e: (usage.get(e.key, 0), order.get(e.key, len(entries))))
    picked = candidates[0]
    note = f"{picked.masked}（已绑 {usage.get(picked.key, 0)} 个）"
    if bad:
        note += f"，池内另有 {bad} 行无法解析"
    return picked, note


def pool_status(settings: dict[str, str], usage: dict[str, int] | None = None) -> dict:
    """给控制台看的池概况，不含密码。"""
    entries, bad, source = load_pool(settings)
    usage = usage or {}
    return {
        "enabled": enabled(settings),
        "scheme": _normalize_scheme(settings.get("static_ip_scheme", DEFAULT_SCHEME)),
        "source": source,
        "total": len(entries),
        "unparsed_lines": bad,
        "bound_total": sum(usage.values()),
        "items": [
            {"key": e.key, "masked": e.masked, "bound": usage.get(e.key, 0)}
            for e in entries
        ],
    }
