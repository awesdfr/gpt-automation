#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""微型 HTTP 转发代理: 本地无认证 -> 上游(带 Proxy-Authorization)。解决 headless Chrome 代理认证。

上游主机/账号/密码全部经环境变量注入；仓库内不含任何供应商凭据：
  MINI_PROXY_UPSTREAM_HOST/PORT/USER/PASS，可选 MINI_PROXY_BIND_HOST/PORT
"""
import base64
import os
import socket
import threading
import sys
import re

LISTEN = (os.environ.get("MINI_PROXY_BIND_HOST", "127.0.0.1"),
          int(os.environ.get("MINI_PROXY_BIND_PORT", "8899")))
UPSTREAM = (os.environ.get("MINI_PROXY_UPSTREAM_HOST", ""),
            int(os.environ.get("MINI_PROXY_UPSTREAM_PORT", "0") or 0))
AUTH_USER = os.environ.get("MINI_PROXY_UPSTREAM_USER", "")
AUTH_PASS = os.environ.get("MINI_PROXY_UPSTREAM_PASS", "")
if not (UPSTREAM[0] and UPSTREAM[1] and AUTH_USER and AUTH_PASS):
    sys.exit("缺少上游代理配置: MINI_PROXY_UPSTREAM_HOST/PORT/USER/PASS")

import time
_session = "fwd" + str(int(time.time()))
AUTH_USER = AUTH_USER.format(s=_session)
AUTH = base64.b64encode(f"{AUTH_USER}:{AUTH_PASS}".encode()).decode()
print(f"[mini] 本地 {LISTEN[1]} -> {UPSTREAM[0]}", flush=True)


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except Exception:
        pass
    finally:
        try:
            a.close()
        except Exception:
            pass
        try:
            b.close()
        except Exception:
            pass


def handle(conn, addr):
    try:
        conn.settimeout(60)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
        if not data:
            conn.close()
            return
        head = data.decode("latin1")
        m = re.match(r"^([A-Z]+) ([^ ]+) HTTP/1\.[01]", head)
        if not m:
            conn.close()
            return
        method, target = m.group(1), m.group(2)
        if method == "CONNECT":
            host, _, port = target.partition(":")
            port = int(port or 443)
            up = socket.create_connection(UPSTREAM, timeout=30)
            up.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                       f"Proxy-Authorization: Basic {AUTH}\r\n\r\n".encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                resp += up.recv(4096)
            if b" 200 " not in resp.split(b"\r\n")[0]:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                conn.close()
                up.close()
                return
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            threading.Thread(target=pipe, args=(conn, up), daemon=True).start()
            pipe(up, conn)
        else:
            # 普通 HTTP 请求: 转发绝对 URL
            up = socket.create_connection(UPSTREAM, timeout=30)
            first, _, rest = data.partition(b"\r\n")
            # 去掉原 proxy 头, 加认证
            lines = [l for l in rest.split(b"\r\n") if not l.lower().startswith(b"proxy-authorization")]
            newdata = first + b"\r\n" + b"\r\n".join(lines) + b"\r\nProxy-Authorization: Basic " + AUTH.encode() + b"\r\n\r\n"
            up.sendall(newdata)
            threading.Thread(target=pipe, args=(conn, up), daemon=True).start()
            pipe(up, conn)
    except Exception as e:
        print(f"[mini] err {e}", flush=True)
        try:
            conn.close()
        except Exception:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(64)
    print(f"[mini] listening {LISTEN[0]}:{LISTEN[1]}", flush=True)
    while True:
        c, a = srv.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()


if __name__ == "__main__":
    main()
