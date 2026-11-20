#!/usr/bin/env python3
"""
Local Dual-Stack HTTP CONNECT Egress Forwarder inside the `opencode` container.

Binds strictly to loopback:
  - 127.0.0.1:18884 -> forces outbound TCP via AF_INET  (Direct Host IPv4)
  - 127.0.0.1:18886 -> forces outbound TCP via AF_INET6 (Direct Host IPv6)

Why this exists:
  On dual-stack networks, Happy Eyeballs (RFC 8305) pins Bun/OpenCode to whichever
  address family has slightly lower RTT (often IPv6). When that single family hits a
  per-IP/subnet rate or quota cap on `opencode.ai`, the other native host family
  (e.g. IPv4) still has an independent quota at low native latency without touching
  third-party public proxies. Binding deterministic family-pinned loopback forwarders
  lets Batitong verify and route across Direct-IPv4, Direct-IPv6, operator proxies,
  and verified public proxies uniformly.

Security:
  - Loopback-only listener (`127.0.0.1`).
  - Only permits `CONNECT <host>:443` (or `:80`) to globally routable public IPs
    (`ip_address.is_global == True`), preventing loopback/RFC1918 SSRF abuse.
"""
from __future__ import annotations

import ipaddress
import os
import select
import signal
import socket
import sys
import threading

PID_FILE = "/var/run/opencode-egress.pid"
LISTENERS = (
    (18884, socket.AF_INET, "direct-ipv4"),
    (18886, socket.AF_INET6, "direct-ipv6"),
)


def _already_running() -> bool:
    if not os.path.isfile(PID_FILE):
        return False
    try:
        pid = int(open(PID_FILE, encoding="utf-8").read().strip())
        os.kill(pid, 0)
        with socket.create_connection(("127.0.0.1", 18884), timeout=0.5):
            return True
    except Exception:
        return False


def _pump_bidirectional(client: socket.socket, upstream: socket.socket) -> None:
    socks = [client, upstream]
    try:
        while True:
            readable, _, exceptional = select.select(socks, [], socks, 300.0)
            if exceptional or not readable:
                break
            for s in readable:
                data = s.recv(65536)
                if not data:
                    return
                peer = upstream if s is client else client
                peer.sendall(data)
    except Exception:
        pass
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass


def _handle_client(client: socket.socket, family: socket.AddressFamily) -> None:
    upstream: socket.socket | None = None
    try:
        client.settimeout(10.0)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = client.recv(2048)
            if not chunk:
                client.close()
                return
            buf += chunk
        req_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = req_line.split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT" or ":" not in parts[1]:
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            client.close()
            return
        host, port_s = parts[1].rsplit(":", 1)
        host = host.strip("[]")
        port = int(port_s)
        if port not in (80, 443):
            client.sendall(b"HTTP/1.1 403 Forbidden Port\r\nConnection: close\r\n\r\n")
            client.close()
            return

        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
        target_sa = None
        target_af = family
        target_proto = 0
        for af, _socktype, proto, _, sa in infos:
            ip_obj = ipaddress.ip_address(sa[0].split("%", 1)[0])
            if ip_obj.is_global:
                target_af, target_proto, target_sa = af, proto, sa
                break
        if target_sa is None:
            client.sendall(b"HTTP/1.1 502 No Global Address\r\nConnection: close\r\n\r\n")
            client.close()
            return

        upstream = socket.socket(target_af, socket.SOCK_STREAM, target_proto)
        upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        upstream.settimeout(12.0)
        upstream.connect(target_sa)
        upstream.settimeout(None)
        client.settimeout(None)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        _pump_bidirectional(client, upstream)
    except Exception:
        try:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
        except Exception:
            pass
        try:
            client.close()
        except Exception:
            pass
        if upstream is not None:
            try:
                upstream.close()
            except Exception:
                pass


def _serve_port(port: int, family: socket.AddressFamily) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    while True:
        try:
            client, _ = srv.accept()
            threading.Thread(
                target=_handle_client, args=(client, family), daemon=True
            ).start()
        except Exception:
            continue


def main() -> int:
    if _already_running():
        return 0
    if "--daemon" in sys.argv:
        pid = os.fork()
        if pid > 0:
            return 0
        os.setsid()
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(devnull, fd)
        if devnull > 2:
            os.close(devnull)

    with open(PID_FILE, "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    threads = []
    for port, fam, _label in LISTENERS:
        t = threading.Thread(target=_serve_port, args=(port, fam), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
