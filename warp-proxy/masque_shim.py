#!/usr/bin/env python3
"""CONNECT-rewrite shim for usque MASQUE behind an upstream HTTP proxy.

Why this exists (proven in the Muse VM, 2026-12-01): usque's HTTP/2
path honours HTTPS_PROXY via http.ProxyFromEnvironment. With a proxy,
the transport CONNECTs to the connect-URI authority
(cloudflareaccess.com:443); the proxy resolves that hostname to a
regular Cloudflare Access backend, not the MASQUE endpoint
(162.159.198.2), so usque's endpoint public-key pinning fails
("remote endpoint has a different public key"). Rewriting the CONNECT
target to the endpoint IP from the usque config makes TLS+pinning
talk to the real MASQUE endpoint; warp=on then verifies.

Only needed when MASQUE_UPSTREAM_PROXY is set (networks that force an
HTTP proxy). Without an upstream proxy usque dials the endpoint
directly and this shim must not run.

Binds 127.0.0.1 only. The endpoint IP is re-read from the usque
config on every CONNECT so a hop (new registration, possibly new
endpoint) needs no shim restart.
"""

import json
import os
import socket
import sys
import threading

REWRITE_HOSTS = {"cloudflareaccess.com"}
MAX_HEADER = 65536


def endpoint_ip_from_config(path):
    """MASQUE endpoint IPv4 from a usque config.json ('' if unknown)."""
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return ""
    for key in ("endpoint_h2_v4", "endpoint_v4"):
        val = str(cfg.get(key) or "").strip()
        if val:
            return val
    return ""


def rewrite_target(host, port, endpoint_ip):
    """CONNECT target after rewrite; unchanged unless host is the
    MASQUE connect-URI authority and we know the endpoint IP."""
    if endpoint_ip and host.lower() in REWRITE_HOSTS:
        return endpoint_ip, port
    return host, port


def parse_connect(head):
    """(host, port) from an HTTP CONNECT request head, else (None, None)."""
    try:
        line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            return None, None
        target = parts[1]
        if target.startswith("["):
            host, _, rest = target[1:].partition("]")
            port = int(rest.lstrip(":") or 443)
            return host, port
        host, _, port_s = target.rpartition(":")
        return host, int(port_s or 443)
    except (ValueError, UnicodeDecodeError):
        return None, None


def _relay(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (a, b):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle_client(client, upstream_host, upstream_port, config_path):
    upstream = None
    try:
        head = b""
        while b"\r\n\r\n" not in head and len(head) < MAX_HEADER:
            chunk = client.recv(4096)
            if not chunk:
                return
            head += chunk
        host, port = parse_connect(head)
        if host is None:
            client.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        new_host, new_port = rewrite_target(
            host, port, endpoint_ip_from_config(config_path))
        upstream = socket.create_connection(
            (upstream_host, upstream_port), timeout=30)
        upstream.sendall(
            f"CONNECT {new_host}:{new_port} HTTP/1.1\r\n"
            f"Host: {new_host}:{new_port}\r\n\r\n".encode("latin-1"))
        resp = b""
        while b"\r\n\r\n" not in resp and len(resp) < MAX_HEADER:
            chunk = upstream.recv(4096)
            if not chunk:
                break
            resp += chunk
        if b" 200" not in resp.split(b"\r\n", 1)[0]:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        # Bytes already read past the CONNECT head belong to the tunnel.
        rest = head.split(b"\r\n\r\n", 1)[1]
        if rest:
            upstream.sendall(rest)
        rest_up = resp.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in resp else b""
        if rest_up:
            client.sendall(rest_up)
        t = threading.Thread(target=_relay, args=(client, upstream),
                             daemon=True)
        t.start()
        _relay(upstream, client)
        t.join(timeout=5)
    except OSError:
        pass
    finally:
        for sock in (client, upstream):
            if sock is None:
                continue
            try:
                sock.close()
            except OSError:
                pass


def parse_upstream(url):
    """(host, port) from http://host:port[/] (no auth support)."""
    u = url.strip()
    for scheme in ("http://", "https://"):
        if u.lower().startswith(scheme):
            u = u[len(scheme):]
            break
    u = u.split("/", 1)[0]
    if "@" in u:
        u = u.rsplit("@", 1)[1]
    host, _, port_s = u.rpartition(":")
    return host, int(port_s or 3128)


def main():
    upstream_url = os.environ.get("MASQUE_UPSTREAM_PROXY", "").strip()
    if not upstream_url:
        print("masque_shim: MASQUE_UPSTREAM_PROXY kosong, keluar",
              file=sys.stderr)
        return 2
    upstream_host, upstream_port = parse_upstream(upstream_url)
    port = int(os.environ.get("MASQUE_SHIM_PORT", "18081"))
    _state_base = os.environ.get("OC_PROXYHOP_STATE_DIR", "").strip()
    _warp_state = os.environ.get("WARP_STATE_DIR") or (
        os.path.join(_state_base, "warp") if _state_base
        else "/var/lib/ocproxyhop/warp")
    config_path = os.environ.get(
        "MASQUE_CONFIG",
        os.path.join(_warp_state, "masque", "config.json"))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    print(f"masque_shim: 127.0.0.1:{port} -> upstream "
          f"{upstream_host}:{upstream_port}, config {config_path}",
          flush=True)
    while True:
        client, _ = srv.accept()
        threading.Thread(
            target=handle_client,
            args=(client, upstream_host, upstream_port, config_path),
            daemon=True).start()


if __name__ == "__main__":
    raise SystemExit(main())
