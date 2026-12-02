"""Tes shim CONNECT-rewrite MASQUE: rewrite target + relay nyata."""
import json
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "warp-proxy"))
import masque_shim  # noqa: E402


class TestShimPure(unittest.TestCase):
    def test_rewrite_only_connect_uri_host(self):
        self.assertEqual(
            masque_shim.rewrite_target("cloudflareaccess.com", 443,
                                       "162.159.198.2"),
            ("162.159.198.2", 443))
        self.assertEqual(
            masque_shim.rewrite_target("example.com", 443, "162.159.198.2"),
            ("example.com", 443))
        self.assertEqual(
            masque_shim.rewrite_target("cloudflareaccess.com", 443, ""),
            ("cloudflareaccess.com", 443))

    def test_parse_connect(self):
        self.assertEqual(
            masque_shim.parse_connect(
                b"CONNECT cloudflareaccess.com:443 HTTP/1.1\r\n\r\n"),
            ("cloudflareaccess.com", 443))
        self.assertEqual(masque_shim.parse_connect(b"GET / HTTP/1.1\r\n\r\n"),
                         (None, None))

    def test_endpoint_from_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "config.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"endpoint_h2_v4": "162.159.198.2",
                           "endpoint_v4": "162.159.198.1"}, f)
            self.assertEqual(masque_shim.endpoint_ip_from_config(p),
                             "162.159.198.2")
            self.assertEqual(
                masque_shim.endpoint_ip_from_config("/nonexistent"), "")

    def test_parse_upstream(self):
        self.assertEqual(masque_shim.parse_upstream("http://proxy:3128"),
                         ("proxy", 3128))
        self.assertEqual(masque_shim.parse_upstream("proxy:8080"),
                         ("proxy", 8080))


class TestShimRelay(unittest.TestCase):
    """Real shim: a CONNECT to cloudflareaccess.com must be forwarded
    upstream as CONNECT 162.159.198.2:443, then the byte relay runs."""

    def test_relay_rewrites_and_tunnels(self):
        seen = {}

        # Target echo server (berperan endpoint MASQUE).
        echo = socket.socket()
        echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo.bind(("127.0.0.1", 0))
        echo.listen(1)
        echo_port = echo.getsockname()[1]

        def echo_loop():
            conn, _ = echo.accept()
            data = conn.recv(4096)
            conn.sendall(b"echo:" + data)
            conn.close()

        threading.Thread(target=echo_loop, daemon=True).start()

        # Upstream proxy mock: catat CONNECT, sambungkan ke echo.
        up = socket.socket()
        up.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        up.bind(("127.0.0.1", 0))
        up.listen(1)
        up_port = up.getsockname()[1]

        def up_loop():
            conn, _ = up.accept()
            head = b""
            while b"\r\n\r\n" not in head:
                head += conn.recv(4096)
            seen["connect"] = head.split(b"\r\n")[0].decode()
            target = socket.create_connection(("127.0.0.1", echo_port))
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            rest = head.split(b"\r\n\r\n", 1)[1]
            if rest:
                target.sendall(rest)
            t = threading.Thread(target=masque_shim._relay,
                                 args=(conn, target), daemon=True)
            t.start()
            masque_shim._relay(target, conn)
            conn.close()
            target.close()

        threading.Thread(target=up_loop, daemon=True).start()

        # Shim with a config endpoint of 162.159.198.2.
        tmp = tempfile.mkdtemp()
        cfg = os.path.join(tmp, "config.json")
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"endpoint_h2_v4": "162.159.198.2"}, f)
        shim = socket.socket()
        shim.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        shim.bind(("127.0.0.1", 0))
        shim.listen(1)
        shim_port = shim.getsockname()[1]

        def shim_loop():
            conn, _ = shim.accept()
            masque_shim.handle_client(conn, "127.0.0.1", up_port, cfg)

        threading.Thread(target=shim_loop, daemon=True).start()

        client = socket.create_connection(("127.0.0.1", shim_port),
                                          timeout=10)
        client.sendall(b"CONNECT cloudflareaccess.com:443 HTTP/1.1\r\n"
                       b"Host: cloudflareaccess.com:443\r\n\r\n")
        resp = b""
        while b"\r\n\r\n" not in resp:
            resp += client.recv(4096)
        self.assertIn(b"200", resp.split(b"\r\n")[0])
        client.sendall(b"ping")
        got = client.recv(4096)
        self.assertEqual(got, b"echo:ping")
        self.assertEqual(seen["connect"],
                         "CONNECT 162.159.198.2:443 HTTP/1.1")
        client.close()
        echo.close()
        up.close()
        shim.close()


if __name__ == "__main__":
    unittest.main()
