"""Bare hosts get a scheme, explicit URLs are left alone."""

from __future__ import annotations

import http.server
import socket
import sys
import threading
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc import target  # noqa: E402
from poc.target import TargetError  # noqa: E402


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_HEAD = do_GET


def dead_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class NormalizeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_bare_host_falls_back_to_http(self):
        url, how = target.normalize(f"127.0.0.1:{self.port}", timeout=2.0)
        self.assertEqual(how, "http")
        self.assertEqual(url, f"http://127.0.0.1:{self.port}/")

    def test_path_is_kept(self):
        url, _ = target.normalize(f"127.0.0.1:{self.port}/admin", timeout=2.0)
        self.assertTrue(url.endswith("/admin"))

    def test_explicit_scheme_is_untouched(self):
        url, how = target.normalize("https://example.invalid/x")
        self.assertEqual(how, "explicit")
        self.assertEqual(url, "https://example.invalid/x")

    def test_empty_target_is_reported(self):
        with self.assertRaises(TargetError):
            target.normalize("   ")

    def test_dead_port_is_reported(self):
        with self.assertRaises(TargetError):
            target.normalize(f"127.0.0.1:{dead_port()}", timeout=1.0)

    def test_looks_bare(self):
        self.assertTrue(target.looks_bare("10.0.0.5"))
        self.assertFalse(target.looks_bare("http://10.0.0.5"))


if __name__ == "__main__":
    unittest.main()
