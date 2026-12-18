"""Cache reflection and parameter pollution, positive and negative."""

from __future__ import annotations

import http.server
import sys
import threading
import unittest
import urllib.parse
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402

DYN = "<html><body><h1>Dynamic page</h1><p>private area</p></body></html>"
CACHE = {}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path

        if path == "/":
            return self._send(
                '<html><body><a href="/reflect">r</a>'
                '<a href="/dyn">d</a><a href="/p?id=1">p</a></body></html>')

        if path == "/reflect":
            forwarded = self.headers.get("X-Forwarded-Host")
            if forwarded:
                body = f"<html><body>host is {forwarded}</body></html>"
                CACHE[path] = body
                return self._send(body)
            if path in CACHE:
                return self._send(CACHE[path])
            return self._send("<html><body>host is local</body></html>")

        if path == "/plain":
            return self._send("<html><body>nothing reflected here</body></html>")

        if path == "/dyn" or path.startswith("/dyn/"):
            return self._send(DYN)

        if path == "/p":
            query = urllib.parse.parse_qs(parts.query)
            ids = query.get("id", [])
            if len(ids) > 1:
                return self._send(f"<html><body>ids {','.join(ids)}</body></html>")
            return self._send(f"<html><body>id {ids[0] if ids else 'none'}</body></html>")

        return self._send("nope", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        if "[" in body:
            return self._send("<html><body>array received</body></html>")
        return self._send("<html><body>scalar received</body></html>")


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        CACHE.clear()
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        CACHE.clear()

    def _run(self, **kw):
        kw.setdefault("rate", 0)
        kw.setdefault("max_requests", 60)
        kw.setdefault("crawl", True)
        kw.setdefault("soft404", False)
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(url=self.url, **kw))

    def titles(self, report):
        return [f.title for f in report.findings]


class CacheTests(Case):
    def test_reflected_header_is_reported(self):
        report = self._run(plugin_ids=["cache"])
        joined = " ".join(self.titles(report))
        self.assertIn("X-Forwarded-Host", joined)

    def test_stored_value_upgrades_to_confirmed(self):
        report = self._run(plugin_ids=["cache"])
        statuses = {f.status.value for f in report.findings
                    if "X-Forwarded-Host" in f.title}
        self.assertIn("confirmed", statuses)

    def test_deception_extension_is_reported(self):
        report = self._run(plugin_ids=["cache"])
        joined = " ".join(self.titles(report))
        self.assertIn(".css", joined)


class HppTests(Case):
    def test_duplicate_parameter_is_reported(self):
        report = self._run(plugin_ids=["hpp"])
        joined = " ".join(self.titles(report))
        self.assertIn("Duplicate 'id'", joined)

    def test_json_body_needs_state_changing(self):
        quiet = self._run(plugin_ids=["hpp"])
        self.assertNotIn("JSON array", " ".join(self.titles(quiet)))

        allowed = self._run(plugin_ids=["hpp"], allow_state_changing=True)
        self.assertIn("JSON array", " ".join(self.titles(allowed)))


if __name__ == "__main__":
    unittest.main()
