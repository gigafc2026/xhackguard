"""GraphQL introspection, template evaluation and header injection."""

from __future__ import annotations

import http.server
import json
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

SCHEMA = {"data": {"__schema": {"types": [{"name": "User", "kind": "OBJECT"},
                                           {"name": "Post", "kind": "OBJECT"}]}}}


def has_newline(value: str) -> bool:
    """The client may send CRLF literally or still percent-encoded."""
    return "\r\n" in value or "\n" in value or "%0d%0a" in value.lower()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))

        if parts.path == "/":
            return self._send(
                '<html><body><a href="/ssti?q=1">s</a>'
                '<a href="/red?next=/home">r</a></body></html>')
        if parts.path == "/ssti":
            value = query.get("q", "")
            rendered = "49" if "{{7*7}}" in value else value
            return self._send(f"<html><body>value {rendered}</body></html>")
        if parts.path == "/red":
            value = query.get("next", "")
            if has_newline(value):
                return self._send("moved", headers={"X-XHG": "injected"})
            return self._send("plain")
        return self._send("nope", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        if self.path != "/graphql":
            return self._send("nope", 404)
        if "__schema" in body:
            return self._send(json.dumps(SCHEMA))
        return self._send(json.dumps({"errors": [{"message": "no field"}]}))


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, url=None, **kw):
        kw.setdefault("rate", 0)
        kw.setdefault("max_requests", 60)
        kw.setdefault("crawl", True)
        kw.setdefault("soft404", False)
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(url=url or self.url, **kw))

    def titles(self, report):
        return [f.title for f in report.findings]


class GraphqlTests(Case):
    def test_introspection_is_confirmed(self):
        report = self._run(url=self.url + "graphql", plugin_ids=["graphql"])
        findings = [f for f in report.findings if "introspection" in f.title]
        self.assertTrue(findings)
        self.assertEqual(findings[0].status.value, "confirmed")

    def test_plain_page_is_quiet(self):
        report = self._run(url=self.url + "ssti?q=1", plugin_ids=["graphql"])
        self.assertEqual([f for f in report.findings
                          if "introspection" in f.title], [])


class SstiTests(Case):
    def test_arithmetic_is_confirmed(self):
        report = self._run(plugin_ids=["ssti"])
        findings = [f for f in report.findings if "Template injection" in f.title]
        self.assertTrue(findings, self.titles(report))
        self.assertEqual(findings[0].status.value, "confirmed")

    def test_payload_is_named_in_the_title(self):
        report = self._run(plugin_ids=["ssti"])
        joined = " ".join(self.titles(report))
        self.assertIn("Jinja2", joined)


class CrlfTests(Case):
    def test_header_injection_is_confirmed(self):
        report = self._run(plugin_ids=["crlf"])
        findings = [f for f in report.findings if "CRLF" in f.title]
        self.assertTrue(findings, self.titles(report))
        self.assertEqual(findings[0].status.value, "confirmed")


if __name__ == "__main__":
    unittest.main()
