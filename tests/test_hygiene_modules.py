"""Cookie flags, JWT claims, forced browsing and verb tampering."""

from __future__ import annotations

import base64
import http.server
import json
import sys
import threading
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import soft_server  # noqa: E402


def _b64(data: dict) -> str:
    raw = json.dumps(data).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/weak":
            return self._send("ok", headers={"Set-Cookie": "sid=abc; Path=/"})
        if self.path == "/strong":
            return self._send("ok", headers={
                "Set-Cookie": "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"})
        if self.path == "/admin":
            return self._send("<html>admin console</html>")
        if self.path == "/secret":
            return self._send("forbidden", 403)
        return self._send("nope", 404)

    def do_OPTIONS(self):
        self._send("", 200, {"Allow": "GET, OPTIONS"})


class ModuleCase(unittest.TestCase):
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
        kw.setdefault("max_requests", 40)
        kw.setdefault("crawl", False)
        kw.setdefault("soft404", False)
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(url=url or self.url, **kw))

    def titles(self, report):
        return [f.title for f in report.findings]

    def problems(self, report):
        return [f.title for f in report.findings if f.severity.value != "info"]


class CookieTests(ModuleCase):
    def test_missing_flags_are_reported(self):
        report = self._run(url=self.url + "weak", plugin_ids=["cookies"])
        joined = " ".join(self.titles(report))
        self.assertIn("sid", joined)
        self.assertIn("HttpOnly", joined)

    def test_complete_flags_are_quiet(self):
        report = self._run(url=self.url + "strong", plugin_ids=["cookies"])
        self.assertEqual(self.problems(report), [])

    def test_plain_http_is_only_likely(self):
        report = self._run(url=self.url + "weak", plugin_ids=["cookies"])
        statuses = {f.status.value for f in report.findings}
        self.assertIn("likely", statuses)


class JwtTests(ModuleCase):
    def test_missing_claims_are_reported(self):
        token = f"{_b64({'alg': 'HS256'})}.{_b64({'sub': '1'})}.sig"
        report = self._run(plugin_ids=["jwtclaims"], jwt=token)
        joined = " ".join(self.titles(report))
        self.assertIn("exp", joined)
        self.assertIn("aud", joined)

    def test_no_token_is_quiet(self):
        report = self._run(plugin_ids=["jwtclaims"])
        self.assertEqual(self.titles(report), [])


class ForcedBrowsingTests(ModuleCase):
    def test_reachable_admin_path_is_reported(self):
        report = self._run(plugin_ids=["forced"])
        joined = " ".join(self.titles(report))
        self.assertIn("/admin", joined)

    def test_soft_server_paths_are_ignored(self):
        server, url = soft_server.start()
        try:
            report = self._run(url=url, plugin_ids=["forced"], soft404=True)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(self.titles(report), [])


class VerbTests(ModuleCase):
    def test_verb_gap_is_reported(self):
        report = self._run(url=self.url + "secret", plugin_ids=["verbs"])
        joined = " ".join(self.titles(report))
        self.assertIn("OPTIONS", joined)

    def test_open_path_is_quiet(self):
        report = self._run(url=self.url + "weak", plugin_ids=["verbs"])
        self.assertEqual(self.titles(report), [])


if __name__ == "__main__":
    unittest.main()
