"""Upload bypass detection, the state-changing gate, and a server probe."""

from __future__ import annotations

import http.server
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.plugins.upload_bypass import _multipart  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402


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
        if self.path == "/":
            return self._send('<html><body><a href="/upload">u</a></body></html>')
        return self._send("nope", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        name = "unknown"
        marker = 'filename="'
        if marker in raw:
            name = raw.split(marker, 1)[1].split('"')[0] or "unknown"
        if name.endswith(".php") or ".php." in name:
            return self._send(f"<html>stored {name} as script</html>")
        return self._send(f"<html>stored {name}</html>")


class UploadTests(unittest.TestCase):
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

    def _run(self, **kw):
        kw.setdefault("rate", 0)
        kw.setdefault("max_requests", 60)
        kw.setdefault("crawl", True)
        kw.setdefault("soft404", False)
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(url=self.url, **kw))

    def test_server_names_the_uploaded_file(self):
        body, ctype = _multipart("xhg.php", "<?php ?>", "application/x-php")
        req = urllib.request.Request(
            self.url + "upload", data=body,
            headers={"Content-Type": ctype}, method="POST")
        with urllib.request.urlopen(req) as res:
            text = res.read().decode("utf-8", "replace")
        self.assertIn("xhg", text)

    def test_bypass_is_reported_when_allowed(self):
        report = self._run(plugin_ids=["upload"], allow_state_changing=True)
        titles = [f.title for f in report.findings]
        self.assertTrue(any("Upload accepted" in t for t in titles), titles)

    def test_nothing_without_state_changing(self):
        report = self._run(plugin_ids=["upload"])
        self.assertEqual([f.title for f in report.findings
                          if "Upload accepted" in f.title], [])

    def test_echoed_name_upgrades_to_likely(self):
        report = self._run(plugin_ids=["upload"], allow_state_changing=True)
        statuses = {f.status.value for f in report.findings
                    if "Upload accepted" in f.title}
        self.assertIn("likely", statuses)


if __name__ == "__main__":
    unittest.main()
