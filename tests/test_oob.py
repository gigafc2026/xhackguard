"""Out-of-band listener and SSRF confirmation tests."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.oob import LocalOob, make_oob  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import poc_server  # noqa: E402


class OobTests(unittest.TestCase):
    def test_token_url_and_hit(self):
        listener = LocalOob(advertise="127.0.0.1")
        base = listener.start()
        try:
            self.assertTrue(base.startswith("http://127.0.0.1:"))
            token = listener.new_token()
            url = listener.url_for(token, "x")
            import urllib.request
            with urllib.request.urlopen(url, timeout=4) as resp:
                self.assertEqual(resp.status, 200)
            hit = listener.wait(token, 3)
            self.assertIsNotNone(hit)
            self.assertEqual(hit.path, f"/{token}/x")
            self.assertEqual(len(listener.hits(token)), 1)
        finally:
            listener.stop()

    def test_wait_times_out(self):
        listener = LocalOob(advertise="127.0.0.1")
        listener.start()
        try:
            self.assertIsNone(listener.wait("nothing-here", 1))
        finally:
            listener.stop()

    def test_make_oob_poll_backend(self):
        backend = make_oob("http://collector.example", timeout=3)
        self.assertEqual(backend.name, "poll")
        self.assertEqual(backend.url_for("abc", "s"), "http://collector.example/abc/s")


class SsrfOobTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_ssrf_is_confirmed_by_callback(self):
        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=40, crawl=True,
            oob_enabled=True, oob_host="127.0.0.1",
            oob_advertise="127.0.0.1", oob_timeout=5,
            plugin_ids=["poc.ssrf_oob"]))

        confirmed = [f for f in report.findings if f.status.value == "confirmed"]
        detail = (f"titles={[f.title for f in report.findings]} "
                  f"errors={[r.error for r in report.results if not r.ok]}")
        self.assertTrue(confirmed, detail)
        self.assertIn("SSRF", confirmed[0].title)
        self.assertIn("/fetch", confirmed[0].url)

    def test_modules_skip_without_listener(self):
        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=20, crawl=False,
            plugin_ids=["poc.ssrf_oob", "poc.sqli_oob", "poc.xss_blind"]))
        self.assertEqual([f for f in report.findings
                          if f.status.value == "confirmed"], [])
        self.assertEqual([r.error for r in report.results if not r.ok], [])


if __name__ == "__main__":
    unittest.main()
