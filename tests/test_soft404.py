"""A 200-for-everything server must not produce confirmed findings."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core import response_sig  # noqa: E402
from core.http_client import HttpClient  # noqa: E402
from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import soft_server  # noqa: E402

PAGE_A = "<html><body><h1>Portal</h1><p>Nomor 12</p><p>Diminta: /a</p></body></html>"
PAGE_B = "<html><body><h1>Portal</h1><p>Nomor 99</p><p>Diminta: /b</p></body></html>"


class SignatureTests(unittest.TestCase):
    def test_normalize_drops_numbers(self):
        self.assertNotIn("12", response_sig.normalize(PAGE_A))

    def test_normalize_drops_markup(self):
        left = response_sig.normalize(PAGE_A)
        self.assertNotIn("<", left)
        self.assertNotIn("h1", left)

    def test_normalize_keeps_the_echoed_path(self):
        # The path is real content, so it survives; only the volatile parts go.
        left = response_sig.normalize(PAGE_A).replace("/a", "/x")
        right = response_sig.normalize(PAGE_B).replace("/b", "/x")
        self.assertEqual(left, right)

    def test_digest_differs_when_the_path_differs(self):
        self.assertNotEqual(response_sig.digest(PAGE_A),
                            response_sig.digest(PAGE_B))

    def test_similarity_is_high_for_look_alike_pages(self):
        self.assertGreater(response_sig.similarity(PAGE_A, PAGE_B), 0.9)

    def test_similarity_is_low_for_unrelated_pages(self):
        other = "<html><body>" + ("kata " * 60) + "</body></html>"
        self.assertLess(response_sig.similarity(PAGE_A, other), 0.7)

    def test_length_bucket_groups_close_sizes(self):
        self.assertEqual(response_sig.length_bucket(100),
                         response_sig.length_bucket(120))

    def test_soft404_matches_only_same_status(self):
        class Fake:
            def __init__(self, status, text):
                self.status = status
                self.text = text
                self.error = ""
                self.blocked = False
                self.url = ""

        soft = response_sig.Soft404(200, PAGE_A, "/missing")
        self.assertTrue(soft.looks_like(Fake(200, PAGE_B)))
        self.assertFalse(soft.looks_like(Fake(404, PAGE_B)))


class SoftServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = soft_server.start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, soft404=True, **kw):
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(
            url=self.url, rate=0, max_requests=120, crawl=True,
            soft404=soft404, **kw))

    def test_probe_recognises_a_missing_path(self):
        client = HttpClient(rate=0, max_requests=5, retries=0)
        try:
            missing = client.get(self.url + "xhackguard-nope-1")
            other = client.get(self.url + "another-missing-page")
        finally:
            client.close()
        soft = response_sig.Soft404.from_result(missing)
        self.assertEqual(missing.status, 200)
        self.assertTrue(soft.looks_like(other))

    def test_no_confirmed_findings(self):
        report = self._run()
        confirmed = [f.title for f in report.findings
                     if f.status.value == "confirmed"]
        self.assertGreater(report.endpoints, 1, "crawl found nothing to test")
        self.assertEqual(confirmed, [])

    def test_no_high_findings(self):
        report = self._run()
        high = [f.title for f in report.findings
                if f.severity.value == "high"]
        self.assertEqual(high, [])

    def test_probe_can_be_switched_off(self):
        report = self._run(soft404=False)
        errors = [r.error for r in report.results if not r.ok]
        self.assertEqual(errors, [])

    def test_no_module_errors(self):
        report = self._run()
        errors = [r.error for r in report.results if not r.ok]
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
