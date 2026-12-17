"""A well-built server must not produce confirmed or high PoC findings."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import safe_server  # noqa: E402


class CleanServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = safe_server.start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self):
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(
            url=self.url, rate=0, max_requests=120, crawl=True))

    def test_no_confirmed_or_high_findings(self):
        report = self._run()
        counts = report.counts()
        confirmed = [f for f in report.findings if f.status.value == "confirmed"]
        detail = (f"confirmed={[f.title for f in confirmed]} "
                  f"high={[f.title for f in report.findings if f.severity.value == 'high']} "
                  f"errors={[r.error for r in report.results if not r.ok]}")

        self.assertGreater(report.endpoints, 1, "crawl found nothing to test")
        self.assertEqual(counts["high"], 0, detail)
        self.assertEqual(confirmed, [], detail)

    def test_no_module_errors(self):
        report = self._run()
        errors = [r.error for r in report.results if not r.ok]
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
