"""PoC engine tests against the bundled weak server."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import poc_server  # noqa: E402


class PocTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def _run(self, ids=None):
        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(url=self.url, rate=0, max_requests=120,
                                       plugin_ids=ids, crawl=True))
        return report

    def test_modules_loaded(self):
        for expected in ("poc.xss", "poc.sqli", "poc.exposure"):
            self.assertIn(expected, self.registry.plugins)

    def test_reflected_xss_confirmed(self):
        report = self._run(["poc.xss"])
        titles = " ".join(f.title for f in report.findings)
        self.assertIn("Reflected XSS", titles)
        self.assertTrue(any(f.status.value == "confirmed" for f in report.findings))

    def test_boolean_sqli_confirmed(self):
        report = self._run(["poc.sqli"])
        self.assertTrue(any("SQL injection" in f.title for f in report.findings))

    def test_traversal_and_exposure(self):
        report = self._run(["poc.lfi", "poc.exposure"])
        titles = " ".join(f.title for f in report.findings)
        self.assertIn("Path traversal", titles)
        self.assertIn(".env", titles)

    def test_open_redirect(self):
        report = self._run(["poc.redirect"])
        self.assertTrue(any(f.param == "next" for f in report.findings))

    def test_artifacts_written(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            engine = PocEngine(self.registry)
            engine.run(PocOptions(url=self.url, rate=0, max_requests=60,
                                  plugin_ids=["poc.xss"], artifacts_dir=Path(tmp)))
            self.assertTrue(list(Path(tmp).rglob("*.html")))


if __name__ == "__main__":
    unittest.main()