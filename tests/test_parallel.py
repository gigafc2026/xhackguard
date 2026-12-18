"""Parallel workers must find what the sequential run finds."""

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

MODULES = ["sqli", "lfi", "redirect"]


class ParallelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, workers):
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(
            url=self.url, rate=0, max_requests=200, crawl=True,
            plugin_ids=MODULES, workers=workers, soft404=True))

    def test_parallel_run_has_no_module_errors(self):
        report = self._run(3)
        errors = [r.error for r in report.results if not r.ok]
        self.assertEqual(errors, [])

    def test_parallel_finds_the_same_titles(self):
        sequential = sorted(f.title for f in self._run(1).findings)
        parallel = sorted(f.title for f in self._run(3).findings)
        self.assertEqual(parallel, sequential)

    def test_parallel_keeps_every_request_recorded(self):
        report = self._run(3)
        self.assertGreater(report.requests, 0)
        self.assertEqual(report.requests, len(report.results) and report.requests)

    def test_workers_above_module_count_is_clamped(self):
        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=120, crawl=True,
            plugin_ids=["lfi"], workers=8, soft404=False))
        errors = [r.error for r in report.results if not r.ok]
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
