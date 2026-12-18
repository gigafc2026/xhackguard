"""Spec routes must reach the modules, and the scope must still win."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core.scope import Scope  # noqa: E402
from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import poc_server  # noqa: E402

SPEC = {
    "openapi": "3.0.0",
    "paths": {
        "/item": {"get": {"parameters": [{"name": "id", "in": "query"}]}},
        "/download": {"get": {"parameters": [{"name": "file", "in": "query"}]}},
    },
}


class SpecEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()
        cls.netloc = urlsplit(cls.url).netloc
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.spec_path = Path(self.tmp.name) / "spec.json"
        self.spec_path.write_text(json.dumps(SPEC), encoding="utf-8")

    def _run(self, **kw):
        kw.setdefault("rate", 0)
        kw.setdefault("max_requests", 80)
        kw.setdefault("crawl", False)
        kw.setdefault("from_spec", str(self.spec_path))
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(url=self.url, **kw))

    def _scope(self, lines):
        path = Path(self.tmp.name) / "scope.txt"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return Scope.from_file(str(path), self.url)

    def test_spec_routes_are_used_without_crawling(self):
        report = self._run(plugin_ids=["lfi"])
        self.assertEqual(report.endpoints, 2)
        self.assertEqual(report.mapped, 2)

    def test_scope_drops_a_denied_spec_route(self):
        scope = self._scope([self.netloc, "!" + self.netloc + "/download"])
        report = self._run(plugin_ids=["lfi"], scope=scope)
        self.assertEqual(report.endpoints, 1)

    def test_scope_can_drop_every_spec_route(self):
        scope = self._scope(["other.invalid"])
        report = self._run(plugin_ids=["lfi"], scope=scope)
        self.assertEqual(report.endpoints, 0)

    def test_modules_probe_the_spec_url(self):
        report = self._run(plugin_ids=["sqli"])
        urls = [f.url for f in report.findings]
        self.assertTrue(urls, "no finding produced from the spec route")
        self.assertTrue(all("/item" in url for url in urls), urls)

    def test_broken_spec_falls_back_to_the_target(self):
        self.spec_path.write_text("not json", encoding="utf-8")
        report = self._run(plugin_ids=["lfi"])
        self.assertEqual(report.endpoints, 1)


if __name__ == "__main__":
    unittest.main()
