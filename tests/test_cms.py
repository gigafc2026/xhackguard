"""CMS fingerprint tests.

Two things must hold: a real platform is recognised from more than one signal,
and a single weak signal only leaves a hint in the config. The probe ceiling is
pinned too, because this module runs before everything else.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core.http_client import HttpClient  # noqa: E402
from core.poc_api import PocContext  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import cms_server, safe_server  # noqa: E402


class CmsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PocRegistry()
        cls.registry.discover()
        cls.plugin = cls.registry.plugins.get("poc.cms")
        cls.server, cls.url = cms_server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, url=None, config=None):
        client = HttpClient(rate=0, max_requests=30)
        self.addCleanup(client.close)
        return PocContext(url or self.url, client, {} if config is None else config)

    def test_module_is_discovered(self):
        self.assertIsNotNone(self.plugin, self.registry.errors)
        self.assertEqual(self.plugin.id, "poc.cms")
        self.assertTrue(self.plugin.enabled_by_default)

    def test_wordpress_is_detected(self):
        ctx = self._ctx()
        self.plugin.run(ctx)
        findings = ctx.findings()
        self.assertEqual(len(findings), 1)
        self.assertIn("WordPress", findings[0].title)
        self.assertEqual(ctx.config["_cms"]["name"], "wordpress")
        self.assertGreaterEqual(ctx.config["_cms"]["score"], 4)

    def test_detection_stays_observed(self):
        ctx = self._ctx()
        self.plugin.run(ctx)
        finding = ctx.findings()[0]
        self.assertEqual(finding.status.value, "observed")
        self.assertEqual(finding.severity.value, "info")
        self.assertEqual(finding.confidence, "high")

    def test_version_and_paths_are_recorded(self):
        ctx = self._ctx()
        self.plugin.run(ctx)
        self.assertEqual(ctx.config["_cms"]["version"], "6.4.2")
        self.assertIn("wp-login.php", ctx.config["_cms_paths"])
        self.assertIn("6.4.2", ctx.findings()[0].title)

    def test_probe_ceiling_holds(self):
        ctx = self._ctx()
        self.plugin.run(ctx)
        self.assertLessEqual(ctx.http.count, 6)

    def test_second_run_is_skipped(self):
        ctx = self._ctx()
        self.plugin.run(ctx)
        after_first = ctx.http.count
        self.plugin.run(ctx)
        self.assertEqual(ctx.http.count, after_first)
        self.assertEqual(len(ctx.findings()), 1)

    def test_existing_detection_short_circuits(self):
        ctx = self._ctx(config={"_cms": {"name": "wordpress", "score": 9}})
        self.plugin.run(ctx)
        self.assertEqual(ctx.http.count, 0)
        self.assertEqual(ctx.findings(), [])


class WeakSignalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PocRegistry()
        cls.registry.discover()
        cls.plugin = cls.registry.plugins["poc.cms"]
        cls.server, cls.url = cms_server.start("weak")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_single_weak_signal_only_hints(self):
        client = HttpClient(rate=0, max_requests=30)
        self.addCleanup(client.close)
        ctx = PocContext(self.url, client, {})
        self.plugin.run(ctx)
        self.assertEqual(ctx.findings(), [])
        self.assertEqual(ctx.config["_cms"]["score"], 1)


class NoCmsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PocRegistry()
        cls.registry.discover()
        cls.plugin = cls.registry.plugins["poc.cms"]
        cls.server, cls.url = safe_server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_clean_server_stays_quiet(self):
        client = HttpClient(rate=0, max_requests=30)
        self.addCleanup(client.close)
        ctx = PocContext(self.url, client, {})
        self.plugin.run(ctx)
        self.assertEqual(ctx.findings(), [])
        self.assertNotIn("_cms", ctx.config)


if __name__ == "__main__":
    unittest.main()
