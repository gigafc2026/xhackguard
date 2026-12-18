"""WordPress behavioural module tests.

Each module must fire on a WordPress-shaped server, stay silent when the
fingerprint is missing and nothing was selected, stay silent on a hint-only
fingerprint, and stay silent on another platform. Selecting a module by name is
the one case where a missing fingerprint does not silence it.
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
from tests.fixtures import cms_server  # noqa: E402

IDS = ["poc.wp_users", "poc.wp_exposure", "poc.wp_register", "poc.wp_xmlrpc"]

WORDPRESS = {"_cms": {"name": "wordpress", "version": "6.4.2", "score": 5}}
HINT_ONLY = {"_cms": {"name": "wordpress", "version": "", "score": 1}}
JOOMLA = {"_cms": {"name": "joomla", "version": "4.4", "score": 4}}
EXPLICIT = {"explicit_plugins": True}


class _Base(unittest.TestCase):
    kind = "wordpress"

    @classmethod
    def setUpClass(cls):
        cls.registry = PocRegistry()
        cls.registry.discover()
        cls.server, cls.url = cms_server.start(cls.kind)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, plugin_id, config):
        client = HttpClient(rate=0, max_requests=20)
        self.addCleanup(client.close)
        ctx = PocContext(self.url, client, dict(config))
        self.registry.plugins[plugin_id].run(ctx)
        return ctx


class DiscoveredTests(_Base):
    def test_all_modules_are_loaded(self):
        for plugin_id in IDS:
            self.assertIn(plugin_id, self.registry.plugins, self.registry.errors)

    def test_modules_run_after_the_fingerprint(self):
        cms_order = self.registry.plugins["poc.cms"].order
        for plugin_id in IDS:
            self.assertGreater(self.registry.plugins[plugin_id].order, cms_order)

    def test_user_enumeration_fires(self):
        ctx = self._run("poc.wp_users", WORDPRESS)
        findings = ctx.findings()
        self.assertEqual(len(findings), 1)
        self.assertIn("admin", findings[0].description)
        self.assertEqual(findings[0].status.value, "confirmed")

    def test_exposure_fires_on_the_backup(self):
        ctx = self._run("poc.wp_exposure", WORDPRESS)
        urls = [f.url for f in ctx.findings()]
        self.assertTrue(any(url.endswith("/wp-config.php.bak") for url in urls), urls)
        self.assertTrue(any(url.endswith("/wp-content/uploads/") for url in urls), urls)

    def test_exposure_backup_is_high(self):
        ctx = self._run("poc.wp_exposure", WORDPRESS)
        backup = [f for f in ctx.findings() if f.url.endswith(".bak")]
        self.assertEqual(backup[0].severity.value, "high")

    def test_open_registration_fires(self):
        ctx = self._run("poc.wp_register", WORDPRESS)
        findings = ctx.findings()
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].url.endswith("action=register"), findings[0].url)
        self.assertIn("open", findings[0].title.lower())

    def test_xmlrpc_fires_and_stays_observed(self):
        ctx = self._run("poc.wp_xmlrpc", WORDPRESS)
        self.assertEqual(len(ctx.findings()), 1)
        self.assertEqual(ctx.findings()[0].status.value, "observed")


class ExplicitSelectionTests(_Base):
    def test_selected_modules_run_without_a_fingerprint(self):
        for plugin_id in IDS:
            with self.subTest(plugin=plugin_id):
                ctx = self._run(plugin_id, EXPLICIT)
                self.assertTrue(ctx.findings(), plugin_id)
                self.assertGreater(ctx.http.count, 0)

    def test_explicit_flag_does_not_override_another_platform(self):
        config = dict(EXPLICIT)
        config.update(JOOMLA)
        for plugin_id in IDS:
            with self.subTest(plugin=plugin_id):
                self.assertEqual(self._run(plugin_id, config).findings(), [])


class GuardTests(_Base):
    def test_every_module_is_quiet_without_a_fingerprint(self):
        for plugin_id in IDS:
            with self.subTest(plugin=plugin_id):
                ctx = self._run(plugin_id, {})
                self.assertEqual(ctx.findings(), [])
                self.assertEqual(ctx.http.count, 0)

    def test_every_module_is_quiet_on_a_hint_only(self):
        for plugin_id in IDS:
            with self.subTest(plugin=plugin_id):
                ctx = self._run(plugin_id, HINT_ONLY)
                self.assertEqual(ctx.findings(), [])

    def test_every_module_is_quiet_on_another_platform(self):
        for plugin_id in IDS:
            with self.subTest(plugin=plugin_id):
                ctx = self._run(plugin_id, JOOMLA)
                self.assertEqual(ctx.findings(), [])
                self.assertEqual(ctx.http.count, 0)


class ClosedRegistrationTests(_Base):
    kind = "closed"

    def test_disabled_registration_is_not_reported(self):
        ctx = self._run("poc.wp_register", WORDPRESS)
        self.assertEqual(ctx.findings(), [])


if __name__ == "__main__":
    unittest.main()
