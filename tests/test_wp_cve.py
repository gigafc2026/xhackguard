"""Version to CVE table tests.

No server: the module only reads the fingerprint config and the committed table.
Both edges of the range are checked, plus a version past every entry, a missing
version, a foreign platform and the explicit-selection guard.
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
from poc.plugins import wp_cve  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402


def _cms(version, score=5, name="wordpress"):
    return {"_cms": {"name": name, "version": version, "score": score}}


class VersionParsingTests(unittest.TestCase):
    def test_plain_version(self):
        self.assertEqual(wp_cve._version("6.4.2"), (6, 4, 2))

    def test_suffix_is_ignored(self):
        self.assertEqual(wp_cve._version("6.4.2-beta1"), (6, 4, 2))

    def test_short_version_is_padded(self):
        self.assertEqual(wp_cve._version("6.4"), (6, 4, 0))

    def test_junk_is_none(self):
        self.assertIsNone(wp_cve._version(""))
        self.assertIsNone(wp_cve._version("unknown"))


class TableTests(unittest.TestCase):
    def test_table_loads_with_a_date(self):
        data = wp_cve._load()
        self.assertTrue(data.get("entries"), "table is empty or unreadable")
        self.assertRegex(data.get("updated", ""), r"^\d{4}-\d{2}-\d{2}$")

    def test_every_entry_has_a_range(self):
        for entry in wp_cve._load()["entries"]:
            self.assertIsNotNone(wp_cve._version(entry["introduced"]), entry)
            self.assertIsNotNone(wp_cve._version(entry["fixed_in"]), entry)
            self.assertLess(wp_cve._version(entry["introduced"]),
                            wp_cve._version(entry["fixed_in"]), entry)


class LookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PocRegistry()
        cls.registry.discover()
        cls.plugin = cls.registry.plugins["poc.wp_cve"]

    def _run(self, config):
        client = HttpClient(rate=0, max_requests=1)
        self.addCleanup(client.close)
        ctx = PocContext("https://app.test/", client, dict(config))
        self.plugin.run(ctx)
        return ctx

    def test_affected_version_reports_both_entries(self):
        ctx = self._run(_cms("6.4.2"))
        findings = ctx.findings()
        self.assertEqual(len(findings), 1)
        self.assertIn("CVE-2024-31210", findings[0].description)
        self.assertIn("CVE-2024-31211", findings[0].description)

    def test_claim_stays_likely(self):
        finding = self._run(_cms("6.4.2")).findings()[0]
        self.assertEqual(finding.status.value, "likely")
        self.assertEqual(finding.severity.value, "medium")

    def test_table_date_is_exposed(self):
        finding = self._run(_cms("6.4.2")).findings()[0]
        self.assertIn("table_updated", finding.extra)
        self.assertIn("table updated", finding.evidence)

    def test_single_entry_range(self):
        ctx = self._run(_cms("6.5.0"))
        self.assertEqual(len(ctx.findings()), 1)
        self.assertIn("CVE-2024-4439", ctx.findings()[0].description)
        self.assertNotIn("CVE-2024-31210", ctx.findings()[0].description)

    def test_older_range(self):
        ctx = self._run(_cms("6.2.1"))
        self.assertIn("CVE-2023-2745", ctx.findings()[0].description)

    def test_version_past_every_entry_is_quiet(self):
        self.assertEqual(self._run(_cms("6.6.0")).findings(), [])

    def test_hidden_version_is_quiet(self):
        self.assertEqual(self._run(_cms("")).findings(), [])

    def test_hint_only_score_is_quiet(self):
        self.assertEqual(self._run(_cms("6.4.2", score=1)).findings(), [])

    def test_other_platform_is_quiet(self):
        self.assertEqual(self._run(_cms("6.4.2", name="joomla")).findings(), [])

    def test_explicit_selection_without_a_fingerprint_has_no_version(self):
        ctx = self._run({"explicit_plugins": True})
        self.assertEqual(ctx.findings(), [])
        self.assertEqual(ctx.http.count, 0)

    def test_no_requests_are_made(self):
        ctx = self._run(_cms("6.4.2"))
        self.assertEqual(ctx.http.count, 0)


if __name__ == "__main__":
    unittest.main()
