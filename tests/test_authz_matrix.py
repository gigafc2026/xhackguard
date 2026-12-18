"""Two-account matrix: per-user pages and inverted guards."""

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


class AuthzTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, **kw):
        kw.setdefault("rate", 0)
        kw.setdefault("max_requests", 200)
        kw.setdefault("crawl", True)
        kw.setdefault("soft404", False)
        kw.setdefault("plugin_ids", ["authz"])
        engine = PocEngine(self.registry)
        return engine.run(PocOptions(url=self.url, **kw))

    def _titles(self, report):
        return [f.title for f in report.findings]

    def test_per_user_pages_are_reported(self):
        report = self._run(
            login_url=self.url + "login",
            login_fields=["user={user}", "pass={pass}"],
            account_a="alice:a", account_b="bob:b")
        joined = " ".join(self._titles(report))
        self.assertIn("different bodies", joined)

    def test_quiet_without_a_second_account(self):
        report = self._run(
            login_url=self.url + "login",
            login_fields=["user={user}", "pass={pass}"],
            account_a="alice:a")
        self.assertEqual([t for t in self._titles(report)
                          if "different bodies" in t], [])

    def test_login_succeeds_for_both_accounts(self):
        report = self._run(
            login_url=self.url + "login",
            login_fields=["user={user}", "pass={pass}"],
            account_a="alice:a", account_b="bob:b")
        self.assertEqual(report.login, "ok")
        self.assertEqual(report.login_b, "ok")

    def test_no_module_errors(self):
        report = self._run(
            login_url=self.url + "login",
            login_fields=["user={user}", "pass={pass}"],
            account_a="alice:a", account_b="bob:b")
        errors = [r.error for r in report.results if not r.ok]
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
