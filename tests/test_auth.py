"""Login flow and IDOR comparison tests against the local fixture."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core.http_client import HttpClient  # noqa: E402
from poc import auth  # noqa: E402
from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import poc_server  # noqa: E402


class AuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _spec(self):
        return auth.LoginSpec(
            url=self.url + "login",
            fields=["user={user}", "pass={pass}"])

    def _login(self, user, password):
        client = HttpClient(rate=0, max_requests=12)
        try:
            return client, auth.login(client, self._spec(), user, password)
        finally:
            client.close()

    def test_login_success_sets_cookie(self):
        client, result = self._login("alice", "a")
        self.assertTrue(result.ok)
        self.assertEqual(result.cookies.get("sid"), "alice")

    def test_login_failure(self):
        _client, result = self._login("alice", "wrong")
        self.assertFalse(result.ok)

    def test_hidden_csrf_field_is_sent(self):
        _client, result = self._login("bob", "b")
        self.assertTrue(result.ok)
        self.assertEqual(result.cookies.get("sid"), "bob")

    def test_split_credentials(self):
        self.assertEqual(auth.split_credentials("u:p:q"), ("u", "p:q"))
        with self.assertRaises(auth.AuthError):
            auth.split_credentials("nopass")

    def test_idor_detects_cross_account_read(self):
        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=90, crawl=True,
            login_url=self.url + "login",
            login_fields=["user={user}", "pass={pass}"],
            account_a="alice:a", account_b="bob:b",
            plugin_ids=["poc.idor"]))
        titles = " ".join(f.title for f in report.findings)
        detail = ("errors=" + repr([r.error for r in report.results if not r.ok])
                  + " login=" + report.login
                  + " login_b=" + report.login_b
                  + " endpoints=" + str(report.endpoints))
        self.assertIn("IDOR", titles, detail)
        self.assertTrue(any("/note" in f.url for f in report.findings))
        self.assertFalse(any("/secret" in f.url for f in report.findings))
        self.assertEqual(report.login, "ok", detail)
        self.assertEqual(report.login_b, "ok", detail)

    def test_login_failure_aborts_when_required(self):
        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=20, crawl=False,
            login_url=self.url + "login",
            login_fields=["user={user}", "pass={pass}"],
            account_a="alice:wrong", plugin_ids=["poc.xss"]))
        self.assertEqual(report.findings, [])
        self.assertEqual(report.login, "failed")

    def test_login_failure_can_be_tolerated(self):
        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=20, crawl=False,
            login_url=self.url + "login",
            login_fields=["user={user}", "pass={pass}"],
            account_a="alice:wrong", require_login=False,
            plugin_ids=["poc.xss"]))
        self.assertEqual(report.login, "failed")


if __name__ == "__main__":
    unittest.main()
