"""Tests for bootstrap traffic: scope guard, request budget and plan steps."""

from __future__ import annotations

import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core.scope import Scope  # noqa: E402
from poc import bootstrap  # noqa: E402
from poc.safety import RequestBudget  # noqa: E402
from tests.test_poc_dry_run import _CountingServer  # noqa: E402


def _fake_playwright(subresources=(), route_error=False):
    aborted = []
    continued = []
    state = {"launches": 0, "goto": []}

    class FakeRoute:
        def __init__(self, url):
            self.request = types.SimpleNamespace(url=url)

        def abort(self):
            aborted.append(self.request.url)

        def continue_(self):
            continued.append(self.request.url)

    class FakeContext:
        def __init__(self):
            self.routes = []
            self.page = types.SimpleNamespace(
                url="", title=lambda: "Fake",
                wait_for_timeout=mock.Mock(), click=mock.Mock())
            self.page.goto = self._goto
            self.page.evaluate = self._evaluate

        def _evaluate(self, script):
            if "querySelector" in script:
                return {}
            return "FakeUA"

        def _goto(self, url, **kw):
            self.page.url = url
            state["goto"].append(url)
            if self.routes:
                for target in [url] + list(subresources):
                    self.routes[0](FakeRoute(target))

        def route(self, pattern, handler):
            if route_error:
                raise RuntimeError("route unsupported")
            self.routes.append(handler)

        def new_page(self):
            return self.page

        def cookies(self):
            return [{"name": "sid", "value": "1"}]

    context = FakeContext()

    def launch(**kw):
        state["launches"] += 1
        return types.SimpleNamespace(
            new_context=lambda **kw: context, close=lambda: None)

    playwright = types.SimpleNamespace(
        chromium=types.SimpleNamespace(launch=launch), stop=lambda: None)
    fake_sync = types.ModuleType("playwright.sync_api")
    fake_sync.sync_playwright = lambda: types.SimpleNamespace(
        start=lambda: playwright)
    fake_pkg = types.ModuleType("playwright")
    fake_pkg.sync_api = fake_sync
    return fake_pkg, fake_sync, context, aborted, continued, state


class BootstrapPlanTests(unittest.TestCase):
    def test_plan_requests_lists_warm_token_and_login_paths(self):
        steps = bootstrap.plan_requests("http://target/", "alice:secret")
        self.assertEqual(steps[0], {
            "method": "GET", "url": "http://target/", "step": "browser"})
        self.assertIn({
            "method": "GET", "url": "http://target/", "step": "token"}, steps)
        pairs = [(step["method"], step["url"]) for step in steps]
        for path in bootstrap.LOGIN_PATHS:
            self.assertIn(("POST", "http://target" + path), pairs)
        self.assertEqual(len(steps), 2 + len(bootstrap.LOGIN_PATHS))

    def test_plan_requests_without_account_only_warms_browser(self):
        self.assertEqual(bootstrap.plan_requests("http://target/"), [{
            "method": "GET", "url": "http://target/", "step": "browser"}])
        self.assertEqual(bootstrap.plan_requests(""), [])

    def test_plan_requests_filters_by_scope(self):
        scope = Scope.parse(["other.example"])
        self.assertEqual(
            bootstrap.plan_requests("http://target/", "alice:secret",
                                    scope=scope), [])
        partial = Scope.parse(["target", "!re:/login$"])
        steps = bootstrap.plan_requests("http://target/", "alice:secret",
                                        scope=partial)
        urls = [step["url"] for step in steps]
        self.assertIn("http://target/json/post/ceklogin", urls)
        self.assertNotIn("http://target/login", urls)
        self.assertNotIn("http://target/auth/login", urls)


class BootstrapScopeBudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.server_ctx = _CountingServer()
        self.server, self.url = self.server_ctx.__enter__()
        self.addCleanup(self.server_ctx.__exit__, None, None, None)
        self.host = urlsplit(self.url).netloc

    def test_prepare_refuses_target_outside_scope_without_request(self):
        scope = Scope.parse(["other.example"], target=self.url)
        with mock.patch.object(bootstrap, "warm") as warm:
            session = bootstrap.prepare(self.url, "alice:secret", scope=scope)
        warm.assert_not_called()
        self.assertEqual(self.server.hits, [])
        self.assertEqual(session.requests, 0)
        self.assertEqual(session.blocked, 1)
        self.assertIn("target out of scope", session.note)

    def test_prepare_blocks_out_of_scope_login_requests(self):
        scope = Scope.parse([self.host, "!re:login"], target=self.url)
        with mock.patch.object(bootstrap, "warm",
                               return_value=bootstrap.Session()) as warm:
            session = bootstrap.prepare(self.url, "alice:secret", scope=scope)
        warm.assert_called_once()
        self.assertEqual(self.server.hits, [("GET", "/")])
        self.assertEqual(session.requests, 1)
        self.assertEqual(session.blocked, len(bootstrap.LOGIN_PATHS))
        self.assertFalse(session.limit_reached)

    def test_prepare_request_budget_stops_traffic(self):
        scope = Scope.parse([self.host], target=self.url)
        budget = RequestBudget(1)
        with mock.patch.object(bootstrap, "warm",
                               return_value=bootstrap.Session()):
            session = bootstrap.prepare(
                self.url, "alice:secret", scope=scope, budget=budget)
        self.assertEqual(budget.used, 1)
        self.assertEqual(session.requests, 1)
        self.assertTrue(session.limit_reached)
        self.assertEqual(self.server.hits, [("GET", "/")])
        self.assertEqual(session.note, "request limit reached")

    def test_prepare_passes_scope_and_budget_to_warm(self):
        scope = Scope.parse([self.host], target=self.url)
        budget = RequestBudget(5)
        with mock.patch.object(bootstrap, "warm",
                               return_value=bootstrap.Session()) as warm:
            bootstrap.prepare(self.url, "alice:secret", scope=scope,
                              budget=budget)
        warm.assert_called_once()
        args, kwargs = warm.call_args
        self.assertEqual(args[0], self.url)
        self.assertIs(kwargs.get("scope"), scope)
        self.assertIs(kwargs.get("budget"), budget)

    def test_warm_refuses_target_outside_scope_without_budget(self):
        scope = Scope.parse(["other.example"], target=self.url)
        budget = RequestBudget(1)
        session = bootstrap.warm(self.url, scope=scope, budget=budget)
        self.assertEqual(budget.used, 0)
        self.assertEqual(session.requests, 0)
        self.assertEqual(session.blocked, 1)
        self.assertIn("target out of scope", session.note)

    def test_warm_counts_target_and_filters_browser_route(self):
        subresources = (self.url + "login", "http://other.example/api")
        fake_pkg, fake_sync, context, aborted, continued, state = _fake_playwright(
            subresources)
        scope = Scope.parse([self.host], target=self.url)
        budget = RequestBudget(5)
        with mock.patch.dict(sys.modules, {
                "playwright": fake_pkg, "playwright.sync_api": fake_sync}):
            session = bootstrap.warm(self.url, scope=scope, budget=budget)
        self.assertEqual(state["launches"], 1)
        self.assertEqual(budget.used, 2)
        self.assertEqual(session.requests, 2)
        self.assertEqual(session.cookie, "sid=1")
        self.assertEqual(len(context.routes), 1)
        self.assertEqual(aborted, ["http://other.example/api"])
        self.assertEqual(continued, [self.url, self.url + "login"])
        self.assertEqual(session.blocked, 1)
        self.assertFalse(session.limit_reached)

    def test_warm_counts_subresources_against_budget_until_limit(self):
        first = self.url + "a.js"
        second = self.url + "b.js"
        third = self.url + "c.js"
        fake_pkg, fake_sync, context, aborted, continued, state = _fake_playwright(
            (first, second, third))
        scope = Scope.parse([self.host], target=self.url)
        budget = RequestBudget(2)
        with mock.patch.dict(sys.modules, {
                "playwright": fake_pkg, "playwright.sync_api": fake_sync}):
            session = bootstrap.warm(self.url, scope=scope, budget=budget)
        self.assertEqual(state["launches"], 1)
        self.assertEqual(budget.used, 2)
        self.assertEqual(session.requests, 2)
        self.assertTrue(session.limit_reached)
        self.assertEqual(session.note, "request limit reached")
        self.assertEqual(continued, [self.url, first])
        self.assertEqual(aborted, [second, third])
        self.assertEqual(session.blocked, 0)
        self.assertEqual(session.cookie, "sid=1")

    def test_warm_blocked_subresource_does_not_use_budget(self):
        outside = "http://other.example/api"
        asset = self.url + "app.js"
        fake_pkg, fake_sync, context, aborted, continued, state = _fake_playwright(
            (outside, asset))
        scope = Scope.parse([self.host], target=self.url)
        budget = RequestBudget(2)
        with mock.patch.dict(sys.modules, {
                "playwright": fake_pkg, "playwright.sync_api": fake_sync}):
            session = bootstrap.warm(self.url, scope=scope, budget=budget)
        self.assertEqual(budget.used, 2)
        self.assertEqual(session.requests, 2)
        self.assertEqual(session.blocked, 1)
        self.assertFalse(session.limit_reached)
        self.assertEqual(aborted, [outside])
        self.assertEqual(continued, [self.url, asset])
        self.assertEqual(state["goto"], [self.url])

    def test_warm_route_install_failure_counts_one_request(self):
        fake_pkg, fake_sync, context, aborted, continued, state = _fake_playwright(
            (self.url + "app.js",), route_error=True)
        scope = Scope.parse([self.host], target=self.url)
        budget = RequestBudget(5)
        with mock.patch.dict(sys.modules, {
                "playwright": fake_pkg, "playwright.sync_api": fake_sync}):
            session = bootstrap.warm(self.url, scope=scope, budget=budget)
        self.assertEqual(state["goto"], [self.url])
        self.assertEqual(context.routes, [])
        self.assertEqual(budget.used, 1)
        self.assertEqual(session.requests, 1)
        self.assertFalse(session.limit_reached)
        self.assertEqual(aborted, [])
        self.assertEqual(continued, [])
        self.assertEqual(session.cookie, "sid=1")

    def test_warm_route_fallback_stops_when_budget_take_fails(self):
        class RefusingBudget:
            remaining = 1

            def take(self, count=1):
                return False

        fake_pkg, fake_sync, context, aborted, continued, state = _fake_playwright(
            route_error=True)
        scope = Scope.parse([self.host], target=self.url)
        with mock.patch.dict(sys.modules, {
                "playwright": fake_pkg, "playwright.sync_api": fake_sync}):
            session = bootstrap.warm(self.url, scope=scope,
                                     budget=RefusingBudget())
        self.assertTrue(session.limit_reached)
        self.assertEqual(session.note, "request limit reached")
        self.assertEqual(state["goto"], [])
        self.assertEqual(session.requests, 0)
        self.assertEqual(context.routes, [])

    def test_warm_limit_reached_does_not_launch_browser(self):
        budget = RequestBudget(1)
        self.assertTrue(budget.take())
        scope = Scope.parse([self.host], target=self.url)
        fake_sync = types.ModuleType("playwright.sync_api")
        fake_sync.sync_playwright = mock.Mock()
        fake_pkg = types.ModuleType("playwright")
        fake_pkg.sync_api = fake_sync
        with mock.patch.dict(sys.modules, {
                "playwright": fake_pkg, "playwright.sync_api": fake_sync}):
            session = bootstrap.warm(self.url, scope=scope, budget=budget)
        fake_sync.sync_playwright.assert_not_called()
        self.assertTrue(session.limit_reached)
        self.assertEqual(budget.used, 1)
        self.assertEqual(session.requests, 0)
        self.assertEqual(self.server.hits, [])

    def test_scope_redirect_handler_refuses_out_of_scope_target(self):
        from urllib.error import HTTPError
        scope = Scope.parse([self.host])
        handler = bootstrap._ScopeRedirect(scope)
        with self.assertRaises(HTTPError):
            handler.redirect_request(None, None, 302, "Found", {},
                                     "http://other.example/")


if __name__ == "__main__":
    unittest.main()
