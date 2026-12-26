"""Tests for the active PoC safety guard: ownership, scope, cap, plan summary."""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from core.scope import Scope  # noqa: E402
from poc import safety  # noqa: E402
from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from poc.safety import (ActiveGuard, GuardError, HARD_MAX_REQUESTS,  # noqa: E402
                        DEFAULT_MAX_REQUESTS, RequestBudget, bare_candidates,
                        describe_modules, follow_plan_summary, load_guard,
                        plan_active, plan_replay, plan_summary,
                        validate_request_limit)
from tests.test_poc_dry_run import _CountingServer  # noqa: E402


class _FakePlanReport:
    def __init__(self, planned, blocked=0, target="http://target/"):
        self.planned_requests = planned
        self.blocked = blocked
        self.target = target


def _write_scope(folder: Path, text: str, name: str = "scope.txt") -> Path:
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


class RequestLimitTests(unittest.TestCase):
    def test_default_and_valid_limits(self):
        self.assertEqual(validate_request_limit(None),
                         DEFAULT_MAX_REQUESTS)
        self.assertEqual(validate_request_limit(""), DEFAULT_MAX_REQUESTS)
        self.assertEqual(validate_request_limit("12"), 12)
        self.assertEqual(validate_request_limit(1), 1)
        self.assertEqual(validate_request_limit(HARD_MAX_REQUESTS),
                         HARD_MAX_REQUESTS)

    def test_invalid_limits_are_rejected(self):
        cases = (
            (0, "at least 1"),
            (-3, "at least 1"),
            (HARD_MAX_REQUESTS + 1, "exceeds safety maximum"),
            ("abc", "whole number"),
            (True, "whole number"),
        )
        for value, expected in cases:
            with self.subTest(value=value):
                with self.assertRaises(GuardError) as ctx:
                    validate_request_limit(value)
                self.assertIn(expected, str(ctx.exception))


class GuardValidationTests(unittest.TestCase):
    def test_requires_ownership_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = _write_scope(Path(tmp), "example.com\n")
            with self.assertRaises(GuardError) as ctx:
                load_guard(confirmed=False, scope_path=str(scope),
                           max_requests=10, target="https://example.com/")
        self.assertIn("ownership confirmation is required",
                      str(ctx.exception))
        self.assertIn("--poc-confirm-owned", str(ctx.exception))

    def test_requires_scope_path(self):
        for value in (None, "", "   "):
            with self.subTest(value=value):
                with self.assertRaises(GuardError) as ctx:
                    load_guard(confirmed=True, scope_path=value,
                               max_requests=10,
                               target="https://example.com/")
                self.assertIn("scope allowlist is required",
                              str(ctx.exception))
                self.assertIn("--scope FILE", str(ctx.exception))

    def test_scope_file_must_exist_and_have_an_allow_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            missing = folder / "missing.txt"
            with self.assertRaises(GuardError) as ctx:
                load_guard(confirmed=True, scope_path=str(missing),
                           max_requests=10, target="https://example.com/")
            self.assertIn("scope file not found", str(ctx.exception))

            for name, text in (("empty.txt", "\n# only a comment\n"),
                               ("deny.txt", "!example.com\n")):
                with self.subTest(name=name):
                    scope = _write_scope(folder, text, name)
                    with self.assertRaises(GuardError) as ctx:
                        load_guard(confirmed=True, scope_path=str(scope),
                                   max_requests=10,
                                   target="https://example.com/")
                    self.assertIn("has no allow rule", str(ctx.exception))

    def test_target_must_be_allowed_by_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            other = _write_scope(folder, "other.example\n", "other.txt")
            with self.assertRaises(GuardError) as ctx:
                load_guard(confirmed=True, scope_path=str(other),
                           max_requests=10, target="https://example.com/")
            self.assertIn("not allowed by scope", str(ctx.exception))
            self.assertIn("other.txt", str(ctx.exception))

            allowed = _write_scope(folder, "example.com\n", "allowed.txt")
            guard = load_guard(confirmed=True, scope_path=str(allowed),
                               max_requests=10,
                               target="https://example.com/")
            self.assertTrue(guard.ownership_confirmed)
            self.assertEqual(guard.target, "https://example.com/")
            self.assertEqual(guard.max_requests, 10)
            self.assertRegex(guard.scope.describe(), r"1 allow / 0 deny")

    def test_load_guard_defaults_limit_and_with_target_checks_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = _write_scope(Path(tmp), "*.example.com\n")
            guard = load_guard(confirmed=True, scope_path=str(scope),
                               max_requests=None,
                               target="https://a.example.com/")
            self.assertEqual(guard.max_requests, DEFAULT_MAX_REQUESTS)
            moved = guard.with_target("https://b.example.com/x")
            self.assertEqual(moved.target, "https://b.example.com/x")
            with self.assertRaises(GuardError) as ctx:
                guard.with_target("https://other.test/")
            self.assertIn("not allowed by scope", str(ctx.exception))
            with self.assertRaises(GuardError):
                guard.with_target("")

    def test_bare_host_is_checked_before_probe(self):
        self.assertEqual(
            bare_candidates("example.com"),
            ["https://example.com/", "http://example.com/"])
        self.assertEqual(
            bare_candidates("127.0.0.1:8080"),
            ["https://127.0.0.1:8080/", "http://127.0.0.1:8080/"])
        with tempfile.TemporaryDirectory() as tmp:
            scope = _write_scope(Path(tmp), "example.com\n")
            guard = load_guard(confirmed=True, scope_path=str(scope),
                               max_requests=5)
            self.assertEqual(guard.check_bare("example.com"),
                             "https://example.com/")
            with self.assertRaises(GuardError) as ctx:
                guard.check_bare("other.example")
            self.assertIn("not allowed by scope", str(ctx.exception))


class PlanSummaryTests(unittest.TestCase):
    def _guard(self, scope_text="example.com\n", limit=5):
        with tempfile.TemporaryDirectory() as tmp:
            scope = _write_scope(Path(tmp), scope_text)
            return load_guard(confirmed=True, scope_path=str(scope),
                              max_requests=limit,
                              target="https://example.com/")

    def test_module_description(self):
        self.assertEqual(describe_modules(None), "all enabled modules")
        self.assertEqual(describe_modules(None, 7),
                         "all enabled modules (7)")
        self.assertEqual(describe_modules(["poc.headers"]),
                         "1 selected (poc.headers)")
        self.assertEqual(describe_modules(["a", "b", "c", "d", "e"]),
                         "5 selected (a, b, c, +2 more)")

    def test_summary_contains_guard_fields_and_preview(self):
        guard = self._guard(limit=15)
        planned = [{"method": "GET", "url": f"https://example.com/p{i}"}
                   for i in range(1, 13)]
        text = plan_summary(guard, _FakePlanReport(planned),
                            ["poc.headers", "poc.exposure"], 5)
        lines = text.splitlines()
        self.assertEqual(lines[0], "Active PoC plan")
        self.assertIn("Target          : https://example.com/", text)
        self.assertIn("Ownership       : confirmed", text)
        self.assertIn("Scope           : 1 allow / 0 deny rule(s) from",
                      text)
        self.assertIn(f"Request limit   : 15 (safety max {HARD_MAX_REQUESTS})",
                      text)
        self.assertIn("Modules         : 2 selected "
                      "(poc.headers, poc.exposure)", text)
        self.assertIn("Planned requests: 12 (dry-run planning sent 0)", text)
        self.assertIn("1. GET     https://example.com/p1", text)
        self.assertIn("10. GET     https://example.com/p10", text)
        self.assertNotIn("https://example.com/p11", text)
        self.assertIn("... 2 more", text)
        self.assertNotIn("planning reached the request limit", text)

    def test_summary_notes_limit_and_blocked_count(self):
        guard = self._guard(limit=3)
        planned = [{"method": "POST", "url": f"https://example.com/{i}"}
                   for i in range(1, 4)]
        text = plan_summary(guard, _FakePlanReport(planned, blocked=2),
                            None, 4)
        self.assertIn("POST    https://example.com/1", text)
        self.assertIn("planning reached the request limit", text)
        self.assertIn("Blocked by scope: 2", text)
        self.assertIn("Modules         : all enabled modules (4)", text)


class ActivePlanTests(unittest.TestCase):
    def test_plan_active_uses_dry_run_and_sends_nothing(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, urlsplit(url).netloc + "\n")
                guard = load_guard(
                    confirmed=True, scope_path=str(scope), max_requests=5,
                    target=url)
                registry = PocRegistry()
                registry.discover()
                options = PocOptions(
                    url=url, rate=0, max_requests=guard.max_requests,
                    scope=guard.scope, soft404=False, crawl=False,
                    plugin_ids=["poc.headers"], dry_run=False,
                    artifacts_dir=folder / "artifacts")
                report, summary = plan_active(
                    registry, options, guard, options.plugin_ids,
                    len(registry.plugins))
                self.assertEqual(server.hits, [])
                self.assertFalse((folder / "artifacts").exists())
                self.assertTrue(report.dry_run)
                self.assertEqual(report.artifacts_dir, "")
                self.assertFalse(options.dry_run)
                self.assertFalse(report.findings)
        self.assertIn("Active PoC plan", summary)
        self.assertIn(f"Target          : {url}", summary)
        self.assertIn("Ownership       : confirmed", summary)
        self.assertIn(f"Scope           : 1 allow / 0 deny rule(s) from {scope}",
                      summary)
        self.assertIn("Request limit   : 5 (safety max 500)", summary)
        self.assertIn("Modules         : 1 selected (poc.headers)", summary)
        self.assertIn("Planned requests:", summary)
        self.assertIn("GET     " + url, summary)

    def test_plan_active_includes_bootstrap_and_login_in_summary(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, urlsplit(url).netloc + "\n")
                guard = load_guard(
                    confirmed=True, scope_path=str(scope), max_requests=10,
                    target=url)
                registry = PocRegistry()
                registry.discover()
                options = PocOptions(
                    url=url, rate=0, max_requests=guard.max_requests,
                    scope=guard.scope, soft404=False, crawl=False,
                    plugin_ids=["poc.headers"], dry_run=False,
                    artifacts_dir=folder / "artifacts",
                    browser_bootstrap=True, auto_login=True,
                    account_a="alice:secret123")
                report, summary = plan_active(
                    registry, options, guard, options.plugin_ids,
                    len(registry.plugins))
                self.assertEqual(server.hits, [])
                self.assertFalse((folder / "artifacts").exists())
                self.assertTrue(report.dry_run)
        origin = url.rstrip("/")
        self.assertIn("Login/bootstrap : bootstrap (planned)", summary)
        self.assertIn("Request limit   : 10 (safety max 500)", summary)
        self.assertIn("GET     " + url, summary)
        self.assertIn("POST    " + origin + "/login", summary)
        self.assertIn("Planned requests:", summary)
        self.assertNotIn("secret123", summary)

    def test_bootstrap_plan_respects_scope_and_limit(self):
        registry = PocRegistry()
        registry.discover()
        with _CountingServer() as (server, url):
            host = urlsplit(url).netloc
            scope = Scope.parse([host, "!re:/login$"], target=url)
            report = PocEngine(registry).run(PocOptions(
                url=url, rate=0, max_requests=20, dry_run=True, scope=scope,
                plugin_ids=["poc.headers"], soft404=False, crawl=False,
                browser_bootstrap=True, account_a="alice:secret123"))
            self.assertEqual(server.hits, [])
        origin = url.rstrip("/")
        planned = [(item["method"], item["url"])
                   for item in report.planned_requests]
        self.assertIn(("POST", origin + "/json/post/ceklogin"), planned)
        self.assertIn(("POST", origin + "/ceklogin"), planned)
        self.assertNotIn(("POST", origin + "/login"), planned)
        self.assertNotIn(("POST", origin + "/auth/login"), planned)


class PocActiveCliGuardTests(unittest.TestCase):
    def _run(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = main.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def _base(self, url, scope, out, *extra):
        return [
            "--poc", url, "--poc-confirm-owned", "--scope", str(scope),
            "--poc-only", "poc.headers", "--no-soft404", "--rate", "0",
            "--poc-out", str(out),
        ] + list(extra)

    def test_active_without_confirmation_is_refused_without_network(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, urlsplit(url).netloc + "\n")
                out = folder / "out"
                code, printed, errors = self._run([
                    "--poc", url, "--scope", str(scope),
                    "--poc-only", "poc.headers", "--poc-out", str(out),
                ])
                self.assertEqual(server.hits, [])
                self.assertFalse(out.exists())
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("guard error:", errors)
        self.assertIn("ownership confirmation is required", errors)
        self.assertIn("--poc-confirm-owned", errors)

    def test_active_without_scope_is_refused_without_network(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "out"
                code, printed, errors = self._run([
                    "--poc", url, "--poc-confirm-owned",
                    "--poc-only", "poc.headers", "--poc-out", str(out),
                ])
                self.assertEqual(server.hits, [])
                self.assertFalse(out.exists())
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("guard error:", errors)
        self.assertIn("scope allowlist is required", errors)
        self.assertIn("--scope FILE", errors)

    def test_active_out_of_scope_target_is_refused(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, "other.example\n")
                out = folder / "out"
                code, printed, errors = self._run(
                    self._base(url, scope, out))
                self.assertEqual(server.hits, [])
                self.assertFalse(out.exists())
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("not allowed by scope", errors)

    def test_active_empty_and_deny_only_scope_are_refused(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                for name, text in (("empty.txt", "# no rules\n"),
                                   ("deny.txt", "!example.com\n")):
                    with self.subTest(name=name):
                        scope = _write_scope(folder, text, name)
                        out = folder / name
                        code, printed, errors = self._run(
                            self._base(url, scope, out))
                        self.assertEqual(code, 2)
                        self.assertEqual(printed, "")
                        self.assertIn("has no allow rule", errors)
                self.assertEqual(server.hits, [])
                self.assertFalse((folder / "empty.txt").is_dir())
                self.assertFalse((folder / "deny.txt").is_dir())

    def test_active_request_limit_ceiling_is_refused(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, urlsplit(url).netloc + "\n")
                out = folder / "out"
                for value, expected in (
                        (HARD_MAX_REQUESTS + 1, "exceeds safety maximum"),
                        (0, "at least 1")):
                    with self.subTest(value=value):
                        code, printed, errors = self._run(
                            self._base(url, scope, out,
                                       "--max-requests", str(value)))
                        self.assertEqual(code, 2)
                        self.assertEqual(printed, "")
                        self.assertIn("guard error:", errors)
                        self.assertIn(expected, errors)
                self.assertEqual(server.hits, [])
                self.assertFalse(out.exists())

    def test_active_bare_host_is_checked_before_probe(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                bare = urlsplit(url).netloc
                scope = _write_scope(folder, "other.example\n")
                out = folder / "out"
                code, printed, errors = self._run([
                    "--poc", bare, "--poc-confirm-owned",
                    "--scope", str(scope), "--poc-out", str(out),
                ])
                self.assertEqual(server.hits, [])
                self.assertFalse(out.exists())
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("not allowed by scope", errors)

    def test_active_run_prints_plan_then_runs_within_limit(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, urlsplit(url).netloc + "\n")
                out = folder / "out"
                code, printed, errors = self._run(
                    self._base(url, scope, out, "--max-requests", "5"))
                hits = list(server.hits)
                self.assertTrue(out.is_dir())
                self.assertTrue((out / "poc-report.json").is_file())
        self.assertEqual(code, 0, errors)
        self.assertEqual(errors, "")
        self.assertTrue(hits)
        self.assertLessEqual(len(hits), 5)
        self.assertIn("Active PoC plan", printed)
        self.assertIn("Ownership       : confirmed", printed)
        self.assertIn(f"Scope           : 1 allow / 0 deny rule(s) from {scope}",
                      printed)
        self.assertIn("Request limit   : 5 (safety max 500)", printed)
        self.assertIn("Modules         : 1 selected (poc.headers)", printed)
        self.assertIn("Planned requests:", printed)
        self.assertIn("GET     " + url, printed)
        self.assertIn("Guard ok: starting active run.", printed)
        plan_at = printed.index("Active PoC plan")
        guard_at = printed.index("Guard ok: starting active run.")
        profile_at = printed.index("Profile: normal")
        self.assertLess(plan_at, guard_at)
        self.assertLess(guard_at, profile_at)

    def test_active_auto_login_blocks_out_of_scope_guesses(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder,
                                     urlsplit(url).netloc + "\n!re:login\n")
                out = folder / "out"
                code, printed, errors = self._run([
                    "--poc", url, "--poc-confirm-owned",
                    "--scope", str(scope), "--poc-only", "poc.headers",
                    "--no-soft404", "--no-crawl", "--rate", "0",
                    "--max-requests", "20", "--poc-out", str(out),
                    "--auto-login", "--as-a", "alice:secret123",
                ])
                hits = list(server.hits)
        self.assertEqual(code, 0, errors)
        self.assertEqual(errors, "")
        self.assertTrue(hits)
        self.assertFalse(any("login" in path for _method, path in hits),
                         hits)
        self.assertIn("Login/bootstrap : discovered (planned)", printed)
        self.assertNotIn("GET     " + url + "login", printed)
        self.assertNotIn("secret123", printed)

    def test_active_auto_login_requests_count_against_limit(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, urlsplit(url).netloc + "\n")
                out = folder / "out"
                code, printed, errors = self._run([
                    "--poc", url, "--poc-confirm-owned",
                    "--scope", str(scope), "--poc-only", "poc.headers",
                    "--no-soft404", "--no-crawl", "--rate", "0",
                    "--max-requests", "2", "--poc-out", str(out),
                    "--auto-login", "--as-a", "alice:secret123",
                ])
                hits = list(server.hits)
        self.assertEqual(code, 0, errors)
        self.assertEqual(len(hits), 2, hits)
        self.assertIn("Request limit   : 2 (safety max 500)", printed)
        self.assertIn("Guard ok: starting active run.", printed)

    def test_active_plan_summary_includes_auto_login_traffic(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, urlsplit(url).netloc + "\n")
                out = folder / "out"
                code, printed, errors = self._run([
                    "--poc", url, "--poc-confirm-owned",
                    "--scope", str(scope), "--poc-only", "poc.headers",
                    "--no-soft404", "--no-crawl", "--rate", "0",
                    "--max-requests", "5", "--poc-out", str(out),
                    "--auto-login", "--as-a", "alice:secret123",
                ])
                hits = list(server.hits)
        self.assertEqual(code, 0, errors)
        self.assertEqual(errors, "")
        self.assertLessEqual(len(hits), 5)
        self.assertIn("Login/bootstrap : discovered (planned)", printed)
        self.assertIn("Request limit   : 5 (safety max 500)", printed)
        self.assertIn("GET     " + url, printed)
        self.assertIn("GET     " + url + "login", printed)
        self.assertNotIn("secret123", printed)
        self.assertIn("Guard ok: starting active run.", printed)

    def test_active_default_request_limit_is_200(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                scope = _write_scope(folder, urlsplit(url).netloc + "\n")
                out = folder / "out"
                code, printed, errors = self._run(
                    self._base(url, scope, out))
                hits = list(server.hits)
        self.assertEqual(code, 0, errors)
        self.assertIn(f"Request limit   : {DEFAULT_MAX_REQUESTS} "
                      f"(safety max {HARD_MAX_REQUESTS})", printed)
        self.assertLessEqual(len(hits), DEFAULT_MAX_REQUESTS)
        self.assertTrue(hits)

    def test_dry_run_needs_no_confirmation_or_scope(self):
        with _CountingServer() as (server, url):
            code, printed, errors = self._run([
                "--poc", url, "--poc-dry-run",
                "--poc-only", "poc.headers", "--no-soft404", "--rate", "0",
            ])
            self.assertEqual(server.hits, [])
        self.assertEqual(code, 0, errors)
        self.assertEqual(errors, "")
        self.assertIn("Dry run: no requests will be sent", printed)
        self.assertNotIn("Active PoC plan", printed)

    def test_follow_action_requires_ownership_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, printed, errors = self._run([
                "--poc-follow", "1", "--poc-out", tmp,
            ])
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("guard error:", errors)
        self.assertIn("ownership confirmation is required", errors)


FAKE_FOLLOW_SQLMAP = '''\
import os
import sys

args = sys.argv[1:]
log_path = os.environ.get("FAKE_FOLLOW_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(" ".join(args) + "\\n")
if "--dbs" in args:
    print("[12:00:00] [INFO] fetching database names", flush=True)
    print("available databases [1]:", flush=True)
    print("[*] app", flush=True)
elif "--tables" in args:
    print("Database: app", flush=True)
    print("| users |", flush=True)
elif "--columns" in args:
    print("Table: users", flush=True)
    print("| Column | Type |", flush=True)
    print("| id | int |", flush=True)
elif "--dump" in args:
    print("[12:00:00] [INFO] dumped", flush=True)
elif "--sql-query" in args:
    print("| id | name |", flush=True)
    print("| 1 | admin |", flush=True)
'''


def _make_follow_report(folder: Path, urls) -> None:
    from core.poc_api import PocFinding, PocReport, PocResult, Status
    from core.plugin_api import Severity
    from poc import report as report_writer

    findings = []
    for url in urls:
        findings.append(PocFinding(
            title="sqlmap confirmed an injection", url=url, param="id",
            method="GET", plugin_id="poc.sqlmap", severity=Severity.HIGH,
            status=Status.CONFIRMED,
            extra={"sqlmap_url": url, "sqlmap_out": str(folder / "sqlmap")}))
    report = PocReport(target="http://target/", artifacts_dir=str(folder))
    report.results.append(PocResult(
        plugin_id="poc.sqlmap", plugin_name="sqlmap (delegated)",
        findings=findings))
    report_writer.sync_reports(report, folder, exports=True)


class RequestBudgetTests(unittest.TestCase):
    def test_budget_stops_at_limit(self):
        budget = RequestBudget(2)
        self.assertEqual(budget.limit, 2)
        self.assertEqual(budget.remaining, 2)
        self.assertFalse(budget.exhausted)
        self.assertTrue(budget.take())
        self.assertTrue(budget.take())
        self.assertTrue(budget.exhausted)
        self.assertEqual(budget.remaining, 0)
        self.assertFalse(budget.take())
        self.assertEqual(budget.used, 2)

    def test_invalid_budget_limit_is_rejected(self):
        with self.assertRaises(GuardError):
            RequestBudget(0)
        with self.assertRaises(GuardError):
            RequestBudget(HARD_MAX_REQUESTS + 1)


class ReplayAndFollowPlanTests(unittest.TestCase):
    def _guard(self, scope_text="example.com\n", limit=5, target=""):
        with tempfile.TemporaryDirectory() as tmp:
            scope = _write_scope(Path(tmp), scope_text)
            return load_guard(confirmed=True, scope_path=str(scope),
                              max_requests=limit, target=target)

    def test_plan_replay_checks_scope_and_shows_one_request(self):
        guard = self._guard(limit=7)
        text = plan_replay(guard, "post", "https://example.com/a?x=1")
        lines = text.splitlines()
        self.assertEqual(lines[0], "Active PoC plan (replay)")
        self.assertIn("Target          : https://example.com/a?x=1", text)
        self.assertIn("Ownership       : confirmed", text)
        self.assertIn("Scope           : 1 allow / 0 deny rule(s) from",
                      text)
        self.assertIn("Request limit   : 7 (safety max 500)", text)
        self.assertIn("Planned requests: 1 (replay sends one request)", text)
        self.assertIn("1. POST    https://example.com/a?x=1", text)
        with self.assertRaises(GuardError) as ctx:
            plan_replay(guard, "GET", "https://other.example/")
        self.assertIn("not allowed by scope", str(ctx.exception))

    def test_follow_plan_lists_steps_and_limit_note(self):
        guard = self._guard(limit=2)
        steps = [
            {"action": "dbs", "value": "",
             "url": "https://example.com/item?id=1"},
            {"action": "tables", "value": "app",
             "url": "https://example.com/search?q=x"},
            {"action": "dump", "value": "app.users",
             "url": "https://example.com/user?name=a"},
        ]
        text = follow_plan_summary(guard, steps, "dbs (Daftar database)")
        lines = text.splitlines()
        self.assertEqual(lines[0], "Active PoC plan (follow-up)")
        self.assertIn("Ownership       : confirmed", text)
        self.assertIn("Scope           : 1 allow / 0 deny rule(s) from",
                      text)
        self.assertIn("Request limit   : 2 (safety max 500)", text)
        self.assertIn("Action          : dbs (Daftar database)", text)
        self.assertIn("Planned requests: 3 (sqlmap follow-up; each step "
                      "counts as one request and the limit caps the total)",
                      text)
        self.assertIn("1. sqlmap dbs https://example.com/item?id=1", text)
        self.assertIn("2. sqlmap tables app https://example.com/search?q=x",
                      text)
        self.assertIn("3. sqlmap dump app.users "
                      "https://example.com/user?name=a", text)
        self.assertIn("request limit 2 reached; 1 step(s) will not run", text)

    def test_follow_plan_truncates_preview(self):
        guard = self._guard(limit=50)
        steps = [{"action": "dbs", "value": "",
                  "url": f"https://example.com/p{i}"} for i in range(12)]
        text = follow_plan_summary(guard, steps)
        self.assertIn("1. sqlmap dbs https://example.com/p0", text)
        self.assertIn("10. sqlmap dbs https://example.com/p9", text)
        self.assertNotIn("https://example.com/p10", text)
        self.assertIn("... 2 more", text)
        self.assertNotIn("will not run", text)


class FollowCliSafetyTests(unittest.TestCase):
    URL = "http://target/item?id=1"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.folder = self.root / "poc_out" / "target"
        self.folder.mkdir(parents=True)
        self.fake = self.root / "fake_sqlmap.py"
        self.fake.write_text(FAKE_FOLLOW_SQLMAP, "utf-8")
        self.log = self.root / "sqlmap.log"
        self.scope = _write_scope(self.root, "target\n")
        patcher = mock.patch.dict(os.environ, {
            "XHG_SQLMAP": str(self.fake),
            "FAKE_FOLLOW_LOG": str(self.log),
        })
        patcher.start()
        self.addCleanup(patcher.stop)

    def _run(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = main.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def _base(self, *extra):
        return [
            "--poc-follow", "1", "--poc-out", str(self.folder),
            "--poc-confirm-owned", "--scope", str(self.scope),
        ] + list(extra)

    def _calls(self):
        if not self.log.is_file():
            return []
        return [line for line in self.log.read_text("utf-8").splitlines()
                if line.strip()]

    def test_follow_without_scope_is_refused_before_sqlmap(self):
        _make_follow_report(self.folder, [self.URL])
        code, printed, errors = self._run([
            "--poc-follow", "1", "--poc-out", str(self.folder),
            "--poc-confirm-owned",
        ])
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("guard error:", errors)
        self.assertIn("scope allowlist is required", errors)
        self.assertEqual(self._calls(), [])

    def test_follow_empty_scope_is_refused_before_sqlmap(self):
        _make_follow_report(self.folder, [self.URL])
        empty = _write_scope(self.root, "# no rules\n", "empty.txt")
        code, printed, errors = self._run([
            "--poc-follow", "1", "--poc-out", str(self.folder),
            "--poc-confirm-owned", "--scope", str(empty),
        ])
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("has no allow rule", errors)
        self.assertEqual(self._calls(), [])

    def test_follow_out_of_scope_target_is_refused_before_sqlmap(self):
        _make_follow_report(self.folder, [self.URL])
        other = _write_scope(self.root, "other.example\n", "other.txt")
        code, printed, errors = self._run([
            "--poc-follow", "1", "--poc-out", str(self.folder),
            "--poc-confirm-owned", "--scope", str(other),
        ])
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("not allowed by scope", errors)
        self.assertEqual(self._calls(), [])

    def test_follow_all_checks_every_target_against_scope_first(self):
        urls = ["http://target/item?id=1", "http://target/other?x=1"]
        _make_follow_report(self.folder, urls)
        partial = _write_scope(self.root, "target/item\n", "partial.txt")
        code, printed, errors = self._run([
            "--poc-follow", "1", "--follow-all",
            "--poc-out", str(self.folder), "--poc-confirm-owned",
            "--scope", str(partial),
        ])
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("not allowed by scope", errors)
        self.assertEqual(self._calls(), [])

    def test_follow_request_limit_ceiling_is_refused(self):
        _make_follow_report(self.folder, [self.URL])
        for value, expected in (
                (HARD_MAX_REQUESTS + 1, "exceeds safety maximum"),
                (0, "at least 1")):
            with self.subTest(value=value):
                code, printed, errors = self._run(
                    self._base("--max-requests", str(value)))
                self.assertEqual(code, 2)
                self.assertEqual(printed, "")
                self.assertIn("guard error:", errors)
                self.assertIn(expected, errors)
        self.assertEqual(self._calls(), [])

    def test_follow_prints_plan_then_runs_within_limit(self):
        _make_follow_report(self.folder, [self.URL])
        code, printed, errors = self._run(self._base("--max-requests", "1"))
        calls = self._calls()
        self.assertEqual(code, 0, errors + printed)
        self.assertEqual(errors, "")
        self.assertEqual(len(calls), 1)
        self.assertIn("Active PoC plan (follow-up)", printed)
        self.assertIn("Ownership       : confirmed", printed)
        self.assertIn(f"Scope           : 1 allow / 0 deny rule(s) from "
                      f"{self.scope}", printed)
        self.assertIn("Request limit   : 1 (safety max 500)", printed)
        self.assertIn("Action          : dbs (Daftar database)", printed)
        self.assertIn("Planned requests: 1", printed)
        self.assertIn(f"sqlmap dbs {self.URL}", printed)
        self.assertIn("Guard ok: starting active follow-up.", printed)
        self.assertLess(printed.index("Active PoC plan"),
                        printed.index("Guard ok: starting active follow-up."))
        self.assertLess(printed.index("Guard ok: starting active follow-up."),
                        printed.index("sqlmap: tindak lanjut"))

    def test_follow_all_limit_caps_the_queue(self):
        urls = ["http://target/item?id=1", "http://target/search?q=hello",
                "http://target/user?name=alice"]
        _make_follow_report(self.folder, urls)
        code, printed, errors = self._run(self._base(
            "--follow-all", "--max-requests", "2"))
        calls = self._calls()
        self.assertEqual(code, 1, printed)
        self.assertEqual(errors, "")
        self.assertEqual(len(calls), 2)
        self.assertIn("Planned requests: 3", printed)
        self.assertIn("request limit 2 reached; 1 step(s) will not run",
                      printed)
        self.assertIn("Guard ok: starting active follow-up.", printed)
        self.assertIn("antrean: batas request tercapai (2/3 endpoint)", printed)
        self.assertIn("1 endpoint tidak dijalankan", printed)
        self.assertEqual(printed.count("=== antrean "), 2)

    def test_follow_auto_chain_stops_at_request_limit(self):
        _make_follow_report(self.folder, [self.URL])
        code, printed, errors = self._run(self._base(
            "--follow-auto", "--max-requests", "2"))
        calls = self._calls()
        self.assertEqual(code, 1, printed)
        self.assertEqual(errors, "")
        self.assertEqual(len(calls), 2)
        self.assertIn("Action          : auto chain", printed)
        self.assertIn("Request limit   : 2 (safety max 500)", printed)
        self.assertIn("Guard ok: starting active follow-up.", printed)
        self.assertIn("request limit reached", printed)

    def test_follow_list_stays_read_only_without_guard(self):
        _make_follow_report(self.folder, [self.URL])
        code, printed, errors = self._run([
            "--poc-follow", "list", "--poc-out", str(self.folder),
        ])
        self.assertEqual(code, 0, errors)
        self.assertEqual(errors, "")
        self.assertIn(self.URL, printed)
        self.assertNotIn("Active PoC plan", printed)
        self.assertNotIn("Guard ok", printed)
        self.assertEqual(self._calls(), [])


class _GuiVar:
    def __init__(self, value=""):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _GuiTree:
    def __init__(self):
        self._rows = {}
        self._seq = 0
        self._sel = ()

    def selection(self):
        return self._sel

    def set_selection(self, *iids):
        self._sel = tuple(iids)

    def get_children(self):
        return tuple(self._rows.keys())

    def insert(self, parent, index, **kw):
        self._seq += 1
        iid = "row%d" % self._seq
        self._rows[iid] = kw
        return iid

    def delete(self, *iids):
        for iid in iids:
            self._rows.pop(iid, None)

    def selection_set(self, iid):
        self._sel = (iid,)

    def see(self, iid):
        pass


class _GuiText:
    def __init__(self):
        self.text = ""

    def delete(self, *args):
        self.text = ""

    def insert(self, *args):
        self.text += str(args[-1])


class _GuiPanes:
    def __init__(self):
        self.selected = None

    def select(self, index):
        self.selected = index


class ReplayGuiGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util

        tk = types.ModuleType("tkinter")
        tk.StringVar = _GuiVar
        tk.BooleanVar = _GuiVar
        ttk = types.ModuleType("tkinter.ttk")

        class _Frame:
            pass

        ttk.Frame = _Frame
        ttk.Label = object
        ttk.Entry = object
        ttk.Button = object
        ttk.Checkbutton = object
        ttk.Combobox = object
        ttk.Notebook = object
        ttk.Treeview = object
        ttk.Scrollbar = object
        ttk.Toplevel = object
        filedialog = types.ModuleType("tkinter.filedialog")
        messagebox = types.ModuleType("tkinter.messagebox")
        messagebox.showinfo = lambda *a, **k: None
        messagebox.showerror = lambda *a, **k: None
        messagebox.askokcancel = lambda *a, **k: True
        tk.ttk = ttk
        tk.filedialog = filedialog
        tk.messagebox = messagebox
        ui_pkg = types.ModuleType("ui")
        ui_pkg.__path__ = [str(BASE / "ui")]
        fake = {
            "tkinter": tk, "tkinter.ttk": ttk,
            "tkinter.filedialog": filedialog,
            "tkinter.messagebox": messagebox, "ui": ui_pkg,
        }
        with mock.patch.dict(sys.modules, fake):
            spec = importlib.util.spec_from_file_location(
                "ui.poc_tab", BASE / "ui" / "poc_tab.py")
            cls.module = importlib.util.module_from_spec(spec)
            sys.modules["ui.poc_tab"] = cls.module
            spec.loader.exec_module(cls.module)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.server = _CountingServer()
        self.server_obj, self.url = self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.host_scope = _write_scope(
            self.root, urlsplit(self.url).netloc + "\n")

    def _tab(self, *, confirmed=True, scope="", limit=""):
        tab = object.__new__(self.module.PocTab)
        tab.var_confirm = _GuiVar(confirmed)
        tab.var_scope = _GuiVar(scope)
        tab.var_max = _GuiVar(limit)
        tab.var_insecure = _GuiVar(False)
        tab.var_cookie = _GuiVar("")
        tab.var_status = _GuiVar("idle")
        tab.report = SimpleNamespace(dry_run=False)
        tab.tree = _GuiTree()
        tab._items = {}
        tab.req_tree = _GuiTree()
        tab._exchanges = {}
        tab.panes = _GuiPanes()
        tab.detail = _GuiText()
        return tab

    def _select_finding(self, tab, method, url):
        tab.tree.set_selection("f1")
        tab._items["f1"] = SimpleNamespace(method=method, url=url)

    def _boxes(self, confirm=True):
        ask = mock.MagicMock(return_value=confirm)
        err = mock.MagicMock()
        for name, replacement in (("askokcancel", ask), ("showerror", err)):
            patcher = mock.patch.object(self.module.messagebox, name,
                                        replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        return ask, err

    def test_replay_without_confirmation_is_refused_without_request(self):
        tab = self._tab(confirmed=False, scope=str(self.host_scope),
                        limit="5")
        self._select_finding(tab, "GET", self.url)
        ask, err = self._boxes()
        tab.replay()
        self.assertEqual(self.server_obj.hits, [])
        ask.assert_not_called()
        err.assert_called_once()
        self.assertEqual(err.call_args[0][0], "PoC safety")
        self.assertIn("ownership confirmation is required",
                      err.call_args[0][1])
        self.assertEqual(tab.var_status.get(), "replay refused")

    def test_replay_without_scope_is_refused_without_request(self):
        tab = self._tab(confirmed=True, scope="", limit="5")
        self._select_finding(tab, "GET", self.url)
        ask, err = self._boxes()
        tab.replay()
        self.assertEqual(self.server_obj.hits, [])
        ask.assert_not_called()
        err.assert_called_once()
        self.assertIn("scope allowlist is required", err.call_args[0][1])
        self.assertEqual(tab.var_status.get(), "replay refused")

    def test_replay_out_of_scope_url_is_refused_without_request(self):
        other = _write_scope(self.root, "other.example\n", "other.txt")
        tab = self._tab(confirmed=True, scope=str(other), limit="5")
        self._select_finding(tab, "GET", self.url)
        ask, err = self._boxes()
        tab.replay()
        self.assertEqual(self.server_obj.hits, [])
        ask.assert_not_called()
        err.assert_called_once()
        self.assertIn("not allowed by scope", err.call_args[0][1])

    def test_replay_invalid_limit_is_refused_without_request(self):
        for value, expected in (
                (str(HARD_MAX_REQUESTS + 1), "exceeds safety maximum"),
                ("0", "at least 1")):
            with self.subTest(value=value):
                tab = self._tab(confirmed=True, scope=str(self.host_scope),
                                limit=value)
                self._select_finding(tab, "GET", self.url)
                with mock.patch.object(
                        self.module.messagebox, "askokcancel") as ask, \
                        mock.patch.object(
                            self.module.messagebox, "showerror") as err:
                    tab.replay()
                    self.assertEqual(self.server_obj.hits, [])
                    ask.assert_not_called()
                    err.assert_called_once()
                    self.assertEqual(err.call_args[0][0], "PoC safety")
                    self.assertIn(expected, err.call_args[0][1])

    def test_replay_cancel_shows_plan_and_sends_nothing(self):
        tab = self._tab(confirmed=True, scope=str(self.host_scope),
                        limit="5")
        self._select_finding(tab, "GET", self.url)
        ask, err = self._boxes(confirm=False)
        tab.replay()
        self.assertEqual(self.server_obj.hits, [])
        err.assert_not_called()
        ask.assert_called_once()
        title, text = ask.call_args[0][:2]
        self.assertEqual(title, "Confirm replay")
        self.assertIn("Active PoC plan (replay)", text)
        self.assertIn(f"Target          : {self.url}", text)
        self.assertIn("Ownership       : confirmed", text)
        self.assertIn(f"Scope           : 1 allow / 0 deny rule(s) from "
                      f"{self.host_scope}", text)
        self.assertIn("Request limit   : 5 (safety max 500)", text)
        self.assertIn("Planned requests: 1 (replay sends one request)", text)
        self.assertIn(f"GET     {self.url}", text)
        self.assertIn("Send this request?", text)
        self.assertEqual(tab.var_status.get(), "cancelled before replay")

    def test_replay_confirm_sends_one_request(self):
        tab = self._tab(confirmed=True, scope=str(self.host_scope),
                        limit="1")
        self._select_finding(tab, "post", self.url)
        ask, err = self._boxes(confirm=True)
        tab.replay()
        self.assertEqual(len(self.server_obj.hits), 1)
        self.assertEqual(self.server_obj.hits[0], ("POST", "/"))
        err.assert_not_called()
        self.assertEqual(ask.call_args[0][0], "Confirm replay")
        self.assertIn("Request limit   : 1 (safety max 500)",
                      ask.call_args[0][1])
        self.assertIn(f"POST    {self.url}", ask.call_args[0][1])
        self.assertEqual(tab.panes.selected, 1)
        self.assertTrue(tab.req_tree.get_children())
        self.assertTrue(tab.detail.text)

    def test_replay_uses_selected_exchange_and_default_limit(self):
        tab = self._tab(confirmed=True, scope=str(self.host_scope), limit="")
        tab.req_tree.set_selection("r1")
        tab._exchanges["r1"] = SimpleNamespace(method="HEAD", url=self.url)
        ask, err = self._boxes(confirm=True)
        tab.replay()
        self.assertEqual(self.server_obj.hits, [("HEAD", "/")])
        err.assert_not_called()
        self.assertIn(f"Request limit   : {DEFAULT_MAX_REQUESTS} "
                      f"(safety max {HARD_MAX_REQUESTS})",
                      ask.call_args[0][1])
        self.assertIn(f"HEAD    {self.url}", ask.call_args[0][1])


if __name__ == "__main__":
    unittest.main()
