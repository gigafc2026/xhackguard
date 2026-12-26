"""Tests for the PoC dry-run planner (no request leaves the process)."""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from core.http_client import BudgetExceeded, HttpClient  # noqa: E402
from core.poc_api import PocReport  # noqa: E402
from core.scope import Scope  # noqa: E402
from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from poc.report import write_markdown  # noqa: E402
from poc.state import RunState  # noqa: E402


def _markdown(report):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "report.md"
        write_markdown(report, path)
        return path.read_text(encoding="utf-8")


class _CountingHandler(http.server.BaseHTTPRequestHandler):
    def _respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.server.hits.append((self.command, self.path))
        body = b"<html><title>dry-run fixture</title></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _respond
    do_HEAD = _respond
    do_POST = _respond
    do_OPTIONS = _respond
    do_PUT = _respond
    do_DELETE = _respond

    def log_message(self, *args):
        pass


class _CountingServer:
    def __enter__(self):
        self.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), _CountingHandler)
        self.server.hits = []
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{port}/"
        return self.server, self.url

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        return False


def _registry():
    registry = PocRegistry()
    registry.discover()
    return registry


class HttpClientDryRunTests(unittest.TestCase):
    def test_http_client_dry_run_never_attempts_network(self):
        client = HttpClient(
            scope=Scope.for_target("https://a.example/"), dry_run=True,
            rate=1000, max_requests=2)
        with mock.patch.object(
                HttpClient, "_attempt",
                side_effect=AssertionError("network must not be used")):
            first = client.get("https://a.example/a?x=1",
                               headers={"X-Test": "1"})
            self.assertTrue(first.dry_run)
            self.assertTrue(first.blocked)
            self.assertEqual(first.status, 0)
            self.assertEqual(first.request_headers.get("X-Test"), "1")
            self.assertEqual(first.request_body, b"")
            post = client.post("https://a.example/b", data="x=1")
            self.assertTrue(post.dry_run)
            self.assertEqual(post.method, "POST")
            self.assertEqual(post.request_body, b"x=1")
            self.assertEqual(client.count, 2)
            outside = client.get("https://b.example/")
            self.assertTrue(outside.blocked)
            self.assertFalse(outside.dry_run)
            self.assertEqual(client.blocked, 1)
            with self.assertRaises(BudgetExceeded):
                client.get("https://a.example/c")
        self.assertEqual(len(client.records), 3)
        self.assertEqual(client.count, 2)


class EngineDryRunTests(unittest.TestCase):
    def test_engine_dry_run_lists_requests_and_sends_nothing(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            logs = []
            exchanges = []
            options = PocOptions(
                url=url, rate=0, max_requests=20, dry_run=True,
                plugin_ids=["poc.headers", "poc.exposure"])
            report = PocEngine(registry).run(
                options, on_log=logs.append,
                on_exchange=exchanges.append)
            self.assertEqual(server.hits, [])
        self.assertTrue(report.dry_run)
        self.assertEqual(report.findings, [])
        self.assertFalse(any(result.findings for result in report.results))
        self.assertGreaterEqual(len(report.planned_requests), 2)
        self.assertEqual(report.requests, len(report.planned_requests))
        planned = [(item["method"], item["url"])
                   for item in report.planned_requests]
        self.assertIn(("GET", url), planned)
        self.assertIn(("GET", url + ".env"), planned)
        self.assertTrue(any(
            item_url.startswith(url) for _, item_url in planned))
        for item in report.planned_requests:
            self.assertEqual(sorted(item), ["method", "url"])
        self.assertEqual(len(exchanges), len(report.planned_requests))
        self.assertTrue(all(exchange.dry_run for exchange in exchanges))
        self.assertTrue(all(exchange.blocked for exchange in exchanges))
        joined = "\n".join(logs)
        self.assertIn("Dry run: no requests will be sent", joined)
        self.assertIn("soft-404 reference planned: GET " + url, joined)
        self.assertIn("plan   1  GET", joined)
        self.assertIn(f"GET     {url}.env", joined)
        payload = report.to_dict()
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["planned_requests"],
                         report.planned_requests)
        json.dumps(payload)
        markdown = _markdown(report)
        self.assertIn("Dry run:", markdown)
        self.assertIn("## Planned requests", markdown)
        self.assertIn(f"GET {url}.env", markdown)

    def test_engine_dry_run_ignores_state_artifacts_and_oob_listener(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                state_path = folder / "state.json"
                state = RunState(path=state_path, target=url)
                state.completed = {"poc.headers": {"requests": 1}}
                state.save()
                before = state_path.read_text(encoding="utf-8")
                artifacts = folder / "artifacts"
                logs = []
                with mock.patch("poc.engine.make_oob",
                                side_effect=AssertionError("OOB started")):
                    report = PocEngine(registry).run(
                        PocOptions(
                            url=url, rate=0, max_requests=20, dry_run=True,
                            plugin_ids=["poc.headers", "poc.exposure"],
                            soft404=False, crawl=False,
                            artifacts_dir=artifacts, oob_enabled=True,
                            state=state),
                        on_log=logs.append)
                self.assertEqual(server.hits, [])
                self.assertEqual(state_path.read_text(encoding="utf-8"),
                                 before)
                self.assertFalse(artifacts.exists())
        self.assertIn("Dry run: OOB listener skipped", "\n".join(logs))
        planned = [(item["method"], item["url"])
                   for item in report.planned_requests]
        self.assertIn(("GET", url), planned)
        self.assertIn(("GET", url + ".env"), planned)
        self.assertEqual(report.artifacts_dir, "")
        self.assertEqual(report.skipped, [])

    def test_engine_dry_run_manual_login_does_not_leak_password(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            logs = []
            report = PocEngine(registry).run(
                PocOptions(
                    url=url, rate=0, max_requests=20, dry_run=True,
                    plugin_ids=["poc.headers"], soft404=False, crawl=False,
                    login_url=url + "login",
                    login_fields=["user={user}", "pass={pass}"],
                    account_a="alice:secret123"),
                on_log=logs.append)
            self.assertEqual(server.hits, [])
        planned = [(item["method"], item["url"])
                   for item in report.planned_requests]
        self.assertIn(("GET", url + "login"), planned)
        self.assertIn(("POST", url + "login"), planned)
        self.assertEqual(report.login_source, "manual")
        self.assertEqual(report.login, "planned")
        dumped = json.dumps(report.to_dict())
        markdown = _markdown(report)
        self.assertNotIn("secret123", dumped)
        self.assertNotIn("secret123", markdown)
        self.assertNotIn("secret123", "\n".join(logs))
        self.assertIn("plan", "\n".join(logs))

    def test_engine_dry_run_auto_login_plans_discovery_without_network(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            logs = []
            report = PocEngine(registry).run(
                PocOptions(
                    url=url, rate=0, max_requests=20, dry_run=True,
                    plugin_ids=["poc.headers"], soft404=False, crawl=False,
                    auto_login=True, account_a="alice:secret123"),
                on_log=logs.append)
            self.assertEqual(server.hits, [])
        joined = "\n".join(logs)
        self.assertIn("auto-login discovery planned", joined)
        planned = [(item["method"], item["url"])
                   for item in report.planned_requests]
        origin = url.rstrip("/")
        self.assertIn(("GET", url), planned)
        self.assertIn(("GET", origin + "/login"), planned)
        self.assertIn(("GET", origin + "/signin"), planned)
        self.assertIn(("GET", origin + "/sign-in"), planned)
        self.assertEqual(report.login_source, "discovered")
        self.assertEqual(report.login, "planned")
        dumped = json.dumps(report.to_dict())
        self.assertNotIn("secret123", dumped)
        self.assertNotIn("secret123", joined)

    def test_engine_dry_run_auto_login_respects_scope(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            host = urlsplit(url).netloc
            scope = Scope.parse([host, "!re:login"], target=url)
            logs = []
            report = PocEngine(registry).run(
                PocOptions(
                    url=url, rate=0, max_requests=20, dry_run=True,
                    scope=scope, plugin_ids=["poc.headers"],
                    soft404=False, crawl=False, auto_login=True,
                    account_a="alice:secret123"),
                on_log=logs.append)
            self.assertEqual(server.hits, [])
        planned = [item["url"] for item in report.planned_requests]
        self.assertNotIn(url + "login", planned)
        self.assertIn(url + "signin", planned)
        self.assertIn("auto-login discovery request out of scope skipped: "
                      "GET " + url + "login", "\n".join(logs))

    def test_engine_dry_run_auto_login_respects_request_limit(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            logs = []
            report = PocEngine(registry).run(
                PocOptions(
                    url=url, rate=0, max_requests=2, dry_run=True,
                    plugin_ids=["poc.headers"], soft404=False, crawl=False,
                    auto_login=True, account_a="alice:secret123"),
                on_log=logs.append)
            self.assertEqual(server.hits, [])
        planned = [item["url"] for item in report.planned_requests]
        self.assertEqual(planned, [url, url + "login"])
        self.assertIn("request limit reached while planning auto-login "
                      "discovery", "\n".join(logs))

    def test_engine_dry_run_bootstrap_plans_steps_and_respects_scope(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            host = urlsplit(url).netloc
            scope = Scope.parse([host, "!re:/login$"], target=url)
            logs = []
            report = PocEngine(registry).run(
                PocOptions(
                    url=url, rate=0, max_requests=20, dry_run=True,
                    scope=scope, plugin_ids=["poc.headers"],
                    soft404=False, crawl=False, browser_bootstrap=True,
                    account_a="alice:secret123"),
                on_log=logs.append)
            self.assertEqual(server.hits, [])
        origin = url.rstrip("/")
        planned = [(item["method"], item["url"])
                   for item in report.planned_requests]
        self.assertIn(("GET", url), planned)
        self.assertIn(("POST", origin + "/json/post/ceklogin"), planned)
        self.assertIn(("POST", origin + "/ceklogin"), planned)
        self.assertNotIn(("POST", origin + "/login"), planned)
        self.assertNotIn(("POST", origin + "/auth/login"), planned)
        self.assertEqual(report.login_source, "bootstrap")
        self.assertIn("bootstrap planned", "\n".join(logs))
        self.assertIn("bootstrap request out of scope skipped: POST "
                      + origin + "/login", "\n".join(logs))
        self.assertNotIn("secret123", json.dumps(report.to_dict()))

    def test_engine_dry_run_bootstrap_respects_request_limit(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            logs = []
            report = PocEngine(registry).run(
                PocOptions(
                    url=url, rate=0, max_requests=2, dry_run=True,
                    plugin_ids=["poc.headers"], soft404=False, crawl=False,
                    browser_bootstrap=True, account_a="alice:secret123"),
                on_log=logs.append)
            self.assertEqual(server.hits, [])
        planned = [(item["method"], item["url"])
                   for item in report.planned_requests]
        self.assertEqual(len(planned), 2)
        self.assertEqual(planned, [("GET", url), ("GET", url)])
        self.assertIn("request limit reached while planning bootstrap",
                      "\n".join(logs))

    def test_engine_dry_run_reports_out_of_scope_target_without_network(self):
        registry = _registry()
        with _CountingServer() as (server, url):
            scope = Scope.parse(["other.example"], target=url)
            report = PocEngine(registry).run(
                PocOptions(url=url, rate=0, dry_run=True, scope=scope))
            self.assertEqual(server.hits, [])
        self.assertTrue(report.dry_run)
        self.assertEqual(report.planned_requests, [])
        self.assertTrue(any(not result.ok for result in report.results))


class PocDryRunCliTests(unittest.TestCase):
    def _run(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = main.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_dry_run_prints_plan_and_writes_nothing(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                out = folder / "poc-out"
                json_path = folder / "poc.json"
                code, printed, errors = self._run([
                    "--poc", url, "--poc-dry-run",
                    "--poc-only", "poc.headers,poc.exposure",
                    "--max-requests", "20", "--rate", "0",
                    "--poc-out", str(out),
                    "--poc-json", str(json_path),
                ])
                self.assertEqual(code, 0, errors)
                self.assertEqual(server.hits, [])
                self.assertFalse(out.exists())
                self.assertFalse(json_path.exists())
        self.assertIn("Dry run: no requests will be sent", printed)
        self.assertIn("plan   1  GET", printed)
        self.assertIn(f"GET     {url}.env", printed)
        self.assertIn("Dry run wrote no artifacts and sent no requests.",
                      printed)
        self.assertIn("request(s) planned, 0 sent", printed)
        self.assertNotIn("Artifacts ->", printed)

    def test_cli_dry_run_login_plans_requests_without_password(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "poc-out"
                code, printed, errors = self._run([
                    "--poc", url, "--poc-dry-run",
                    "--poc-only", "poc.headers",
                    "--max-requests", "20", "--rate", "0",
                    "--poc-out", str(out), "--no-soft404",
                    "--login-url", url + "login",
                    "--login-field", "user={user}",
                    "--login-field", "pass={pass}",
                    "--as-a", "alice:secret123",
                ])
                self.assertEqual(code, 0, errors)
                self.assertEqual(server.hits, [])
                self.assertFalse(out.exists())
        self.assertIn(f"GET     {url}login", printed)
        self.assertIn(f"POST    {url}login", printed)
        self.assertIn("login submit planned", printed)
        self.assertNotIn("secret123", printed)
        self.assertNotIn("secret123", errors)

    def test_cli_dry_run_auto_login_plans_scope_and_limit(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                host = urlsplit(url).netloc
                scope = folder / "scope.txt"
                scope.write_text(host + "\n!re:login\n", encoding="utf-8")
                out = folder / "poc-out"
                code, printed, errors = self._run([
                    "--poc", url, "--poc-dry-run",
                    "--poc-only", "poc.headers", "--no-soft404",
                    "--no-crawl", "--rate", "0",
                    "--max-requests", "2", "--scope", str(scope),
                    "--auto-login", "--as-a", "alice:secret123",
                    "--poc-out", str(out),
                ])
                self.assertEqual(code, 0, errors)
                self.assertEqual(server.hits, [])
                self.assertFalse(out.exists())
        self.assertIn("auto-login discovery planned", printed)
        self.assertIn("GET     " + url, printed)
        self.assertIn("GET     " + url + "signin", printed)
        self.assertNotIn("GET     " + url + "login", printed)
        self.assertIn("request limit reached while planning auto-login "
                      "discovery", printed)
        self.assertNotIn("secret123", printed)
        self.assertNotIn("secret123", errors)

    def test_cli_dry_run_bare_host_is_rejected_without_probe(self):
        with mock.patch("poc.target.normalize",
                        side_effect=AssertionError("network probe used")):
            code, printed, errors = self._run(
                ["--poc", "127.0.0.1:9", "--poc-dry-run"])
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("absolute http(s) URL", errors)
        self.assertIn("no request was sent", errors)

    def test_cli_dry_run_requires_url_and_rejects_follow(self):
        code, printed, errors = self._run(["--poc-dry-run"])
        self.assertEqual(code, 2)
        self.assertEqual(printed, "")
        self.assertIn("--poc URL is required", errors)
        code, printed, errors = self._run([
            "--poc", "http://127.0.0.1:9/", "--poc-dry-run",
            "--poc-follow", "list",
        ])
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined with --poc-follow", errors)

    def test_cli_dry_run_scope_denied_target_returns_one(self):
        with _CountingServer() as (server, url):
            with tempfile.TemporaryDirectory() as tmp:
                scope = Path(tmp) / "scope.txt"
                scope.write_text("other.example\n", encoding="utf-8")
                code, printed, errors = self._run([
                    "--poc", url, "--poc-dry-run", "--scope", str(scope),
                ])
                self.assertEqual(server.hits, [])
        self.assertEqual(code, 1)
        self.assertIn("0 request(s) planned, 0 sent", printed)
        self.assertIn("dry-run error engine", errors)

    def test_report_defaults_keep_planned_fields_empty(self):
        payload = PocReport(target="http://target/").to_dict()
        self.assertFalse(payload["dry_run"])
        self.assertEqual(payload["planned_requests"], [])


if __name__ == "__main__":
    unittest.main()
