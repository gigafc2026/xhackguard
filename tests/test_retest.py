"""Retest status and evidence fields (curl, request, response)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core import baseline  # noqa: E402
from core.http_client import HttpResult  # noqa: E402
from core.poc_api import (PocFinding, PocReport, PocResult, Status,  # noqa: E402
                          RETEST_EXISTING, RETEST_NEW, RETEST_RESOLVED)
from core.plugin_api import Severity  # noqa: E402
from core.poc_util import curl_command, raw_request, raw_response  # noqa: E402
from poc import report as report_writer  # noqa: E402
from poc import retest  # noqa: E402
from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.exporters import export_poc_html, export_poc_sarif  # noqa: E402
from poc.registry import PocRegistry  # noqa: E402
from tests.fixtures import poc_server  # noqa: E402


def finding(title, url="/x", plugin="poc.xss"):
    return PocFinding(title=title, url=url, method="GET", plugin_id=plugin,
                      severity=Severity.HIGH, status=Status.CONFIRMED)


class RetestStatusTests(unittest.TestCase):
    def _report(self, *results):
        report = PocReport(target="http://target/")
        report.results.extend(results)
        return report

    def test_new_and_existing_findings(self):
        live = finding("A")
        known = {live.fingerprint()}
        report = self._report(PocResult(
            plugin_id="poc.xss", plugin_name="xss", findings=[live]))
        fresh = finding("B", url="/y")
        report.results[0].findings.append(fresh)
        retest.apply(report, known,
                     {live.fingerprint(): baseline.item_from_finding(live)})
        self.assertEqual(live.retest, RETEST_EXISTING)
        self.assertEqual(fresh.retest, RETEST_NEW)
        self.assertEqual(report.resolved, [])

    def test_partial_run_does_not_mark_other_modules_missing(self):
        xss = finding("XSS", plugin="poc.xss")
        sqli = finding("SQLi", url="/item?id=1", plugin="poc.sqli")
        details = {xss.fingerprint(): baseline.item_from_finding(xss),
                   sqli.fingerprint(): baseline.item_from_finding(sqli)}
        report = self._report(PocResult(
            plugin_id="poc.xss", plugin_name="xss", findings=[]))
        retest.apply(report, set(details), details)
        self.assertEqual([f.title for f in report.resolved], ["XSS"])
        self.assertEqual(report.resolved[0].retest, RETEST_RESOLVED)

    def test_only_ran_modules_produce_hilang(self):
        sqli = finding("SQLi", url="/item?id=1", plugin="poc.sqli")
        details = {sqli.fingerprint(): baseline.item_from_finding(sqli)}
        report = self._report(PocResult(
            plugin_id="poc.xss", plugin_name="xss", findings=[]))
        retest.apply(report, set(details), details)
        self.assertEqual(report.resolved, [])

    def test_failed_module_does_not_mark_hilang(self):
        xss = finding("XSS", plugin="poc.xss")
        details = {xss.fingerprint(): baseline.item_from_finding(xss)}
        report = self._report(PocResult(
            plugin_id="poc.xss", plugin_name="xss", ok=False,
            error="timeout", findings=[]))
        retest.apply(report, set(details), details)
        self.assertEqual(report.resolved, [])

    def test_budget_exhausted_module_does_not_mark_hilang(self):
        xss = finding("XSS", plugin="poc.xss")
        details = {xss.fingerprint(): baseline.item_from_finding(xss)}
        report = self._report(PocResult(
            plugin_id="poc.xss", plugin_name="xss", ok=True,
            note="budget: request budget of 30 exhausted", findings=[]))
        retest.apply(report, set(details), details)
        self.assertEqual(report.resolved, [])

    def test_old_baseline_without_metadata_is_not_marked_hilang(self):
        xss = finding("XSS", plugin="poc.xss")
        report = self._report(PocResult(
            plugin_id="poc.xss", plugin_name="xss", findings=[]))
        retest.apply(report, {xss.fingerprint()}, {})
        self.assertEqual(report.resolved, [])

    def test_resolved_entry_keeps_metadata(self):
        xss = finding("XSS", url="/search?q=1", plugin="poc.xss")
        item = baseline.item_from_finding(xss)
        report = self._report(PocResult(
            plugin_id="poc.xss", plugin_name="xss", findings=[]))
        retest.apply(report, {xss.fingerprint()},
                     {xss.fingerprint(): item})
        self.assertEqual(len(report.resolved), 1)
        gone = report.resolved[0]
        self.assertEqual(gone.title, "XSS")
        self.assertEqual(gone.url, "/search?q=1")
        self.assertEqual(gone.plugin_id, "poc.xss")
        self.assertEqual(gone.retest, RETEST_RESOLVED)

    def test_explicit_modules_override(self):
        xss = finding("XSS", plugin="poc.xss")
        sqli = finding("SQLi", plugin="poc.sqli")
        details = {xss.fingerprint(): baseline.item_from_finding(xss),
                   sqli.fingerprint(): baseline.item_from_finding(sqli)}
        report = self._report(PocResult(
            plugin_id="poc.xss", plugin_name="xss", findings=[]))
        retest.apply(report, set(details), details,
                     modules=["poc.xss", "poc.sqli"])
        self.assertEqual(sorted(f.title for f in report.resolved),
                         ["SQLi", "XSS"])


class BaselineMetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "baseline.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_items_round_trip(self):
        item = finding("XSS", url="/search?q=1")
        details = {item.fingerprint(): baseline.item_from_finding(item)}
        baseline.save(self.path, set(details), "http://target/", details=details)
        loaded = baseline.load_items(self.path)
        self.assertEqual(loaded[item.fingerprint()]["title"], "XSS")
        self.assertEqual(loaded[item.fingerprint()]["plugin_id"], "poc.xss")
        self.assertEqual(baseline.load(self.path), set(details))

    def test_old_file_without_items_loads_empty(self):
        baseline.save(self.path, {"fp"}, "http://target/")
        self.assertEqual(baseline.load_items(self.path), {})
        self.assertEqual(baseline.load(self.path), {"fp"})


class EvidenceHelperTests(unittest.TestCase):
    def setUp(self):
        self.result = HttpResult(
            url="http://target/item?q=1", method="POST", status=200,
            reason="OK", headers={"content-type": "text/html"},
            body=b"<html>ok</html>",
            request_headers={"Content-Type": "application/x-www-form-urlencoded",
                             "Cookie": "sid=abc", "X-Test": "1"},
            request_body=b"a=1")

    def test_curl_contains_method_headers_cookie_and_body(self):
        command = curl_command(self.result)
        self.assertTrue(command.startswith("curl -sk -i -X POST "))
        self.assertIn("Cookie: sid=abc", command)
        self.assertIn("X-Test: 1", command)
        self.assertIn("--data", command)
        self.assertIn("a=1", command)
        self.assertIn("http://target/item?q=1", command)

    def test_raw_request_contains_line_headers_and_body(self):
        text = raw_request(self.result)
        self.assertTrue(text.startswith("POST /item?q=1 HTTP/1.1"))
        self.assertIn("Host: target", text)
        self.assertIn("Cookie: sid=abc", text)
        self.assertTrue(text.endswith("a=1"))

    def test_raw_response_contains_status_headers_and_body(self):
        text = raw_response(self.result)
        self.assertTrue(text.startswith("HTTP/1.1 200 OK"))
        self.assertIn("content-type: text/html", text)
        self.assertIn("<html>ok</html>", text)


class ReportEvidenceTests(unittest.TestCase):
    def _report(self):
        report = PocReport(target="http://target/")
        live = finding("XSS", url="/search?q=1")
        live.retest = RETEST_NEW
        live.curl = "curl -sk -i -X GET 'http://target/search?q=1'"
        live.request = "GET /search?q=1 HTTP/1.1\nHost: target\n\n"
        live.response = "HTTP/1.1 200 OK\n\n<html>ok</html>"
        report.results.append(PocResult(
            plugin_id="poc.xss", plugin_name="xss", findings=[live]))
        gone = finding("Old SQLi", url="/item?id=1", plugin="poc.sqli")
        gone.retest = RETEST_RESOLVED
        report.resolved.append(gone)
        return report

    def test_markdown_has_evidence_and_retest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            report_writer.write_markdown(self._report(), path)
            text = path.read_text("utf-8")
        self.assertIn("**Curl**", text)
        self.assertIn("**Request**", text)
        self.assertIn("**Response**", text)
        self.assertIn("Retest: **baru**", text)
        self.assertIn("## Hilang", text)
        self.assertIn("Old SQLi", text)

    def test_html_and_sarif_and_json_have_evidence_and_retest(self):
        report = self._report()
        html = export_poc_html(report)
        self.assertIn("<b>Curl</b>", html)
        self.assertIn("<b>Request</b>", html)
        self.assertIn("<b>Response</b>", html)
        self.assertIn("retest: hilang", html)
        sarif = json.loads(export_poc_sarif(report))
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["properties"]["retest"], RETEST_NEW)
        self.assertEqual(sarif["runs"][0]["properties"]["retest"]["hilang"], 1)
        data = report.to_dict()
        live = data["results"][0]["findings"][0]
        self.assertEqual(live["curl"], report.findings[0].curl)
        self.assertTrue(live["request"].startswith("GET /search?q=1"))
        self.assertTrue(live["response"].startswith("HTTP/1.1 200"))
        self.assertEqual(data["resolved"][0]["retest"], RETEST_RESOLVED)


class EngineEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_engine_fills_curl_request_response(self):
        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=120,
            plugin_ids=["poc.xss"], crawl=True))
        findings = [f for f in report.findings if f.plugin_id == "poc.xss"]
        self.assertTrue(findings, "expected a reflected XSS finding")
        live = findings[0]
        self.assertTrue(live.curl.startswith("curl -sk -i "), live.curl)
        self.assertTrue(live.request.startswith("GET /search?q="),
                        live.request)
        self.assertIn("Host: 127.0.0.1", live.request)
        self.assertTrue(live.response.startswith("HTTP/1.1 200"),
                        live.response[:60])
        self.assertIn("<html", live.response)


if __name__ == "__main__":
    unittest.main()
